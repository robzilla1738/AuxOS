//! Branch/clone/rename/snapshot/restore/export/domain-isolation, schema validation,
//! and interrupted-merge recovery tests for the encrypted storage service.

use auxos_block_service::{
    BlockDevice, BlockError, BlockService, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch,
};
use auxos_boot_handoff::sha256::Sha256;
use auxos_storage_service::{
    BranchId, DomainId, MAX_EXPORT_BYTES, STATE_ENTRY_ID, StorageError, StorageService,
};

const MASTER_KEY: [u8; 32] = [0x55; 32];
const WRONG_KEY: [u8; 32] = [0x99; 32];

type SectorBuf = [u8; SECTOR_SIZE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashPlan {
    BeforeFlush(u32),
    AfterFlush(u32),
}

#[derive(Debug, Clone)]
struct SimDisk {
    working: Vec<SectorBuf>,
    durable: Vec<SectorBuf>,
    flush_calls: u32,
    crash: Option<CrashPlan>,
    crashed: bool,
}

impl SimDisk {
    fn new(sectors: usize) -> Self {
        let zero = [0u8; SECTOR_SIZE];
        Self {
            working: vec![zero; sectors],
            durable: vec![zero; sectors],
            flush_calls: 0,
            crash: None,
            crashed: false,
        }
    }

    fn from_durable(durable: &[SectorBuf], crash: Option<CrashPlan>) -> Self {
        Self {
            working: durable.to_vec(),
            durable: durable.to_vec(),
            flush_calls: 0,
            crash,
            crashed: false,
        }
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.working.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut SectorBuf) -> Result<(), BlockError> {
        let Some(value) = self.working.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
        if self.crashed {
            return Err(BlockError::Io);
        }
        let Some(slot) = self.working.get_mut(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *slot = *data;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.flush_calls += 1;
        match self.crash {
            Some(CrashPlan::BeforeFlush(target)) if target == self.flush_calls => {
                self.crashed = true;
                Err(BlockError::Io)
            }
            Some(CrashPlan::AfterFlush(target)) if target == self.flush_calls => {
                self.durable.clone_from(&self.working);
                self.crashed = true;
                Err(BlockError::Io)
            }
            _ => {
                self.durable.clone_from(&self.working);
                Ok(())
            }
        }
    }
}

fn formatted_disk() -> SimDisk {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    if format_scratch(&mut disk).is_err() {
        unreachable!()
    }
    disk.flush_calls = 0;
    disk.durable.clone_from(&disk.working);
    disk
}

fn must_ok<T>(result: Result<T, StorageError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, StorageError>) -> StorageError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn open_store(disk: SimDisk) -> StorageService<SimDisk> {
    match StorageService::open(disk, &MASTER_KEY) {
        Ok(store) => store,
        Err(_) => unreachable!(),
    }
}

fn read_text(
    store: &StorageService<SimDisk>,
    domain: DomainId,
    branch: BranchId,
    object_id: u64,
) -> Vec<u8> {
    let mut buffer = [0u8; 512];
    let length = must_ok(store.read_object(domain, branch, object_id, &mut buffer));
    buffer[..length].to_vec()
}

fn state_entry_bytes(disk: SimDisk) -> Vec<u8> {
    let block = match BlockService::open(disk) {
        Ok(block) => block,
        Err(_) => unreachable!(),
    };
    let entry = match block.root().manifest.entry(STATE_ENTRY_ID) {
        Some(entry) => entry,
        None => unreachable!(),
    };
    let mut buffer = vec![0u8; entry.length as usize];
    let length = match block.read_entry(STATE_ENTRY_ID, &mut buffer) {
        Ok(length) => length,
        Err(_) => unreachable!(),
    };
    assert_eq!(length, buffer.len());
    buffer
}

fn disk_with_entry(data: &[u8]) -> SimDisk {
    let mut block = match BlockService::open(formatted_disk()) {
        Ok(block) => block,
        Err(_) => unreachable!(),
    };
    if block.publish_entry(STATE_ENTRY_ID, data).is_err() {
        unreachable!()
    }
    block.into_device()
}

fn disk_contains(disk: &SimDisk, needle: &[u8]) -> bool {
    disk.working
        .iter()
        .any(|sector| sector.windows(needle.len()).any(|window| window == needle))
}

fn recompute_trailing_checksum(bytes: &mut [u8]) {
    let checksum_start = bytes.len() - 32;
    let checksum = Sha256::digest(&bytes[..checksum_start]);
    bytes[checksum_start..].copy_from_slice(&checksum);
}

#[test]
fn branches_clone_atomic_rename_snapshot_restore_and_domain_visibility() {
    let mut store = open_store(formatted_disk());
    must_ok(store.create_domain(1));
    assert_eq!(must_err(store.create_domain(1)), StorageError::DomainExists);
    assert_eq!(
        must_err(store.create_domain(0)),
        StorageError::InvalidArgument
    );
    must_ok(store.create_branch(1, 10));
    assert_eq!(
        must_err(store.create_branch(1, 10)),
        StorageError::BranchExists
    );
    assert_eq!(
        must_err(store.create_branch(2, 11)),
        StorageError::DomainNotFound
    );

    let notes = must_ok(store.put_object(1, 10, b"notes", b"project notes"));
    assert_eq!(notes, 1);
    assert_eq!(read_text(&store, 1, 10, notes), b"project notes");
    let extra_data = vec![0xABu8; 150];
    let extra = must_ok(store.put_object(1, 10, b"extra", &extra_data));
    assert_eq!(extra, 2);
    assert_eq!(read_text(&store, 1, 10, extra), extra_data);
    assert_eq!(must_ok(store.object_id_by_name(1, 10, b"notes")), notes);
    assert_eq!(
        must_err(store.put_object(1, 10, b"notes", b"duplicate")),
        StorageError::ObjectNameExists
    );
    assert_eq!(
        must_err(store.put_object(1, 10, b"too-big", &[0u8; 385])),
        StorageError::ObjectTooLarge
    );
    assert_eq!(
        must_err(store.put_object(1, 10, b"", b"nameless")),
        StorageError::InvalidArgument
    );

    // Atomic rename keeps the stable object ID and old name stops resolving.
    must_ok(store.rename_object(1, 10, notes, b"notes-v2"));
    assert_eq!(must_ok(store.object_id_by_name(1, 10, b"notes-v2")), notes);
    assert_eq!(
        must_err(store.object_id_by_name(1, 10, b"notes")),
        StorageError::ObjectNotFound
    );
    assert_eq!(read_text(&store, 1, 10, notes), b"project notes");
    assert_eq!(
        must_err(store.rename_object(1, 10, notes, b"extra")),
        StorageError::ObjectNameExists
    );
    assert_eq!(
        must_err(store.rename_object(1, 10, 99, b"missing")),
        StorageError::ObjectNotFound
    );

    // Clone preserves stable IDs but isolates subsequent edits.
    must_ok(store.clone_branch(1, 10, 20));
    assert_eq!(must_ok(store.branch_object_count(1, 20)), 2);
    must_ok(store.rename_object(1, 20, notes, b"draft"));
    let draft_extra = must_ok(store.put_object(1, 20, b"draft-extra", b"branch-only"));
    assert_eq!(draft_extra, 3);
    assert_eq!(must_ok(store.branch_object_count(1, 20)), 3);
    assert_eq!(must_ok(store.branch_object_count(1, 10)), 2);
    assert_eq!(must_ok(store.object_id_by_name(1, 10, b"notes-v2")), notes);
    assert_eq!(
        must_err(store.object_id_by_name(1, 20, b"notes-v2")),
        StorageError::ObjectNotFound
    );
    assert_eq!(read_text(&store, 1, 20, notes), b"project notes");

    // Snapshot and restore preserve object IDs and prior content.
    must_ok(store.snapshot_branch(10, 1));
    assert_eq!(
        must_err(store.snapshot_branch(10, 1)),
        StorageError::SnapshotExists
    );
    must_ok(store.rename_object(1, 10, notes, b"changed"));
    assert_eq!(must_ok(store.object_id_by_name(1, 10, b"changed")), notes);
    must_ok(store.restore_snapshot(1, 10));
    assert_eq!(must_ok(store.object_id_by_name(1, 10, b"notes-v2")), notes);
    assert_eq!(
        must_err(store.object_id_by_name(1, 10, b"changed")),
        StorageError::ObjectNotFound
    );

    // Per-domain visibility: domain 2 data is only readable in domain 2.
    must_ok(store.create_domain(2));
    must_ok(store.create_branch(2, 30));
    let secret = must_ok(store.put_object(2, 30, b"secret", b"domain-2-only"));
    assert_eq!(secret, 4);
    assert_eq!(read_text(&store, 2, 30, secret), b"domain-2-only");
    assert_eq!(
        must_err(store.read_object(1, 30, secret, &mut [0u8; 64])),
        StorageError::DomainMismatch
    );
    assert_eq!(
        must_err(store.read_object(2, 10, notes, &mut [0u8; 64])),
        StorageError::DomainMismatch
    );
    assert_eq!(
        must_err(store.read_object(1, 10, notes, &mut [0u8; 4])),
        StorageError::BufferTooSmall
    );
    assert_eq!(store.branch_count(), 3);

    // Persisted manifest reloads with stable IDs/content; wrong key fails closed on read.
    let disk = store.into_device();
    let reopened = open_store(disk.clone());
    assert_eq!(reopened.branch_count(), 3);
    assert_eq!(
        must_ok(reopened.object_id_by_name(1, 10, b"notes-v2")),
        notes
    );
    assert_eq!(read_text(&reopened, 1, 10, notes), b"project notes");
    assert_eq!(read_text(&reopened, 2, 30, secret), b"domain-2-only");
    let wrong_key = match StorageService::open(disk, &WRONG_KEY) {
        Ok(store) => store,
        Err(_) => unreachable!(),
    };
    assert_eq!(
        must_err(wrong_key.read_object(1, 10, notes, &mut [0u8; 64])),
        StorageError::DecryptionFailed
    );
}

#[test]
fn interrupted_merge_every_flush_boundary_mounts_complete_root() {
    let mut store = open_store(formatted_disk());
    must_ok(store.create_domain(1));
    must_ok(store.create_branch(1, 10));
    let base_id = must_ok(store.put_object(1, 10, b"base", b"base-data"));
    must_ok(store.clone_branch(1, 10, 20));
    let feature_id = must_ok(store.put_object(1, 20, b"feature", b"feature-data"));
    assert_eq!(must_ok(store.branch_object_count(1, 10)), 1);
    assert_eq!(must_ok(store.branch_object_count(1, 20)), 2);

    let disk = store.into_device();
    let base_durable = disk.durable.clone();
    let plans = [
        CrashPlan::BeforeFlush(1),
        CrashPlan::AfterFlush(1),
        CrashPlan::BeforeFlush(2),
        CrashPlan::AfterFlush(2),
    ];
    let mut crash_cases = 0u32;
    let mut previous_mounts = 0u32;
    let mut next_mounts = 0u32;

    for plan in plans {
        let crash_disk = SimDisk::from_durable(&base_durable, Some(plan));
        let mut crash_store = open_store(crash_disk);
        match crash_store.merge_branch(1, 20, 10) {
            Err(StorageError::Device(BlockError::Io)) => {}
            _ => unreachable!(),
        }
        let recovered_disk = crash_store.into_device();
        let recovered_sectors = recovered_disk.durable.clone();
        let recovered_snapshot = SimDisk::from_durable(&recovered_sectors, None);
        let mut recovered = open_store(recovered_snapshot);
        // State decoding/checksum validation succeeded: no torn root is mountable.
        let count = must_ok(recovered.branch_object_count(1, 10));
        if count == 1 {
            previous_mounts += 1;
            assert_eq!(
                must_err(recovered.object_id_by_name(1, 10, b"feature")),
                StorageError::ObjectNotFound
            );
        } else {
            assert_eq!(count, 2);
            next_mounts += 1;
            assert_eq!(
                must_ok(recovered.object_id_by_name(1, 10, b"feature")),
                feature_id
            );
            assert_eq!(read_text(&recovered, 1, 10, feature_id), b"feature-data");
        }
        assert_eq!(read_text(&recovered, 1, 10, base_id), b"base-data");
        assert_eq!(must_ok(recovered.branch_object_count(1, 20)), 2);
        assert_eq!(read_text(&recovered, 1, 20, feature_id), b"feature-data");
        // Recovery can continue committing new objects after the interrupted merge.
        let follow_up = must_ok(recovered.put_object(1, 10, b"after", b"post-crash"));
        assert_eq!(read_text(&recovered, 1, 10, follow_up), b"post-crash");
        crash_cases += 1;
    }
    assert_eq!(crash_cases, 4);
    assert_eq!(previous_mounts + next_mounts, 4);
    // Root publication only becomes durable at the second flush; crashes before or
    // during the root flush keep the previous complete root.
    assert_eq!(previous_mounts, 3);
    assert_eq!(next_mounts, 1);

    // Merge conflict is rejected without mutating either branch.
    let mut conflict_store = open_store(SimDisk::from_durable(&base_durable, None));
    must_ok(conflict_store.rename_object(1, 20, base_id, b"renamed-base"));
    assert_eq!(
        must_err(conflict_store.merge_branch(1, 20, 10)),
        StorageError::MergeConflict
    );
    assert_eq!(must_ok(conflict_store.branch_object_count(1, 10)), 1);
    assert_eq!(must_ok(conflict_store.branch_object_count(1, 20)), 2);
    assert_eq!(
        must_ok(conflict_store.object_id_by_name(1, 10, b"base")),
        base_id
    );
}

#[test]
fn export_restore_clean_target_and_schema_corruption_checks() {
    let mut source = open_store(formatted_disk());
    must_ok(source.create_domain(1));
    must_ok(source.create_branch(1, 10));
    let id = must_ok(source.put_object(1, 10, b"notes", b"export-payload"));
    let empty_id = must_ok(source.put_object(1, 10, b"empty", b""));
    assert_eq!(id, 1);
    assert_eq!(empty_id, 2);
    let mut export = [0u8; MAX_EXPORT_BYTES];
    let export_len = must_ok(source.export_branch(1, 10, &mut export));
    assert!(export_len > 64);

    // Restore into a clean second target and verify stable ID/content/domain isolation.
    let mut restored = must_ok(StorageService::restore_into_clean(
        formatted_disk(),
        &MASTER_KEY,
        &export[..export_len],
        50,
    ));
    assert_eq!(must_ok(restored.branch_object_count(1, 50)), 2);
    assert_eq!(must_ok(restored.object_id_by_name(1, 50, b"notes")), id);
    assert_eq!(
        must_ok(restored.object_id_by_name(1, 50, b"empty")),
        empty_id
    );
    assert_eq!(read_text(&restored, 1, 50, id), b"export-payload");
    let mut empty_out = [0u8; 8];
    assert_eq!(
        must_ok(restored.read_object(1, 50, empty_id, &mut empty_out)),
        0
    );
    must_ok(restored.create_domain(2));
    assert_eq!(
        must_err(restored.read_object(2, 50, id, &mut [0u8; 32])),
        StorageError::DomainMismatch
    );
    let follow = must_ok(restored.put_object(1, 50, b"after", b"continued"));
    assert_eq!(follow, 3);
    assert_eq!(read_text(&restored, 1, 50, follow), b"continued");
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            restored.into_device(),
            &MASTER_KEY,
            &export[..export_len],
            51
        )),
        StorageError::TargetNotEmpty
    );

    // A formatted target with non-state entries is not clean either.
    let mut dirty_block = match BlockService::open(formatted_disk()) {
        Ok(block) => block,
        Err(_) => unreachable!(),
    };
    if dirty_block.publish_entry(99, b"junk").is_err() {
        unreachable!()
    }
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            dirty_block.into_device(),
            &MASTER_KEY,
            &export[..export_len],
            50
        )),
        StorageError::TargetNotEmpty
    );

    // Wrong master key cannot decrypt exported chunks; target stays untouched/empty.
    let wrong_target = formatted_disk();
    let wrong_target_copy = wrong_target.clone();
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            wrong_target,
            &WRONG_KEY,
            &export[..export_len],
            50
        )),
        StorageError::DecryptionFailed
    );
    let untouched = open_store(wrong_target_copy);
    assert_eq!(untouched.branch_count(), 0);

    // Unsupported export schema / corrupt checksum / truncated export.
    let mut bad_schema = export;
    bad_schema[8] = 2;
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            formatted_disk(),
            &MASTER_KEY,
            &bad_schema[..export_len],
            50
        )),
        StorageError::UnsupportedExportSchema
    );
    let mut bad_checksum = export;
    bad_checksum[export_len - 1] ^= 0xFF;
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            formatted_disk(),
            &MASTER_KEY,
            &bad_checksum[..export_len],
            50
        )),
        StorageError::CorruptExport
    );
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            formatted_disk(),
            &MASTER_KEY,
            &export[..export_len - 1],
            50
        )),
        StorageError::CorruptExport
    );

    // Valid checksum but tampered ciphertext must fail authenticated decryption.
    let mut tampered = export;
    let chunk_cipher_offset = 28 + 490 + 2 + 1 + 2 + 32 + 12 + 2;
    tampered[chunk_cipher_offset] ^= 0x01;
    recompute_trailing_checksum(&mut tampered[..export_len]);
    assert_eq!(
        must_err(StorageService::restore_into_clean(
            formatted_disk(),
            &MASTER_KEY,
            &tampered[..export_len],
            50
        )),
        StorageError::DecryptionFailed
    );

    // Stored state schema compatibility, checksum, and structural validation.
    let source_disk = source.into_device();
    assert!(!disk_contains(&source_disk, b"export-payload"));
    let valid_state = state_entry_bytes(source_disk);

    let mut corrupt_state = valid_state.clone();
    let last = corrupt_state.len() - 1;
    corrupt_state[last] ^= 0xFF;
    assert_eq!(
        must_err(StorageService::open(
            disk_with_entry(&corrupt_state),
            &MASTER_KEY
        )),
        StorageError::CorruptStore
    );

    let mut future_schema = valid_state.clone();
    future_schema[8..12].copy_from_slice(&2u32.to_le_bytes());
    recompute_trailing_checksum(&mut future_schema);
    assert_eq!(
        must_err(StorageService::open(
            disk_with_entry(&future_schema),
            &MASTER_KEY
        )),
        StorageError::UnsupportedSchema
    );

    let mut invalid_next_id = valid_state.clone();
    invalid_next_id[16..24].copy_from_slice(&0u64.to_le_bytes());
    recompute_trailing_checksum(&mut invalid_next_id);
    assert_eq!(
        must_err(StorageService::open(
            disk_with_entry(&invalid_next_id),
            &MASTER_KEY
        )),
        StorageError::CorruptStore
    );

    let mut bad_magic = valid_state;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        must_err(StorageService::open(
            disk_with_entry(&bad_magic),
            &MASTER_KEY
        )),
        StorageError::CorruptStore
    );

    println!(
        "STORE_DRILL status=pass crash_plans=4 crash_cases=4 export_restore=1 stable_ids=1 atomic_rename=1 branch_clone=1 snapshot_restore=1 domain_isolation=1 schema_validation=1 encrypted_chunks=1"
    );
}
