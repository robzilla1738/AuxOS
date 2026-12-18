//! Scoped retrieval, correction/provenance/history, expiry, derived indexes,
//! deletion records, backup/restore filtering, workspace isolation, and schema checks.

use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_boot_handoff::sha256::Sha256;
use auxos_memory_service::{
    DeletionRecord, FACT_SERIALIZED_BYTES, Fact, FactKind, MAX_AUTHOR_BYTES, MAX_DELETIONS,
    MAX_KEY_BYTES, MAX_SOURCE_BYTES, MAX_VALUE_BYTES, MemoryError, MemoryScope, MemoryService,
    NO_EXPIRY, Provenance, SaveRule,
};
use auxos_storage_service::{MAX_EXPORT_BYTES, StorageError, StorageService};

const MASTER_KEY: [u8; 32] = [0x77; 32];

type SectorBuf = [u8; SECTOR_SIZE];

#[derive(Debug, Clone)]
struct SimDisk {
    sectors: Vec<SectorBuf>,
}

impl SimDisk {
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sectors],
        }
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.sectors.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut SectorBuf) -> Result<(), BlockError> {
        let Some(value) = self.sectors.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
        let Some(slot) = self.sectors.get_mut(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *slot = *data;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

fn formatted_disk() -> SimDisk {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    if format_scratch(&mut disk).is_err() {
        unreachable!()
    }
    disk
}

fn open_store(disk: SimDisk) -> StorageService<SimDisk> {
    match StorageService::open(disk, &MASTER_KEY) {
        Ok(store) => store,
        Err(_) => unreachable!(),
    }
}

fn must_mem_ok<T>(result: Result<T, MemoryError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_mem_err<T>(result: Result<T, MemoryError>) -> MemoryError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_store_ok<T>(result: Result<T, StorageError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn prov<'a>(author: &'a [u8], source: &'a [u8], digest_seed: &[u8]) -> Provenance<'a> {
    Provenance {
        author,
        source,
        source_digest: Sha256::digest(digest_seed),
    }
}

#[test]
fn scoped_retrieval_correction_provenance_expiry_index_and_deletion() {
    let mut service = MemoryService::new(100);
    let p1 = prov(b"user:robert", b"notes/release", b"source-v1");
    let p2 = prov(b"user:alice", b"notes/release-v2", b"source-v2");
    let p3 = prov(b"user:robert", b"notes/release-v3", b"source-v3");

    let id1 = must_mem_ok(service.put_fact(
        1,
        MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
        b"release-notes",
        b"ship release zero",
        p1,
        NO_EXPIRY,
    ));
    let id2 = must_mem_ok(service.put_fact(
        1,
        MemoryScope::new(FactKind::SavedPreference, SaveRule::ExplicitSave),
        b"theme",
        b"dark mode",
        p1,
        NO_EXPIRY,
    ));
    let id3 = must_mem_ok(service.put_fact(
        1,
        MemoryScope::new(FactKind::TemporaryContext, SaveRule::SessionOnly),
        b"draft",
        b"scratch thought",
        p1,
        110,
    ));
    let id4 = must_mem_ok(service.put_fact(
        2,
        MemoryScope::new(FactKind::PrivateNote, SaveRule::OwnerConfirmed),
        b"release-notes",
        b"private workspace two",
        p1,
        NO_EXPIRY,
    ));
    assert_eq!((id1, id2, id3, id4), (1, 2, 3, 4));

    // Validation and bounded table behavior.
    assert_eq!(
        must_mem_err(service.put_fact(
            0,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"k",
            b"v",
            p1,
            NO_EXPIRY
        )),
        MemoryError::InvalidArgument
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::ExplicitSave),
            b"mismatch",
            b"v",
            p1,
            NO_EXPIRY
        )),
        MemoryError::InvalidSaveRule
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"theme",
            b"duplicate key",
            p1,
            NO_EXPIRY
        )),
        MemoryError::KeyExists
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            &[b'k'; MAX_KEY_BYTES + 1],
            b"v",
            p1,
            NO_EXPIRY
        )),
        MemoryError::KeyTooLong
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"value-key",
            &[b'v'; MAX_VALUE_BYTES + 1],
            p1,
            NO_EXPIRY
        )),
        MemoryError::ValueTooLong
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"author-key",
            b"v",
            Provenance {
                author: &[b'a'; MAX_AUTHOR_BYTES + 1],
                source: b"src",
                source_digest: [0u8; 32],
            },
            NO_EXPIRY
        )),
        MemoryError::AuthorTooLong
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"source-key",
            b"v",
            Provenance {
                author: b"user:robert",
                source: &[b's'; MAX_SOURCE_BYTES + 1],
                source_digest: [0u8; 32],
            },
            NO_EXPIRY
        )),
        MemoryError::SourceTooLong
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::TemporaryContext, SaveRule::SessionOnly),
            b"no-expiry",
            b"v",
            p1,
            NO_EXPIRY
        )),
        MemoryError::InvalidExpiry
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::SavedPreference, SaveRule::ExplicitSave),
            b"past-expiry",
            b"v",
            p1,
            100
        )),
        MemoryError::InvalidExpiry
    );
    assert_eq!(
        must_mem_err(service.put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"overflow",
            b"v",
            p1,
            NO_EXPIRY
        )),
        MemoryError::FactLimitReached
    );

    // Scoped retrieval across workspaces and kinds, with all-token matching.
    let seed = must_ok_fact(service.get_fact(1, id1));
    let mut out = [seed; 4];
    assert_eq!(
        must_mem_ok(service.retrieve(1, b"release", None, &mut out)),
        1
    );
    assert_eq!(out[0].id, id1);
    assert_eq!(out[0].save_rule, SaveRule::WorkspacePolicy);
    assert_eq!(out[0].author_bytes(), b"user:robert");
    assert_eq!(out[0].source_bytes(), b"notes/release");
    assert_eq!(out[0].source_digest, p1.source_digest);
    assert_eq!(out[0].value_bytes(), b"ship release zero");
    assert_eq!(out[0].value_digest, Sha256::digest(b"ship release zero"));
    assert_eq!(out[0].revision, 1);
    assert_eq!(out[0].created_tick, 100);
    assert_eq!(out[0].updated_tick, 100);

    assert_eq!(
        must_mem_ok(service.retrieve(2, b"release", None, &mut out)),
        1
    );
    assert_eq!(out[0].id, id4);
    assert_eq!(out[0].save_rule, SaveRule::OwnerConfirmed);
    assert_eq!(
        must_mem_ok(service.retrieve(1, b"release dark", None, &mut out)),
        0
    );
    assert_eq!(
        must_mem_ok(service.retrieve(1, b"", Some(FactKind::ProjectFact), &mut out)),
        1
    );
    assert_eq!(out[0].id, id1);
    assert_eq!(
        must_mem_ok(service.retrieve(1, b"nothing", None, &mut out)),
        0
    );
    assert_eq!(must_mem_ok(service.retrieve(1, b"dark", None, &mut out)), 1);
    assert_eq!(out[0].id, id2);
    assert_eq!(
        must_mem_err(service.get_fact(1, id4)),
        MemoryError::FactNotFound
    );
    assert_eq!(
        must_mem_err(service.get_fact(2, id1)),
        MemoryError::FactNotFound
    );
    let mut tiny = [seed; 1];
    assert_eq!(
        must_mem_err(service.retrieve(1, b"", None, &mut tiny)),
        MemoryError::BufferTooSmall
    );
    assert!(service.index_entry_count() > 0);

    // Correction records provenance, revision, previous value digest, author, and tick;
    // old index tokens are invalidated and new tokens become searchable.
    assert_eq!(seed.value_digest, Sha256::digest(b"ship release zero"));
    let corrected = must_mem_ok(service.correct_fact(1, id1, b"ship release one", p2, 150));
    assert_eq!(corrected.revision, 2);
    assert_eq!(corrected.history_len, 1);
    assert_eq!(corrected.history[0].revision, 2);
    assert_eq!(
        corrected.history[0].previous_value_digest,
        Sha256::digest(b"ship release zero")
    );
    assert_eq!(corrected.history[0].changed_tick, 100);
    assert_eq!(corrected.history[0].author_bytes(), b"user:alice");
    assert_eq!(corrected.value_bytes(), b"ship release one");
    assert_eq!(corrected.value_digest, Sha256::digest(b"ship release one"));
    assert_eq!(corrected.author_bytes(), b"user:alice");
    assert_eq!(corrected.source_bytes(), b"notes/release-v2");
    assert_eq!(corrected.source_digest, p2.source_digest);
    assert_eq!(corrected.expires_at_tick, 150);
    assert_eq!(corrected.updated_tick, 100);
    assert_eq!(corrected.created_tick, 100);
    assert_eq!(must_mem_ok(service.retrieve(1, b"one", None, &mut out)), 1);
    assert_eq!(out[0].id, id1);
    assert_eq!(out[0].value_bytes(), b"ship release one");
    assert_eq!(must_mem_ok(service.retrieve(1, b"zero", None, &mut out)), 0);
    assert_eq!(
        must_mem_err(service.correct_fact(2, id1, b"wrong", p2, NO_EXPIRY)),
        MemoryError::FactNotFound
    );
    assert_eq!(
        must_mem_err(service.correct_fact(1, id4, b"wrong", p2, NO_EXPIRY)),
        MemoryError::FactNotFound
    );

    let second = must_mem_ok(service.correct_fact(1, id1, b"ship release two", p3, NO_EXPIRY));
    assert_eq!(second.revision, 3);
    assert_eq!(second.history_len, 2);
    assert_eq!(second.history[1].revision, 3);
    assert_eq!(
        second.history[1].previous_value_digest,
        Sha256::digest(b"ship release one")
    );
    assert_eq!(second.updated_tick, 100);
    assert_eq!(
        must_mem_err(service.correct_fact(1, id1, b"ship release three", p3, NO_EXPIRY)),
        MemoryError::HistoryLimitReached
    );
    let rebuilt = must_mem_ok(service.rebuild_index());
    assert!(rebuilt > 0);
    assert_eq!(service.index_entry_count(), rebuilt);
    assert_eq!(must_mem_ok(service.retrieve(1, b"two", None, &mut out)), 1);
    assert_eq!(out[0].id, id1);
    assert_eq!(must_mem_ok(service.retrieve(1, b"one", None, &mut out)), 0);

    // Expiry: temporary context disappears at its deadline; live facts remain.
    assert_eq!(must_mem_ok(service.advance_clock(10)), 110);
    assert_eq!(
        must_mem_err(service.get_fact(1, id3)),
        MemoryError::FactExpired
    );
    assert_eq!(
        must_mem_ok(service.retrieve(1, b"scratch", None, &mut out)),
        0
    );
    assert_eq!(must_mem_ok(service.retrieve(1, b"", None, &mut out)), 2);
    assert_eq!(out[0].id, id1);
    assert_eq!(out[1].id, id2);

    // Deletion blocks retrieval immediately, invalidates index entries, and records a
    // permanent tombstone; cross-workspace deletion cannot touch another workspace.
    let report = must_mem_ok(service.delete_fact(1, id2));
    assert_eq!(report.fact_id, id2);
    assert_eq!(report.workspace, 1);
    assert_eq!(report.deleted_at_tick, 110);
    assert!(report.retrieval_blocked);
    assert!(report.index_entries_invalidated > 0);
    assert_eq!(
        must_mem_err(service.get_fact(1, id2)),
        MemoryError::FactDeleted
    );
    assert_eq!(
        must_mem_err(service.delete_fact(1, id2)),
        MemoryError::FactDeleted
    );
    assert_eq!(
        must_mem_err(service.delete_fact(2, id2)),
        MemoryError::FactNotFound
    );
    assert_eq!(must_mem_ok(service.retrieve(1, b"dark", None, &mut out)), 0);
    assert_eq!(must_mem_ok(service.retrieve(1, b"", None, &mut out)), 1);
    assert_eq!(out[0].id, id1);
    assert_eq!(service.deletion_records().len(), 1);
    let record = service.deletion_records()[0];
    assert_eq!(record.fact_id, id2);
    assert_eq!(record.workspace, 1);
    assert_eq!(record.kind, FactKind::SavedPreference);
    assert_eq!(record.key_digest, Sha256::digest(b"theme"));
    assert_eq!(record.deleted_at_tick, 110);

    let mut edge = MemoryService::new(u64::MAX);
    assert_eq!(
        must_mem_err(edge.advance_clock(1)),
        MemoryError::ClockOverflow
    );
}

fn must_ok_fact(result: Result<Fact, MemoryError>) -> Fact {
    match result {
        Ok(fact) => fact,
        Err(_) => unreachable!(),
    }
}

#[test]
fn backup_restore_filters_deletions_and_reports_inaccessible_copies() {
    let mut source = MemoryService::new(200);
    let p = prov(b"user:robert", b"mem/source", b"mem-source");
    let id1 = must_mem_ok(source.put_fact(
        1,
        MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
        b"alpha",
        b"alpha fact",
        p,
        NO_EXPIRY,
    ));
    let id2 = must_mem_ok(source.put_fact(
        1,
        MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
        b"beta",
        b"beta fact",
        p,
        NO_EXPIRY,
    ));
    let id3 = must_mem_ok(source.put_fact(
        2,
        MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
        b"gamma",
        b"gamma fact",
        p,
        NO_EXPIRY,
    ));
    let id4 = must_mem_ok(source.put_fact(
        1,
        MemoryScope::new(FactKind::TemporaryContext, SaveRule::SessionOnly),
        b"temp",
        b"temp fact",
        p,
        250,
    ));
    assert_eq!((id1, id2, id3, id4), (1, 2, 3, 4));

    let mut backup_store = open_store(formatted_disk());
    must_store_ok(backup_store.create_domain(1));
    must_store_ok(backup_store.create_branch(1, 1));
    let backup = must_mem_ok(source.backup_to_storage(&mut backup_store, 1, 1));
    assert_eq!(backup.schema_version, 1);
    assert_eq!(backup.facts_written, 4);
    assert_eq!(backup.bytes_written, 4 * FACT_SERIALIZED_BYTES);
    assert_eq!(must_store_ok(backup_store.branch_object_count(1, 1)), 4);
    assert_eq!(
        must_mem_err(source.backup_to_storage(&mut backup_store, 1, 1)),
        MemoryError::BackupBranchNotEmpty
    );

    // Export the encrypted backup branch and restore it to a clean second store.
    let mut export = [0u8; MAX_EXPORT_BYTES];
    let export_len = must_store_ok(backup_store.export_branch(1, 1, &mut export));
    let clean_store = must_store_ok(StorageService::restore_into_clean(
        formatted_disk(),
        &MASTER_KEY,
        &export[..export_len],
        2,
    ));
    assert_eq!(must_store_ok(clean_store.branch_object_count(1, 2)), 4);

    // Delete after backup and advance past temporary expiry; reapply deletion records.
    let deleted_report = must_mem_ok(source.delete_fact(1, id2));
    assert!(deleted_report.retrieval_blocked);
    assert_eq!(must_mem_ok(source.advance_clock(60)), 260);
    let deletion_log: Vec<DeletionRecord> = source.deletion_records().to_vec();
    assert_eq!(deletion_log.len(), 1);

    let (mut restored, report) = must_mem_ok(MemoryService::restore_from_storage(
        &clean_store,
        1,
        2,
        &deletion_log,
        260,
    ));
    assert_eq!(report.backup_objects, 4);
    assert_eq!(report.restored_facts, 2);
    assert_eq!(report.filtered_deleted, 1);
    assert_eq!(report.filtered_expired, 1);
    assert_eq!(report.retained_inaccessible_copies, 2);
    assert_eq!(report.deletion_records_reapplied, 1);
    // Backup objects remain retained in the store, separate from accessible restored facts.
    assert_eq!(must_store_ok(clean_store.branch_object_count(1, 2)), 4);
    assert_eq!(restored.live_fact_count(), 2);
    assert_eq!(restored.deletion_records().len(), 1);
    assert!(restored.index_entry_count() > 0);

    let seed = must_ok_fact(restored.get_fact(1, id1));
    let mut out = [seed; 4];
    assert_eq!(
        must_mem_ok(restored.retrieve(1, b"alpha", None, &mut out)),
        1
    );
    assert_eq!(out[0].id, id1);
    assert_eq!(out[0].value_bytes(), b"alpha fact");
    assert_eq!(
        must_mem_ok(restored.retrieve(1, b"beta", None, &mut out)),
        0
    );
    assert_eq!(
        must_mem_ok(restored.retrieve(1, b"temp", None, &mut out)),
        0
    );
    assert_eq!(must_mem_ok(restored.retrieve(1, b"", None, &mut out)), 1);
    assert_eq!(out[0].id, id1);
    assert_eq!(
        must_mem_ok(restored.retrieve(2, b"gamma", None, &mut out)),
        1
    );
    assert_eq!(out[0].id, id3);
    assert_eq!(
        must_mem_ok(restored.retrieve(1, b"gamma", None, &mut out)),
        0
    );
    assert_eq!(
        must_mem_err(restored.get_fact(1, id2)),
        MemoryError::FactNotFound
    );
    assert_eq!(
        must_mem_err(restored.get_fact(1, id4)),
        MemoryError::FactNotFound
    );
    assert_eq!(
        must_mem_err(restored.delete_fact(1, id2)),
        MemoryError::FactNotFound
    );

    // Stable IDs are not reused after restore/filtering.
    let id5 = must_mem_ok(restored.put_fact(
        1,
        MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
        b"delta",
        b"delta fact",
        p,
        NO_EXPIRY,
    ));
    assert_eq!(id5, 5);
    assert_eq!(
        must_mem_ok(restored.retrieve(1, b"delta", None, &mut out)),
        1
    );
    assert_eq!(out[0].id, id5);

    // Backup schema/corruption failures and deletion-log bounds.
    let mut bad_store = open_store(formatted_disk());
    must_store_ok(bad_store.create_domain(1));
    must_store_ok(bad_store.create_branch(1, 1));
    let zero_record = [0u8; FACT_SERIALIZED_BYTES];
    let _object_id = must_store_ok(bad_store.put_object(1, 1, b"mem-0", &zero_record));
    assert_eq!(
        must_mem_err(MemoryService::restore_from_storage(
            &bad_store,
            1,
            1,
            &deletion_log,
            260
        )),
        MemoryError::CorruptBackup
    );

    let mut bad_schema_store = open_store(formatted_disk());
    must_store_ok(bad_schema_store.create_domain(1));
    must_store_ok(bad_schema_store.create_branch(1, 1));
    let mut future_record = [0u8; FACT_SERIALIZED_BYTES];
    future_record[..8].copy_from_slice(b"AUXMEM01");
    future_record[8..10].copy_from_slice(&2u16.to_le_bytes());
    let _object_id = must_store_ok(bad_schema_store.put_object(1, 1, b"mem-0", &future_record));
    assert_eq!(
        must_mem_err(MemoryService::restore_from_storage(
            &bad_schema_store,
            1,
            1,
            &deletion_log,
            260
        )),
        MemoryError::UnsupportedBackupSchema
    );

    let mut too_many = [deletion_log[0]; MAX_DELETIONS + 1];
    too_many[0].fact_id = 2;
    assert_eq!(
        must_mem_err(MemoryService::restore_from_storage(
            &clean_store,
            1,
            2,
            &too_many,
            260
        )),
        MemoryError::DeletionLogFull
    );

    println!(
        "MEM_DRILL status=pass workspaces=2 facts_created=4 corrections=2 deleted=1 expired=1 backup_objects=4 restored_facts=2 filtered_deleted=1 filtered_expired=1 retained_inaccessible_copies=2 deletion_records=1 index_rebuild=1 workspace_isolation=1"
    );
}
