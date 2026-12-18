//! Crash-boundary, checksummed-manifest, corrupt-media, and read-only boot-volume tests.

use auxos_block_service::{
    BlockDevice, BlockError, BlockService, BootVolume, MANIFEST_SECTORS, MAX_DATA_BYTES,
    MAX_ENTRIES, SCRATCH_SECTORS, SECTOR_SIZE, bank_base_sector, entry_sector, format_scratch,
    mount_root,
};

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
        let index = sector as usize;
        let Some(value) = self.working.get(index) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
        if self.crashed {
            return Err(BlockError::Io);
        }
        let index = sector as usize;
        let Some(slot) = self.working.get_mut(index) else {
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

fn must_ok<T>(result: Result<T, BlockError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, BlockError>) -> BlockError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn formatted_disk() -> SimDisk {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    let _ = must_ok(format_scratch(&mut disk));
    disk.flush_calls = 0;
    disk.durable.clone_from(&disk.working);
    disk
}

fn read_text(service: &BlockService<SimDisk>, id: u64) -> Vec<u8> {
    let mut buffer = [0u8; 4096];
    let len = must_ok(service.read_entry(id, &mut buffer));
    buffer[..len].to_vec()
}

#[test]
fn format_publish_update_boot_readonly_and_error_paths() {
    let disk = formatted_disk();
    let initial = must_ok(mount_root(&disk));
    assert_eq!(initial.sequence, 1);
    assert_eq!(initial.bank, 1);
    assert_eq!(initial.manifest.entry_count, 0);

    let mut service = must_ok(BlockService::open(disk));
    let receipt = must_ok(service.publish_entry(1, b"alpha"));
    assert_eq!(receipt.sequence, 2);
    assert_eq!(receipt.bank, 0);
    assert_eq!(receipt.bytes_written, 5);
    let receipt = must_ok(service.publish_entry(2, b"beta"));
    assert_eq!(receipt.sequence, 3);
    assert!(must_ok(service.publish_entry(1, b"alpha-v2")).sequence == 4);
    assert_eq!(read_text(&service, 1), b"alpha-v2");
    assert_eq!(read_text(&service, 2), b"beta");
    must_ok(service.verify_media());
    // Zero-length entries are valid checksummed snapshots.
    let zero_receipt = must_ok(service.publish_entry(3, b""));
    assert_eq!(zero_receipt.bytes_written, 0);
    assert_eq!(read_text(&service, 3), b"");

    let mut small = [0u8; 2];
    assert_eq!(
        must_err(service.read_entry(2, &mut small)),
        BlockError::BufferTooSmall
    );
    assert_eq!(
        must_err(service.read_entry(99, &mut small)),
        BlockError::NotFound
    );
    assert_eq!(
        must_err(service.publish_entry(4, &[0u8; MAX_DATA_BYTES + 1])),
        BlockError::NoSpace
    );
    // TooManyEntries: fill remaining slots up to MAX_ENTRIES, then add one more.
    let mut next_id = 100u64;
    while service.root().manifest.entry_count < MAX_ENTRIES {
        let _ = must_ok(service.publish_entry(next_id, b"x"));
        next_id += 1;
    }
    assert_eq!(
        must_err(service.publish_entry(next_id, b"overflow")),
        BlockError::TooManyEntries
    );

    // Read-only boot volume uses the same checksummed snapshot format and refuses writes.
    let mut boot_disk = formatted_disk();
    {
        let mut scratch = must_ok(BlockService::open(boot_disk.clone()));
        let _ = must_ok(scratch.publish_entry(7, b"boot-payload"));
        boot_disk = scratch.into_device();
    }
    boot_disk.crash = None;
    boot_disk.crashed = false;
    let mut boot = must_ok(BootVolume::open(boot_disk));
    let mut out = [0u8; 32];
    let len = must_ok(boot.read_entry(7, &mut out));
    assert_eq!(&out[..len], b"boot-payload");
    must_ok(boot.verify_media());
    assert_eq!(
        must_err(BlockDevice::write_sector(&mut boot, 0, &[0u8; SECTOR_SIZE])),
        BlockError::ReadOnly
    );
    must_ok(boot.flush());

    // Unformatted, short device, and out-of-range errors.
    let fresh = SimDisk::new(SCRATCH_SECTORS as usize);
    assert_eq!(must_err(mount_root(&fresh)), BlockError::Unformatted);
    let short = SimDisk::new(4);
    assert_eq!(must_err(mount_root(&short)), BlockError::OutOfRange);
    let mut short_mut = short;
    assert_eq!(
        must_err(format_scratch(&mut short_mut)),
        BlockError::OutOfRange
    );
}

#[test]
fn crash_boundaries_mount_previous_or_next_complete_root_and_retain_writes() {
    let disk = formatted_disk();
    let mut service = must_ok(BlockService::open(disk));
    let _ = must_ok(service.publish_entry(1, b"ack-one"));
    let _ = must_ok(service.publish_entry(2, b"ack-two"));
    assert_eq!(service.root().sequence, 3);
    let base_durable = service.device().durable.clone();
    assert_eq!(read_text(&service, 1), b"ack-one");
    assert_eq!(read_text(&service, 2), b"ack-two");

    // Two flushes per publish: boundary 1 = data+manifest, boundary 2 = root slot.
    let plans = [
        CrashPlan::BeforeFlush(1),
        CrashPlan::AfterFlush(1),
        CrashPlan::BeforeFlush(2),
        CrashPlan::AfterFlush(2),
    ];
    let mut crash_cases = 0u32;
    let mut acknowledged_checks = 0u32;

    for plan in plans {
        // New entry publish interrupted at one flush boundary.
        let crash_disk = SimDisk::from_durable(&base_durable, Some(plan));
        let mut crash_service = must_ok(BlockService::open(crash_disk));
        assert_eq!(
            must_err(crash_service.publish_entry(3, b"new-entry")),
            BlockError::Io
        );
        let recovered_sectors = crash_service.device().durable.clone();
        let recovered_disk = SimDisk::from_durable(&recovered_sectors, None);
        let mut recovered = must_ok(BlockService::open(recovered_disk));
        let sequence = recovered.root().sequence;
        assert!(
            sequence == 3 || sequence == 4,
            "unexpected recovered root sequence {sequence}"
        );
        assert_eq!(read_text(&recovered, 1), b"ack-one");
        assert_eq!(read_text(&recovered, 2), b"ack-two");
        acknowledged_checks += 2;
        if sequence == 4 {
            assert_eq!(read_text(&recovered, 3), b"new-entry");
        } else {
            let mut tiny = [0u8; 1];
            assert_eq!(
                must_err(recovered.read_entry(3, &mut tiny)),
                BlockError::NotFound
            );
        }
        must_ok(recovered.verify_media());
        // Recovery path must accept subsequent acknowledged publications.
        let next = must_ok(recovered.publish_entry(4, b"after-recovery"));
        assert_eq!(next.sequence, sequence + 1);
        assert_eq!(read_text(&recovered, 4), b"after-recovery");
        assert_eq!(read_text(&recovered, 1), b"ack-one");
        assert_eq!(read_text(&recovered, 2), b"ack-two");
        must_ok(recovered.verify_media());
        crash_cases += 1;

        // Updating an existing entry preserves old or complete new value atomically.
        let crash_disk = SimDisk::from_durable(&base_durable, Some(plan));
        let mut crash_service = must_ok(BlockService::open(crash_disk));
        assert_eq!(
            must_err(crash_service.publish_entry(1, b"updated-one")),
            BlockError::Io
        );
        let recovered_sectors = crash_service.device().durable.clone();
        let recovered_disk = SimDisk::from_durable(&recovered_sectors, None);
        let recovered = must_ok(BlockService::open(recovered_disk));
        let sequence = recovered.root().sequence;
        assert!(sequence == 3 || sequence == 4);
        if sequence == 4 {
            assert_eq!(read_text(&recovered, 1), b"updated-one");
        } else {
            assert_eq!(read_text(&recovered, 1), b"ack-one");
        }
        assert_eq!(read_text(&recovered, 2), b"ack-two");
        must_ok(recovered.verify_media());
        crash_cases += 1;
        acknowledged_checks += 2;
    }

    println!(
        "BLOCK_RECOVERY_DRILL status=pass flush_boundaries_tested=2 crash_plans=4 crash_cases={crash_cases} acknowledged_writes_retained={acknowledged_checks}"
    );
}

#[test]
fn corrupt_media_reported_explicitly_and_valid_root_fallback() {
    // Two complete valid roots: seq2 in bank 0 and seq3 in bank 1.
    let mut disk = formatted_disk();
    let mut service = must_ok(BlockService::open(disk.clone()));
    let _ = must_ok(service.publish_entry(1, b"one"));
    let _ = must_ok(service.publish_entry(2, b"two"));
    assert_eq!(service.root().sequence, 3);
    let active_bank = service.root().bank;
    let entries = service.root().manifest;
    let durable = service.device().durable.clone();
    disk = service.into_device();

    // Corrupt root slot 1 (seq3): fallback to seq2 complete root.
    let mut corrupt_slot = durable.clone();
    corrupt_slot[active_bank as usize][32] ^= 0xFF;
    let fallback_disk = SimDisk::from_durable(&corrupt_slot, None);
    let fallback = must_ok(mount_root(&fallback_disk));
    assert_eq!(fallback.sequence, 2);
    let service2 = must_ok(BlockService::open(fallback_disk));
    assert_eq!(read_text(&service2, 1), b"one");
    let mut small = [0u8; 4];
    assert_eq!(
        must_err(service2.read_entry(2, &mut small)),
        BlockError::NotFound
    );

    // Corrupt the active manifest: fallback to previous complete root.
    let mut corrupt_manifest = durable.clone();
    let manifest_sector = must_ok(bank_base_sector(active_bank));
    corrupt_manifest[manifest_sector as usize][0] ^= 0xFF;
    let fallback_disk = SimDisk::from_durable(&corrupt_manifest, None);
    let fallback = must_ok(mount_root(&fallback_disk));
    assert_eq!(fallback.sequence, 2);

    // Corrupt both root slots: explicit CorruptMedia (not silent success).
    let mut corrupt_roots = durable.clone();
    corrupt_roots[0][32] ^= 0xFF;
    corrupt_roots[1][32] ^= 0xFF;
    let corrupt_disk = SimDisk::from_durable(&corrupt_roots, None);
    assert_eq!(
        must_err(mount_root(&corrupt_disk)),
        BlockError::CorruptMedia
    );
    assert_eq!(
        must_err(BlockService::open(corrupt_disk.clone())),
        BlockError::CorruptMedia
    );

    // Corrupt active entry payload data: active root invalid, fallback to seq2.
    let entry2 = match entries.entry(1) {
        Some(entry) => entry,
        None => unreachable!(),
    };
    let data_sector = must_ok(entry_sector(active_bank, entry2.offset_sectors));
    let mut corrupt_data = durable.clone();
    corrupt_data[data_sector as usize][0] ^= 0xFF;
    let fallback_disk = SimDisk::from_durable(&corrupt_data, None);
    let fallback = must_ok(mount_root(&fallback_disk));
    assert_eq!(fallback.sequence, 2);

    // Corrupt data of a single valid root: explicit CorruptMedia on mount.
    let mut single_disk = formatted_disk();
    {
        let mut single = must_ok(BlockService::open(single_disk.clone()));
        let _ = must_ok(single.publish_entry(9, b"only-root"));
        let bank = single.root().bank;
        let entry = match single.root().manifest.entry(9) {
            Some(entry) => entry,
            None => unreachable!(),
        };
        let sector = must_ok(entry_sector(bank, entry.offset_sectors));
        single_disk = single.into_device();
        single_disk.working[sector as usize][0] ^= 0xFF;
        single_disk.durable[sector as usize][0] ^= 0xFF;
        // Also corrupt the previous root slot so no complete root remains mountable.
        let other_slot = 1 - bank;
        single_disk.working[other_slot as usize][32] ^= 0xFF;
        single_disk.durable[other_slot as usize][32] ^= 0xFF;
    }
    assert_eq!(must_err(mount_root(&single_disk)), BlockError::CorruptMedia);
    assert_eq!(
        must_err(BootVolume::open(single_disk.clone())),
        BlockError::CorruptMedia
    );

    // Corruption after mount is reported by read_entry and verify_media.
    let mut live = must_ok(BlockService::open(disk));
    let entry1 = match live.root().manifest.entry(2) {
        Some(entry) => entry,
        None => unreachable!(),
    };
    let live_bank = live.root().bank;
    let sector = must_ok(entry_sector(live_bank, entry1.offset_sectors));
    live.device_mut().working[sector as usize][0] ^= 0xFF;
    let mut out = [0u8; 32];
    assert_eq!(
        must_err(live.read_entry(2, &mut out)),
        BlockError::CorruptMedia
    );
    assert_eq!(must_err(live.verify_media()), BlockError::CorruptMedia);

    // Manifest sector/count sanity constants remain linked in evidence.
    assert_eq!(MANIFEST_SECTORS, 2);
}
