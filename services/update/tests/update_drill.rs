//! Deterministic UPDATE drills: interruption at activation/flush boundaries, stale
//! metadata, corrupt payloads, signing-key rotation/revocation, schema checkpoints,
//! compatible and rejected rollback, offline recovery, and test-only key fixtures.

use auxos_block_service::{
    BlockDevice, BlockError, BlockService, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch,
};
use auxos_boot_handoff::sha256::Sha256;
use auxos_update_service::{
    BootDecision, ComponentDescriptor, KeyRecord, KeyState, MAX_COMPONENT_BYTES, MAX_COMPONENTS,
    RecoveryOutcome, ReleaseMetadata, SUPPORTED_BOOT_ABI, SchemaCheckpoint, SignedRelease, Slot,
    SlotStatus, StageReceipt, UpdateError, UpdateService, sign_release,
};

const FIXTURE: &str = include_str!("../fixtures/test_update_keys.json");
const CLASSIFICATION: &str = "TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION";
const KEY1: [u8; 32] = [0x11; 32];
const KEY2: [u8; 32] = [0x22; 32];
const KEY3: [u8; 32] = [0x33; 32];
const KEY4: [u8; 32] = [0x44; 32];
const KEY5: [u8; 32] = [0x55; 32];

const V1A: &[u8] = b"AUX-v1-component-a-payload-001-unique";
const V1B: &[u8] = b"AUX-v1-component-b-payload-002-unique";
const V2A: &[u8] = b"AUX-v2-component-a-payload-011-unique";
const V2B: &[u8] = b"AUX-v2-component-b-payload-012-unique";
const V3A: &[u8] = b"AUX-v3-component-a-payload-021-unique";
const V3B: &[u8] = b"AUX-v3-component-b-payload-022-unique";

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

fn must_ok<T>(result: Result<T, UpdateError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, UpdateError>) -> UpdateError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_block_ok<T>(result: Result<T, BlockError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn assert_test_fixture() {
    assert!(FIXTURE.contains(CLASSIFICATION));
    assert!(FIXTURE.contains("never authorize production releases"));
    assert!(FIXTURE.contains(&to_hex(&KEY1)));
    assert!(FIXTURE.contains(&to_hex(&KEY2)));
    assert!(FIXTURE.contains(&to_hex(&KEY3)));
    assert!(!FIXTURE.contains(&to_hex(&KEY4)));
}

fn descriptor(id: u16, version: u64, payload: &[u8]) -> ComponentDescriptor {
    let length = match u32::try_from(payload.len()) {
        Ok(value) => value,
        Err(_) => unreachable!(),
    };
    ComponentDescriptor::new(id, version, length, Sha256::digest(payload))
}

fn meta_full(
    version: u64,
    serial: u64,
    key_id: u32,
    timing: (u64, u64),
    schema: (u32, u32, u32),
    payload_a: &[u8],
    payload_b: &[u8],
) -> ReleaseMetadata {
    let (issued_at, expires_at) = timing;
    let (schema_version, min_schema, max_schema) = schema;
    let mut components = [ComponentDescriptor::empty(); MAX_COMPONENTS];
    components[0] = descriptor(1, version, payload_a);
    components[1] = descriptor(2, version, payload_b);
    ReleaseMetadata {
        version,
        metadata_serial: serial,
        issued_at,
        expires_at,
        key_id,
        boot_abi: SUPPORTED_BOOT_ABI,
        schema_version,
        min_schema,
        max_schema,
        component_count: 2,
        components,
    }
}

fn meta(
    version: u64,
    serial: u64,
    key_id: u32,
    payload_a: &[u8],
    payload_b: &[u8],
) -> ReleaseMetadata {
    meta_full(
        version,
        serial,
        key_id,
        (100, 1000),
        (1, 1, 1),
        payload_a,
        payload_b,
    )
}

fn signed(secret: &[u8; 32], metadata: ReleaseMetadata) -> SignedRelease {
    must_ok(sign_release(secret, metadata))
}

fn key1() -> KeyRecord {
    KeyRecord::active(1, KEY1, 0, u64::MAX)
}

fn format_fresh(key: KeyRecord) -> UpdateService<SimDisk> {
    let disk = SimDisk::new(SCRATCH_SECTORS as usize);
    must_ok(UpdateService::format(disk, &[key]))
}

fn fresh_with(metadata: ReleaseMetadata, payloads: &[&[u8]]) -> UpdateService<SimDisk> {
    let mut service = format_fresh(key1());
    let release = signed(&KEY1, metadata);
    let stage = must_ok(service.stage_release(&release, payloads, 100));
    assert_eq!(stage.slot, Slot::A);
    let activation = must_ok(service.activate_staged(110));
    assert_eq!(activation.slot, Slot::A);
    assert_eq!(activation.previous_slot, None);
    service
}

fn fresh_v1() -> UpdateService<SimDisk> {
    fresh_with(meta(1, 1, 1, V1A, V1B), &[V1A, V1B])
}

fn open_from_durable(durable: &[SectorBuf], crash: Option<CrashPlan>) -> UpdateService<SimDisk> {
    must_ok(UpdateService::open(SimDisk::from_durable(durable, crash)))
}

fn read_component(service: &UpdateService<SimDisk>, slot: Slot, index: usize) -> Vec<u8> {
    let mut buffer = [0u8; MAX_COMPONENT_BYTES];
    let length = must_ok(service.read_verified_component(slot, index, &mut buffer));
    buffer[..length].to_vec()
}

fn assert_boot_active(service: &UpdateService<SimDisk>, slot: Slot, version: u64) {
    match must_ok(service.verified_boot()) {
        BootDecision::BootActive {
            slot: boot_slot,
            version: boot_version,
            components,
        } => {
            assert_eq!(boot_slot, slot);
            assert_eq!(boot_version, version);
            assert_eq!(components, 2);
        }
        BootDecision::BootFallback { .. } | BootDecision::Recovery { .. } => unreachable!(),
    }
}

fn assert_v1_active(service: &UpdateService<SimDisk>) {
    assert_eq!(service.active_slot(), Some(Slot::A));
    assert_eq!(service.active_version(), Some(1));
    assert_boot_active(service, Slot::A, 1);
    assert_eq!(read_component(service, Slot::A, 0), V1A);
    assert_eq!(read_component(service, Slot::A, 1), V1B);
}

fn corrupt_marker(disk: &mut SimDisk, marker: &[u8]) -> usize {
    let mut hits = 0usize;
    for sector in &mut disk.working {
        let mut offset = 0usize;
        while offset + marker.len() <= sector.len() {
            if &sector[offset..offset + marker.len()] == marker {
                sector[offset] ^= 0x5a;
                hits += 1;
                offset += marker.len();
            } else {
                offset += 1;
            }
        }
    }
    hits
}

fn scenario_stale_corrupt_and_rejected() {
    let mut service = fresh_v1();
    assert_v1_active(&service);
    assert_eq!(service.staged_slot(), None);
    assert_eq!(
        service.checkpoint(),
        SchemaCheckpoint {
            schema_version: 1,
            serial: 0
        }
    );

    // Expired metadata at stage.
    let expired = signed(&KEY1, meta_full(2, 2, 1, (100, 150), (1, 1, 1), V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&expired, &[V2A, V2B], 200)),
        UpdateError::MetadataExpired
    );
    // Metadata from the future.
    let future = signed(&KEY1, meta_full(2, 2, 1, (250, 900), (1, 1, 1), V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&future, &[V2A, V2B], 200)),
        UpdateError::MetadataFromFuture
    );
    // Stale metadata serial with otherwise valid freshness.
    let stale = signed(&KEY1, meta(2, 1, 1, V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&stale, &[V2A, V2B], 200)),
        UpdateError::StaleMetadata
    );
    // Lower version with a fresh serial is rejected.
    let lower = signed(&KEY1, meta(1, 2, 1, V1A, V1B));
    assert_eq!(
        must_err(service.stage_release(&lower, &[V1A, V1B], 200)),
        UpdateError::RollbackRejected
    );
    // Wrong signer material fails signature verification.
    let bad_signature = signed(&KEY2, meta(2, 2, 1, V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&bad_signature, &[V2A, V2B], 200)),
        UpdateError::InvalidSignature
    );
    // Unsupported boot ABI and schema are signed but rejected by policy.
    let mut bad_abi = meta(2, 2, 1, V2A, V2B);
    bad_abi.boot_abi = 9;
    let bad_abi = signed(&KEY1, bad_abi);
    assert_eq!(
        must_err(service.stage_release(&bad_abi, &[V2A, V2B], 200)),
        UpdateError::UnsupportedBootAbi
    );
    let mut bad_schema = meta_full(2, 2, 1, (100, 1000), (9, 9, 9), V2A, V2B);
    bad_schema.schema_version = 9;
    let bad_schema = signed(&KEY1, bad_schema);
    assert_eq!(
        must_err(service.stage_release(&bad_schema, &[V2A, V2B], 200)),
        UpdateError::UnsupportedSchema
    );
    // Wrong payload count and corrupt payload digest are rejected before staging.
    let valid_v2 = signed(&KEY1, meta(2, 2, 1, V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&valid_v2, &[V2A], 200)),
        UpdateError::InvalidPayloadCount
    );
    let mut corrupt_payload = V2B.to_vec();
    corrupt_payload[0] ^= 0xff;
    let corrupt_slice: &[u8] = &corrupt_payload;
    assert_eq!(
        must_err(service.stage_release(&valid_v2, &[V2A, corrupt_slice], 200)),
        UpdateError::CorruptPayload
    );
    assert_v1_active(&service);
    assert_eq!(service.staged_slot(), None);
    assert_eq!(service.highest_activated_version(), 1);
    assert_eq!(service.highest_metadata_serial(), 1);

    // Valid staging, exact retry resume, and atomic activation.
    let stage = must_ok(service.stage_release(&valid_v2, &[V2A, V2B], 200));
    assert_eq!(stage.slot, Slot::B);
    assert_eq!(stage.version, 2);
    assert_eq!(stage.metadata_serial, 2);
    assert!(!stage.resumed);
    assert_eq!(stage.components, 2);
    let retry = must_ok(service.stage_release(&valid_v2, &[V2A, V2B], 205));
    assert!(retry.resumed);
    assert_eq!(retry.slot, Slot::B);
    assert_eq!(retry.generation, stage.generation);
    let activation = must_ok(service.activate_staged(210));
    assert_eq!(activation.slot, Slot::B);
    assert_eq!(activation.version, 2);
    assert_eq!(activation.previous_slot, Some(Slot::A));
    assert_eq!(activation.previous_version, Some(1));
    assert_eq!(service.active_slot(), Some(Slot::B));
    assert_eq!(service.active_version(), Some(2));
    assert_eq!(service.previous_slot(), Some(Slot::A));
    assert_eq!(service.previous_version(), Some(1));
    assert_boot_active(&service, Slot::B, 2);
    assert_eq!(read_component(&service, Slot::B, 0), V2A);
    assert_eq!(read_component(&service, Slot::B, 1), V2B);

    // Rejected downgrade after activation leaves v2 active.
    let lower_after = signed(&KEY1, meta(1, 3, 1, V1A, V1B));
    assert_eq!(
        must_err(service.stage_release(&lower_after, &[V1A, V1B], 220)),
        UpdateError::RollbackRejected
    );
    assert_eq!(service.active_version(), Some(2));
    assert_eq!(service.staged_slot(), None);

    // Staged update whose metadata expires before activation never becomes active.
    let expiring = signed(&KEY1, meta_full(3, 3, 1, (300, 350), (1, 1, 1), V3A, V3B));
    let staged_v3 = must_ok(service.stage_release(&expiring, &[V3A, V3B], 300));
    assert_eq!(staged_v3.slot, Slot::A);
    assert_eq!(
        must_err(service.activate_staged(360)),
        UpdateError::MetadataExpired
    );
    assert_eq!(service.active_slot(), Some(Slot::B));
    assert_eq!(service.active_version(), Some(2));
    assert_eq!(service.staged_slot(), Some(Slot::A));
    assert_boot_active(&service, Slot::B, 2);
    let recovery = must_ok(service.offline_recover());
    assert!(recovery.discarded_staged);
    assert_eq!(
        recovery.outcome,
        RecoveryOutcome::ActiveVerified {
            slot: Slot::B,
            version: 2
        }
    );
    assert_eq!(service.staged_slot(), None);
    assert_eq!(service.active_version(), Some(2));
}

fn scenario_key_rotation_and_revocation() {
    let mut service = fresh_v1();
    assert_v1_active(&service);

    let rotation =
        must_ok(service.rotate_signing_key(200, KeyRecord::active(2, KEY2, 200, u64::MAX), 260));
    assert_eq!(rotation.new_key_id, 2);
    assert_eq!(rotation.retired_keys, 1);
    assert_eq!(service.key_state(1), Some(KeyState::Retired));
    assert_eq!(service.key_state(2), Some(KeyState::Active));
    // Retired key still verifies an already-installed slot for boot.
    assert_boot_active(&service, Slot::A, 1);
    assert_eq!(read_component(&service, Slot::A, 0), V1A);

    // Retired key cannot authorize a new install.
    let old_key_release = signed(&KEY1, meta(2, 2, 1, V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&old_key_release, &[V2A, V2B], 210)),
        UpdateError::SigningKeyRetired
    );
    // New key metadata issued before its validity start is rejected.
    let early_release = signed(&KEY2, meta_full(2, 2, 2, (190, 1000), (1, 1, 1), V2A, V2B));
    assert_eq!(
        must_err(service.stage_release(&early_release, &[V2A, V2B], 210)),
        UpdateError::SigningKeyNotYetValid
    );
    // New key validly signs v2 and activation succeeds.
    let new_key_release = signed(&KEY2, meta_full(2, 2, 2, (210, 1000), (1, 1, 1), V2A, V2B));
    let _ = must_ok(service.stage_release(&new_key_release, &[V2A, V2B], 210));
    let _ = must_ok(service.activate_staged(220));
    assert_boot_active(&service, Slot::B, 2);
    assert_eq!(service.previous_slot(), Some(Slot::A));

    // Rotate again; key2 becomes Retired but still boots installed v2.
    let rotation2 =
        must_ok(service.rotate_signing_key(230, KeyRecord::active(3, KEY3, 230, u64::MAX), 300));
    assert_eq!(rotation2.new_key_id, 3);
    assert_eq!(rotation2.retired_keys, 1);
    assert_eq!(service.key_state(2), Some(KeyState::Retired));
    assert_eq!(service.key_state(3), Some(KeyState::Active));
    assert_boot_active(&service, Slot::B, 2);

    // Revoking the active slot signer forces verified boot to fall back to v1.
    must_ok(service.revoke_signing_key(2));
    assert_eq!(service.key_state(2), Some(KeyState::Revoked));
    match must_ok(service.verified_boot()) {
        BootDecision::BootFallback {
            slot,
            version,
            components,
            failed_slot,
            failure,
        } => {
            assert_eq!(slot, Slot::A);
            assert_eq!(version, 1);
            assert_eq!(components, 2);
            assert_eq!(failed_slot, Slot::B);
            assert_eq!(failure, UpdateError::SigningKeyRevoked);
        }
        BootDecision::BootActive { .. } | BootDecision::Recovery { .. } => unreachable!(),
    }
    // Revoked signer cannot install a new version.
    let revoked_release = signed(&KEY2, meta_full(3, 3, 2, (230, 1000), (1, 1, 1), V3A, V3B));
    assert_eq!(
        must_err(service.stage_release(&revoked_release, &[V3A, V3B], 240)),
        UpdateError::SigningKeyRevoked
    );
    // A release signed by the new Active key recovers the device to v3.
    let recovered_release = signed(&KEY3, meta_full(3, 3, 3, (240, 1000), (1, 1, 1), V3A, V3B));
    let staged = must_ok(service.stage_release(&recovered_release, &[V3A, V3B], 240));
    assert_eq!(staged.slot, Slot::A);
    let activation = must_ok(service.activate_staged(250));
    assert_eq!(activation.slot, Slot::A);
    assert_eq!(activation.version, 3);
    assert_eq!(service.active_version(), Some(3));
    assert_boot_active(&service, Slot::A, 3);
    assert_eq!(read_component(&service, Slot::A, 0), V3A);
    // Rollback to the revoked-key previous slot is rejected.
    assert_eq!(
        must_err(service.rollback_to_previous(260)),
        UpdateError::SigningKeyRevoked
    );
    assert_eq!(service.active_slot(), Some(Slot::A));
    assert_eq!(service.active_version(), Some(3));

    // Keyring capacity is bounded and rotation failure leaves state unchanged.
    let rotation4 =
        must_ok(service.rotate_signing_key(260, KeyRecord::active(4, KEY4, 260, u64::MAX), 320));
    assert_eq!(rotation4.new_key_id, 4);
    assert_eq!(service.key_count(), 4);
    assert_boot_active(&service, Slot::A, 3);
    assert_eq!(
        must_err(service.rotate_signing_key(270, KeyRecord::active(5, KEY5, 270, u64::MAX), 400)),
        UpdateError::KeyringFull
    );
    assert_eq!(service.key_count(), 4);
    assert_eq!(service.key_state(4), Some(KeyState::Active));
    assert_eq!(service.key_state(5), None);
}

fn scenario_rollback_and_schema_checkpoints() {
    // Compatible rollback before schema migration checkpoint.
    let mut service = fresh_with(
        meta_full(1, 1, 1, (100, 1000), (1, 1, 2), V1A, V1B),
        &[V1A, V1B],
    );
    let v2 = signed(&KEY1, meta_full(2, 2, 1, (120, 1000), (2, 1, 2), V2A, V2B));
    let _ = must_ok(service.stage_release(&v2, &[V2A, V2B], 150));
    let _ = must_ok(service.activate_staged(160));
    assert_eq!(service.active_slot(), Some(Slot::B));
    assert_eq!(
        service.checkpoint(),
        SchemaCheckpoint {
            schema_version: 1,
            serial: 0
        }
    );
    assert_boot_active(&service, Slot::B, 2);
    // Checkpoint not yet migrated to 2, so previous v1 (max schema 2) is compatible.
    let rollback = must_ok(service.rollback_to_previous(170));
    assert_eq!(rollback.from_slot, Slot::B);
    assert_eq!(rollback.from_version, 2);
    assert_eq!(rollback.to_slot, Slot::A);
    assert_eq!(rollback.to_version, 1);
    assert_eq!(service.active_slot(), Some(Slot::A));
    assert_eq!(service.active_version(), Some(1));
    assert_eq!(service.previous_slot(), Some(Slot::B));
    assert_boot_active(&service, Slot::A, 1);
    assert_eq!(read_component(&service, Slot::A, 0), V1A);
    // A second rollback would be a forward jump and is rejected.
    assert_eq!(
        must_err(service.rollback_to_previous(180)),
        UpdateError::RollbackRejected
    );
    assert_eq!(service.active_version(), Some(1));

    // Incompatible rollback after schema checkpoint migration.
    let mut migrated = fresh_v1();
    let v2_strict = signed(&KEY1, meta_full(2, 2, 1, (120, 1000), (2, 1, 2), V2A, V2B));
    let _ = must_ok(migrated.stage_release(&v2_strict, &[V2A, V2B], 150));
    let _ = must_ok(migrated.activate_staged(160));
    assert_eq!(
        migrated.checkpoint(),
        SchemaCheckpoint {
            schema_version: 1,
            serial: 0
        }
    );
    assert_eq!(
        must_ok(migrated.commit_schema_checkpoint(1)),
        SchemaCheckpoint {
            schema_version: 1,
            serial: 0
        }
    );
    assert_eq!(
        must_ok(migrated.commit_schema_checkpoint(2)),
        SchemaCheckpoint {
            schema_version: 2,
            serial: 1
        }
    );
    assert_eq!(
        migrated.checkpoint(),
        SchemaCheckpoint {
            schema_version: 2,
            serial: 1
        }
    );
    assert_boot_active(&migrated, Slot::B, 2);
    assert_eq!(
        must_err(migrated.rollback_to_previous(170)),
        UpdateError::IncompatibleRollback
    );
    assert_eq!(migrated.active_slot(), Some(Slot::B));
    assert_eq!(migrated.active_version(), Some(2));
    assert_eq!(migrated.previous_slot(), Some(Slot::A));
    assert_eq!(
        must_err(migrated.commit_schema_checkpoint(3)),
        UpdateError::IncompatibleSchema
    );
    assert_eq!(
        must_err(migrated.commit_schema_checkpoint(1)),
        UpdateError::CheckpointRegression
    );
    // Staging a downgrade version is rejected with a fresh serial.
    let downgrade = signed(&KEY1, meta(1, 3, 1, V1A, V1B));
    assert_eq!(
        must_err(migrated.stage_release(&downgrade, &[V1A, V1B], 175)),
        UpdateError::RollbackRejected
    );
    // Checkpoint and active selection persist across reopen.
    let disk = migrated.into_device();
    let mut reopened = must_ok(UpdateService::open(disk));
    assert_eq!(
        reopened.checkpoint(),
        SchemaCheckpoint {
            schema_version: 2,
            serial: 1
        }
    );
    assert_boot_active(&reopened, Slot::B, 2);
    assert_eq!(
        must_err(reopened.rollback_to_previous(180)),
        UpdateError::IncompatibleRollback
    );

    // Backward-compatible rollback remains allowed after migration.
    let mut compatible = fresh_with(
        meta_full(1, 1, 1, (100, 1000), (1, 1, 2), V1A, V1B),
        &[V1A, V1B],
    );
    let _ = must_ok(compatible.stage_release(&v2_strict, &[V2A, V2B], 150));
    let _ = must_ok(compatible.activate_staged(160));
    assert_eq!(
        must_ok(compatible.commit_schema_checkpoint(2)),
        SchemaCheckpoint {
            schema_version: 2,
            serial: 1
        }
    );
    let compatible_rollback = must_ok(compatible.rollback_to_previous(170));
    assert_eq!(compatible_rollback.to_version, 1);
    assert_eq!(compatible.active_slot(), Some(Slot::A));
    assert_boot_active(&compatible, Slot::A, 1);
    assert_eq!(read_component(&compatible, Slot::A, 1), V1B);
}

fn scenario_corrupt_payload_and_offline_recovery() {
    // Corrupt staged payload is detected at activation and never becomes active.
    let mut staged = fresh_v1();
    let v2 = signed(&KEY1, meta_full(2, 2, 1, (140, 2000), (1, 1, 1), V2A, V2B));
    let stage = must_ok(staged.stage_release(&v2, &[V2A, V2B], 150));
    assert_eq!(stage.slot, Slot::B);
    let hits = corrupt_marker(staged.device_mut(), V2A);
    assert!(hits > 0);
    assert_eq!(
        must_err(staged.activate_staged(160)),
        UpdateError::CorruptPayload
    );
    assert_eq!(staged.active_slot(), Some(Slot::A));
    assert_eq!(staged.active_version(), Some(1));
    assert_eq!(staged.staged_slot(), Some(Slot::B));
    assert_v1_active(&staged);

    // Corrupt active payload triggers verified-boot fallback and persistent offline recovery.
    let mut active_corrupt = fresh_v1();
    let _ = must_ok(active_corrupt.stage_release(&v2, &[V2A, V2B], 150));
    let _ = must_ok(active_corrupt.activate_staged(160));
    assert_boot_active(&active_corrupt, Slot::B, 2);
    let hits = corrupt_marker(active_corrupt.device_mut(), V2A);
    assert!(hits > 0);
    match must_ok(active_corrupt.verified_boot()) {
        BootDecision::BootFallback {
            slot,
            version,
            components,
            failed_slot,
            failure,
        } => {
            assert_eq!(slot, Slot::A);
            assert_eq!(version, 1);
            assert_eq!(components, 2);
            assert_eq!(failed_slot, Slot::B);
            assert_eq!(failure, UpdateError::CorruptPayload);
        }
        BootDecision::BootActive { .. } | BootDecision::Recovery { .. } => unreachable!(),
    }
    let recovery = must_ok(active_corrupt.offline_recover());
    assert!(recovery.cleared_invalid_slot);
    assert!(!recovery.discarded_staged);
    assert_eq!(
        recovery.outcome,
        RecoveryOutcome::FellBack {
            slot: Slot::A,
            version: 1,
            from_slot: Slot::B,
            failed_version: 2,
            reason: UpdateError::CorruptPayload,
        }
    );
    assert_eq!(active_corrupt.active_slot(), Some(Slot::A));
    assert_eq!(active_corrupt.active_version(), Some(1));
    assert_eq!(active_corrupt.previous_slot(), None);
    assert_eq!(active_corrupt.slot_status(Slot::B), SlotStatus::Empty);
    assert_v1_active(&active_corrupt);
    // Recovery state continues accepting a fresh signed update.
    let v3 = signed(&KEY1, meta_full(3, 3, 1, (200, 2000), (1, 1, 1), V3A, V3B));
    let restage = must_ok(active_corrupt.stage_release(&v3, &[V3A, V3B], 200));
    assert_eq!(restage.slot, Slot::B);
    let reactivate = must_ok(active_corrupt.activate_staged(210));
    assert_eq!(reactivate.slot, Slot::B);
    assert_eq!(reactivate.version, 3);
    assert_boot_active(&active_corrupt, Slot::B, 3);
    assert_eq!(read_component(&active_corrupt, Slot::B, 0), V3A);
    assert_eq!(read_component(&active_corrupt, Slot::B, 1), V3B);

    // Corrupt active payload with no previous slot reports recovery required.
    let mut no_fallback = fresh_v1();
    let hits = corrupt_marker(no_fallback.device_mut(), V1B);
    assert!(hits > 0);
    match must_ok(no_fallback.verified_boot()) {
        BootDecision::Recovery {
            failed_slot,
            failure,
        } => {
            assert_eq!(failed_slot, Some(Slot::A));
            assert_eq!(failure, UpdateError::CorruptPayload);
        }
        BootDecision::BootActive { .. } | BootDecision::BootFallback { .. } => unreachable!(),
    }
    let failed_recovery = must_ok(no_fallback.offline_recover());
    assert_eq!(
        failed_recovery.outcome,
        RecoveryOutcome::RecoveryRequired {
            reason: UpdateError::CorruptPayload,
        }
    );
    assert!(!failed_recovery.cleared_invalid_slot);
}

fn scenario_interruptions() -> (u32, u32, u32) {
    let baseline = fresh_v1();
    let baseline_durable = baseline.into_device().durable;
    let v2 = signed(&KEY1, meta_full(2, 2, 1, (190, 2000), (1, 1, 1), V2A, V2B));

    // Probe full update flush count without a crash.
    let mut probe = open_from_durable(&baseline_durable, None);
    let probe_stage = must_ok(probe.stage_release(&v2, &[V2A, V2B], 200));
    assert_eq!(probe_stage.slot, Slot::B);
    assert_eq!(probe_stage.metadata_serial, 2);
    let probe_activation = must_ok(probe.activate_staged(210));
    assert_eq!(probe_activation.slot, Slot::B);
    assert_eq!(probe_activation.version, 2);
    let probe_disk = probe.into_device();
    let total_flushes = probe_disk.flush_calls;
    assert_eq!(total_flushes, 8);

    let mut crash_cases = 0u32;
    let mut target = 1u32;
    while target <= total_flushes {
        let mut kind = 0u8;
        while kind < 2 {
            let plan = if kind == 0 {
                CrashPlan::BeforeFlush(target)
            } else {
                CrashPlan::AfterFlush(target)
            };
            let mut crashed_service = open_from_durable(&baseline_durable, Some(plan));
            let _ = crashed_service.stage_release(&v2, &[V2A, V2B], 200);
            let _ = crashed_service.activate_staged(210);
            let crashed_disk = crashed_service.into_device();
            assert!(crashed_disk.crashed);
            let mut recovered = open_from_durable(&crashed_disk.durable, None);
            let recovery = must_ok(recovered.offline_recover());
            let boot = must_ok(recovered.verified_boot());
            let (slot, version) = match boot {
                BootDecision::BootActive { slot, version, .. } => (slot, version),
                BootDecision::BootFallback { .. } | BootDecision::Recovery { .. } => unreachable!(),
            };
            assert!(version == 1 || version == 2);
            if version == 1 {
                assert_eq!(slot, Slot::A);
                assert_eq!(read_component(&recovered, Slot::A, 0), V1A);
                assert_eq!(read_component(&recovered, Slot::A, 1), V1B);
                assert_eq!(recovered.slot_status(Slot::B), SlotStatus::Empty);
            } else {
                assert_eq!(slot, Slot::B);
                assert_eq!(read_component(&recovered, Slot::B, 0), V2A);
                assert_eq!(read_component(&recovered, Slot::B, 1), V2B);
                assert_eq!(recovered.slot_status(Slot::A), SlotStatus::Previous);
            }
            match recovery.outcome {
                RecoveryOutcome::ActiveVerified {
                    slot: recovery_slot,
                    version: recovery_version,
                } => {
                    assert_eq!(recovery_slot, slot);
                    assert_eq!(recovery_version, version);
                }
                RecoveryOutcome::FellBack { .. } | RecoveryOutcome::RecoveryRequired { .. } => {
                    unreachable!()
                }
            }
            assert_eq!(recovered.staged_slot(), None);
            crash_cases += 1;
            kind += 1;
        }
        target += 1;
    }

    // Explicit activation-only boundary mapping: commit only after the second flush.
    let mut staged_probe = open_from_durable(&baseline_durable, None);
    let _ = must_ok(staged_probe.stage_release(&v2, &[V2A, V2B], 200));
    let staged_durable = staged_probe.into_device().durable;
    let activation_plans = [
        (CrashPlan::BeforeFlush(1), Slot::A, 1u64),
        (CrashPlan::AfterFlush(1), Slot::A, 1),
        (CrashPlan::BeforeFlush(2), Slot::A, 1),
        (CrashPlan::AfterFlush(2), Slot::B, 2),
    ];
    let mut activation_boundaries = 0u32;
    let mut index = 0usize;
    while index < activation_plans.len() {
        let (plan, expected_slot, expected_version) = activation_plans[index];
        let mut service = open_from_durable(&staged_durable, Some(plan));
        let _ = service.activate_staged(210);
        let crashed_disk = service.into_device();
        assert!(crashed_disk.crashed);
        let reopened = open_from_durable(&crashed_disk.durable, None);
        assert_eq!(reopened.active_slot(), Some(expected_slot));
        assert_eq!(reopened.active_version(), Some(expected_version));
        assert_boot_active(&reopened, expected_slot, expected_version);
        if expected_version == 2 {
            assert_eq!(read_component(&reopened, expected_slot, 0), V2A);
            assert_eq!(read_component(&reopened, expected_slot, 1), V2B);
        } else {
            assert_eq!(read_component(&reopened, expected_slot, 0), V1A);
        }
        activation_boundaries += 1;
        index += 1;
    }

    // One recovered case demonstrates continued installs after interruption.
    let mut follow_up = open_from_durable(&baseline_durable, Some(CrashPlan::AfterFlush(4)));
    let _ = follow_up.stage_release(&v2, &[V2A, V2B], 200);
    let crashed_follow_up = follow_up.into_device();
    let mut recovered_follow_up = open_from_durable(&crashed_follow_up.durable, None);
    let _ = must_ok(recovered_follow_up.offline_recover());
    let v3 = signed(&KEY1, meta_full(3, 3, 1, (300, 3000), (1, 1, 1), V3A, V3B));
    let _ = must_ok(recovered_follow_up.stage_release(&v3, &[V3A, V3B], 300));
    let _ = must_ok(recovered_follow_up.activate_staged(310));
    assert_boot_active(&recovered_follow_up, Slot::B, 3);
    assert_eq!(read_component(&recovered_follow_up, Slot::B, 0), V3A);
    assert_eq!(read_component(&recovered_follow_up, Slot::B, 1), V3B);

    (total_flushes * 2, crash_cases, activation_boundaries)
}

fn rewrite_state_entry(
    service: UpdateService<SimDisk>,
    transform: fn(&mut [u8]) -> usize,
) -> SimDisk {
    let device = service.into_device();
    let mut block = must_block_ok(BlockService::open(device));
    let mut buffer = [0u8; 1024];
    let length = must_block_ok(block.read_entry(1, &mut buffer));
    let new_length = transform(&mut buffer[..length]);
    let _ = must_block_ok(block.publish_entry(1, &buffer[..new_length]));
    block.into_device()
}

fn scenario_state_envelope_and_fixture() {
    assert_test_fixture();

    // Unformatted device is rejected explicitly.
    let blank = SimDisk::new(SCRATCH_SECTORS as usize);
    assert_eq!(
        must_err(UpdateService::open(blank)),
        UpdateError::NotFormatted
    );

    // A corrupted state payload fails closed even though the block checksum is valid.
    let service = fresh_v1();
    let corrupt_disk = rewrite_state_entry(service, |bytes| {
        bytes[0] ^= 0xff;
        bytes.len()
    });
    assert_eq!(
        must_err(UpdateService::open(corrupt_disk)),
        UpdateError::CorruptState
    );

    // Unsupported state schema is rejected explicitly with a recomputed trailing checksum.
    let service = fresh_v1();
    let future_schema_disk = rewrite_state_entry(service, |bytes| {
        bytes[8..12].copy_from_slice(&9u32.to_le_bytes());
        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let checksum = Sha256::digest(&bytes[..16 + payload_len]);
        bytes[16 + payload_len..16 + payload_len + 32].copy_from_slice(&checksum);
        bytes.len()
    });
    assert_eq!(
        must_err(UpdateService::open(future_schema_disk)),
        UpdateError::UnsupportedStateSchema
    );

    // Bad bootstrap keys fail closed.
    let disk = SimDisk::new(SCRATCH_SECTORS as usize);
    assert_eq!(
        must_err(UpdateService::format(
            disk,
            &[KeyRecord::active(1, [0u8; 32], 0, 10)]
        )),
        UpdateError::InvalidKey
    );
    let disk = SimDisk::new(SCRATCH_SECTORS as usize);
    assert_eq!(
        must_err(UpdateService::format(
            disk,
            &[
                KeyRecord::active(1, KEY1, 0, 10),
                KeyRecord::active(1, KEY2, 0, 10),
            ]
        )),
        UpdateError::DuplicateKeyId
    );
    let disk = SimDisk::new(SCRATCH_SECTORS as usize);
    assert_eq!(
        must_err(UpdateService::format(disk, &[])),
        UpdateError::InvalidArgument
    );

    // Formatting a fresh device directly via block scratch is also readable.
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    let _ = must_block_ok(format_scratch(&mut disk));
    let mut service = fresh_v1();
    assert_v1_active(&service);
    let stage: StageReceipt = must_ok(service.stage_release(
        &signed(&KEY1, meta_full(2, 2, 1, (100, 1000), (1, 1, 1), V2A, V2B)),
        &[V2A, V2B],
        200,
    ));
    assert_eq!(stage.slot, Slot::B);
}

fn scenario_second_component_corruption_and_recovery() {
    // Corrupt second active payload still triggers fallback and persists recovery.
    let mut service = fresh_v1();
    let v2 = signed(&KEY1, meta_full(2, 2, 1, (150, 2000), (1, 1, 1), V2A, V2B));
    let _ = must_ok(service.stage_release(&v2, &[V2A, V2B], 160));
    let _ = must_ok(service.activate_staged(170));
    assert_boot_active(&service, Slot::B, 2);
    let hits = corrupt_marker(service.device_mut(), V2B);
    assert!(hits > 0);
    match must_ok(service.verified_boot()) {
        BootDecision::BootFallback {
            slot,
            version,
            components,
            failed_slot,
            failure,
        } => {
            assert_eq!(slot, Slot::A);
            assert_eq!(version, 1);
            assert_eq!(components, 2);
            assert_eq!(failed_slot, Slot::B);
            assert_eq!(failure, UpdateError::CorruptPayload);
        }
        BootDecision::BootActive { .. } | BootDecision::Recovery { .. } => unreachable!(),
    }
    let recovery = must_ok(service.offline_recover());
    assert!(recovery.cleared_invalid_slot);
    assert!(!recovery.discarded_staged);
    assert_eq!(
        recovery.outcome,
        RecoveryOutcome::FellBack {
            slot: Slot::A,
            version: 1,
            from_slot: Slot::B,
            failed_version: 2,
            reason: UpdateError::CorruptPayload,
        }
    );
    assert_v1_active(&service);
    assert_eq!(service.previous_slot(), None);
    assert_eq!(service.slot_status(Slot::B), SlotStatus::Empty);
    let disk = service.into_device();
    let reopened = must_ok(UpdateService::open(disk));
    assert_v1_active(&reopened);

    // Corrupt second staged payload is detected at activation and discarded.
    let mut staged = fresh_v1();
    let _ = must_ok(staged.stage_release(&v2, &[V2A, V2B], 160));
    let hits = corrupt_marker(staged.device_mut(), V2B);
    assert!(hits > 0);
    assert_eq!(
        must_err(staged.activate_staged(170)),
        UpdateError::CorruptPayload
    );
    assert_v1_active(&staged);
    assert_eq!(staged.staged_slot(), Some(Slot::B));
    let discard = must_ok(staged.offline_recover());
    assert!(discard.discarded_staged);
    assert_eq!(
        discard.outcome,
        RecoveryOutcome::ActiveVerified {
            slot: Slot::A,
            version: 1,
        }
    );
    assert_eq!(staged.slot_status(Slot::B), SlotStatus::Empty);
}

fn scenario_revoked_signer_recovery_and_key_validation() {
    let mut service = must_ok(UpdateService::format(
        SimDisk::new(SCRATCH_SECTORS as usize),
        &[key1(), KeyRecord::active(2, KEY2, 0, u64::MAX)],
    ));
    let v1 = signed(&KEY1, meta(1, 1, 1, V1A, V1B));
    let _ = must_ok(service.stage_release(&v1, &[V1A, V1B], 100));
    let _ = must_ok(service.activate_staged(110));
    let v2 = signed(&KEY2, meta_full(2, 2, 2, (150, 2000), (1, 1, 1), V2A, V2B));
    let _ = must_ok(service.stage_release(&v2, &[V2A, V2B], 160));
    let _ = must_ok(service.activate_staged(170));
    assert_boot_active(&service, Slot::B, 2);
    must_ok(service.revoke_signing_key(2));
    match must_ok(service.verified_boot()) {
        BootDecision::BootFallback {
            slot,
            version,
            failed_slot,
            failure,
            ..
        } => {
            assert_eq!(slot, Slot::A);
            assert_eq!(version, 1);
            assert_eq!(failed_slot, Slot::B);
            assert_eq!(failure, UpdateError::SigningKeyRevoked);
        }
        BootDecision::BootActive { .. } | BootDecision::Recovery { .. } => unreachable!(),
    }
    let recovery = must_ok(service.offline_recover());
    assert!(!recovery.cleared_invalid_slot);
    assert!(!recovery.discarded_staged);
    assert_eq!(
        recovery.outcome,
        RecoveryOutcome::FellBack {
            slot: Slot::A,
            version: 1,
            from_slot: Slot::B,
            failed_version: 2,
            reason: UpdateError::SigningKeyRevoked,
        }
    );
    assert_v1_active(&service);
    assert_eq!(service.slot_status(Slot::B), SlotStatus::Empty);
    let v3 = signed(&KEY1, meta_full(3, 3, 1, (200, 2000), (1, 1, 1), V3A, V3B));
    let stage = must_ok(service.stage_release(&v3, &[V3A, V3B], 200));
    assert_eq!(stage.slot, Slot::B);
    let _ = must_ok(service.activate_staged(210));
    assert_boot_active(&service, Slot::B, 3);

    // Rotation validation failures leave the keyring unchanged.
    let mut service = fresh_v1();
    assert_eq!(
        must_err(service.rotate_signing_key(
            200,
            KeyRecord::active(2, [0u8; 32], 0, u64::MAX),
            300,
        )),
        UpdateError::InvalidKey
    );
    assert_eq!(
        must_err(service.rotate_signing_key(200, KeyRecord::retired(2, KEY2, 0, u64::MAX), 300,)),
        UpdateError::InvalidKey
    );
    assert_eq!(
        must_err(service.rotate_signing_key(200, KeyRecord::active(2, KEY2, 300, u64::MAX), 400,)),
        UpdateError::InvalidKey
    );
    assert_eq!(
        must_err(service.rotate_signing_key(200, KeyRecord::active(2, KEY2, 200, 200), 300,)),
        UpdateError::InvalidKey
    );
    assert_eq!(
        must_err(service.rotate_signing_key(200, KeyRecord::active(1, KEY2, 0, u64::MAX), 300,)),
        UpdateError::DuplicateKeyId
    );
    assert_eq!(
        must_err(service.rotate_signing_key(200, KeyRecord::active(2, KEY2, 0, u64::MAX), 200,)),
        UpdateError::InvalidArgument
    );
    assert_eq!(service.key_count(), 1);
    assert_eq!(service.key_state(1), Some(KeyState::Active));
    assert_eq!(service.key_state(2), None);
    let mut old_key = format_fresh(KeyRecord::active(1, KEY1, 250, 1000));
    assert_eq!(
        must_err(old_key.rotate_signing_key(200, KeyRecord::active(2, KEY2, 0, 1000), 220,)),
        UpdateError::InvalidArgument
    );
    assert_eq!(old_key.key_count(), 1);

    // Revocation is idempotent and unknown key ids fail explicitly.
    let mut service = fresh_v1();
    assert_eq!(
        must_err(service.revoke_signing_key(9)),
        UpdateError::SigningKeyNotFound
    );
    must_ok(service.revoke_signing_key(1));
    assert_eq!(service.key_state(1), Some(KeyState::Revoked));
    must_ok(service.revoke_signing_key(1));
    assert_eq!(service.key_count(), 1);

    // Fresh volume error paths and checkpoint bounds.
    let mut empty = format_fresh(key1());
    assert_eq!(
        must_err(empty.activate_staged(110)),
        UpdateError::NoStagedUpdate
    );
    assert_eq!(
        must_err(empty.rollback_to_previous(110)),
        UpdateError::NoPreviousSlot
    );
    assert_eq!(
        must_err(empty.commit_schema_checkpoint(1)),
        UpdateError::NoActiveRelease
    );
    let mut buffer = [0u8; 32];
    assert_eq!(
        must_err(empty.read_verified_component(Slot::A, 0, &mut buffer)),
        UpdateError::NoActiveRelease
    );
    let mut service = fresh_v1();
    assert_eq!(
        must_err(service.activate_staged(120)),
        UpdateError::NoStagedUpdate
    );
    assert_eq!(
        must_err(service.rollback_to_previous(120)),
        UpdateError::NoPreviousSlot
    );
    assert_eq!(
        must_err(service.commit_schema_checkpoint(5)),
        UpdateError::UnsupportedSchema
    );
    assert_eq!(
        must_err(service.commit_schema_checkpoint(0)),
        UpdateError::CheckpointRegression
    );
}

fn scenario_resume_after_interrupted_payload_write() {
    let baseline = fresh_v1();
    let baseline_durable = baseline.into_device().durable;
    let v2 = signed(&KEY1, meta_full(2, 2, 1, (190, 2000), (1, 1, 1), V2A, V2B));
    let mut crashed = open_from_durable(&baseline_durable, Some(CrashPlan::BeforeFlush(3)));
    assert_eq!(
        must_err(crashed.stage_release(&v2, &[V2A, V2B], 200)),
        UpdateError::Device(BlockError::Io)
    );
    let durable = crashed.into_device().durable;
    let mut resumed = open_from_durable(&durable, None);
    assert_eq!(resumed.staged_slot(), Some(Slot::B));
    assert_eq!(resumed.active_version(), Some(1));
    let receipt = must_ok(resumed.stage_release(&v2, &[V2A, V2B], 205));
    assert!(receipt.resumed);
    assert_eq!(receipt.slot, Slot::B);
    assert_eq!(receipt.version, 2);
    let activation = must_ok(resumed.activate_staged(210));
    assert_eq!(activation.slot, Slot::B);
    assert_eq!(activation.version, 2);
    assert_boot_active(&resumed, Slot::B, 2);
    assert_eq!(read_component(&resumed, Slot::B, 0), V2A);
    assert_eq!(read_component(&resumed, Slot::B, 1), V2B);
}

#[test]
fn update_drill() {
    scenario_state_envelope_and_fixture();
    scenario_stale_corrupt_and_rejected();
    scenario_key_rotation_and_revocation();
    scenario_rollback_and_schema_checkpoints();
    scenario_corrupt_payload_and_offline_recovery();
    let (crash_plans, crash_cases, activation_boundaries) = scenario_interruptions();
    println!(
        "UPDATE_DRILL status=pass qualification=software_fixture physical_update=blocked \
         crash_plans={crash_plans} crash_cases={crash_cases} \
         activation_boundaries={activation_boundaries} stale_metadata=1 corrupt_payload=1 \
         offline_recovery=1 key_rotation=1 compatible_rollback=1 rejected_rollback=1 \
         rejected_version_never_active=1 fixture={CLASSIFICATION}"
    );
}

#[test]
fn update_regressions() {
    scenario_second_component_corruption_and_recovery();
    scenario_revoked_signer_recovery_and_key_validation();
    scenario_resume_after_interrupted_payload_write();
}
