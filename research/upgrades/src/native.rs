//! Deterministic native storage-migration harness over STORE and UPDATE services.
//!
//! A host `SimDisk` delivers durability at explicit `flush` boundaries, matching
//! `services/block`'s two-boundary copy-on-write publish. The harness relocates a
//! branch with STORE `export_branch`/`restore_into_clean`, then advances the UPDATE
//! schema checkpoint, injecting interruption at every publish boundary and comparing
//! each observed transition with the abstract migration model.

use core::cell::RefCell;
use core::fmt;
use std::collections::BTreeSet;
use std::rc::Rc;

use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_boot_handoff::sha256::Sha256;
use auxos_storage_service::{
    BranchId, DomainId, MAX_CHUNK_BYTES, MAX_EXPORT_BYTES, MAX_OBJECT_CHUNKS, MAX_OBJECTS,
    StorageError, StorageService,
};
use auxos_update_service::{
    BootDecision, ComponentDescriptor, KeyRecord, MAX_COMPONENTS, ReleaseMetadata,
    SUPPORTED_BOOT_ABI, UpdateError, UpdateService, sign_release,
};

use crate::model::{
    Action, Fault, MIGRATION_SCHEMA_V1, MIGRATION_SCHEMA_V2, MODEL_ACTION_COUNT, MODEL_FAULT_COUNT,
    MODEL_PHASE_COUNT, ModelObservation, ModelState, Phase, StepResult, TargetPresence,
    recovery_action,
};

pub const MIGRATION_DOMAIN: DomainId = 7;
pub const MIGRATION_BRANCH: BranchId = 1;
pub const MIGRATION_NOW: u64 = 10;
pub const GAP_IDS: [&str; 2] = [
    "inplace_storage_schema_v2_unimplemented",
    "migration_coordinator_and_idempotent_resume_missing",
];

/// Test-only deterministic storage master key. Never use on real devices.
const TEST_MASTER_KEY: [u8; 32] = [0x5a; 32];
/// Test-only deterministic UPDATE signing key. Never use for releases.
const TEST_UPDATE_KEY: [u8; 32] = [0x11; 32];
const V1_PAYLOAD: &[u8] = b"auxos-upgrade-v1-component-payload";
const V2_PAYLOAD: &[u8] = b"auxos-upgrade-v2-component-payload";
const OBJECT_COUNTS: [usize; 4] = [0, 1, 2, 4];

type SectorBuf = [u8; SECTOR_SIZE];

#[derive(Debug, Clone)]
pub struct MigrationError {
    message: String,
}

impl MigrationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MigrationError {}

pub type MigResult<T> = Result<T, MigrationError>;

fn error<T>(message: impl Into<String>) -> MigResult<T> {
    Err(MigrationError::new(message))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPlan {
    BeforeFlush(u32),
    AfterFlush(u32),
}

#[derive(Debug)]
struct DiskState {
    working: Vec<SectorBuf>,
    durable: Vec<SectorBuf>,
}

#[derive(Debug, Clone)]
pub struct DiskProbe {
    state: Rc<RefCell<DiskState>>,
}

impl DiskProbe {
    pub fn durable(&self) -> Vec<SectorBuf> {
        self.state.borrow().durable.clone()
    }
}

#[derive(Debug)]
pub struct SimDisk {
    state: Rc<RefCell<DiskState>>,
    flush_calls: u32,
    crash: Option<CrashPlan>,
    crashed: bool,
}

impl SimDisk {
    pub fn new_zero(sectors: usize) -> (Self, DiskProbe) {
        let zero = [0u8; SECTOR_SIZE];
        let sectors_vec = vec![zero; sectors];
        let state = Rc::new(RefCell::new(DiskState {
            working: sectors_vec.clone(),
            durable: sectors_vec,
        }));
        (
            Self {
                state: Rc::clone(&state),
                flush_calls: 0,
                crash: None,
                crashed: false,
            },
            DiskProbe { state },
        )
    }

    pub fn from_durable(durable: &[SectorBuf], crash: Option<CrashPlan>) -> (Self, DiskProbe) {
        let state = Rc::new(RefCell::new(DiskState {
            working: durable.to_vec(),
            durable: durable.to_vec(),
        }));
        (
            Self {
                state: Rc::clone(&state),
                flush_calls: 0,
                crash,
                crashed: false,
            },
            DiskProbe { state },
        )
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.state.borrow().working.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut SectorBuf) -> Result<(), BlockError> {
        let state = self.state.borrow();
        let Some(value) = state.working.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
        if self.crashed {
            return Err(BlockError::Io);
        }
        let mut state = self.state.borrow_mut();
        let Some(slot) = state.working.get_mut(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *slot = *data;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.flush_calls = self.flush_calls.saturating_add(1);
        let target = self.flush_calls;
        match self.crash {
            Some(CrashPlan::BeforeFlush(boundary)) if boundary == target => {
                self.crashed = true;
                Err(BlockError::Io)
            }
            Some(CrashPlan::AfterFlush(boundary)) if boundary == target => {
                {
                    let mut state = self.state.borrow_mut();
                    let working = state.working.clone();
                    state.durable = working;
                }
                self.crashed = true;
                Err(BlockError::Io)
            }
            _ => {
                let mut state = self.state.borrow_mut();
                let working = state.working.clone();
                state.durable = working;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckObject {
    pub id: u64,
    pub name: Vec<u8>,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Fixture {
    pub source_durable: Vec<SectorBuf>,
    pub clean_target_durable: Vec<SectorBuf>,
    pub update_durable: Vec<SectorBuf>,
    pub acknowledged: Vec<AckObject>,
}

fn object_content(index: usize) -> Vec<u8> {
    let length = match index {
        0 => 17,
        1 => 128,
        2 => 257,
        _ => 384,
    };
    (0..length)
        .map(|offset| ((index * 53 + offset * 17 + 9) % 251) as u8)
        .collect()
}

struct ReleaseSpec {
    version: u64,
    serial: u64,
    issued_at: u64,
    expires_at: u64,
    schema_version: u32,
    min_schema: u32,
    max_schema: u32,
}

fn build_metadata(spec: ReleaseSpec, payload: &[u8]) -> MigResult<ReleaseMetadata> {
    let length = match u32::try_from(payload.len()) {
        Ok(value) => value,
        Err(_) => return error("payload length overflow"),
    };
    let mut components = [ComponentDescriptor::empty(); MAX_COMPONENTS];
    components[0] = ComponentDescriptor::new(1, spec.version, length, Sha256::digest(payload));
    Ok(ReleaseMetadata {
        version: spec.version,
        metadata_serial: spec.serial,
        issued_at: spec.issued_at,
        expires_at: spec.expires_at,
        key_id: 1,
        boot_abi: SUPPORTED_BOOT_ABI,
        schema_version: spec.schema_version,
        min_schema: spec.min_schema,
        max_schema: spec.max_schema,
        component_count: 1,
        components,
    })
}

fn build_update_durable() -> MigResult<Vec<SectorBuf>> {
    let (disk, probe) = SimDisk::new_zero(SCRATCH_SECTORS as usize);
    let key = KeyRecord::active(1, TEST_UPDATE_KEY, 0, 1000);
    let mut update = match UpdateService::format(disk, &[key]) {
        Ok(value) => value,
        Err(e) => return error(format!("update format failed: {e}")),
    };
    let meta_v1 = build_metadata(
        ReleaseSpec {
            version: 1,
            serial: 1,
            issued_at: 1,
            expires_at: 1000,
            schema_version: 1,
            min_schema: 1,
            max_schema: 1,
        },
        V1_PAYLOAD,
    )?;
    let signed_v1 = match sign_release(&TEST_UPDATE_KEY, meta_v1) {
        Ok(value) => value,
        Err(e) => return error(format!("v1 sign failed: {e}")),
    };
    if let Err(e) = update.stage_release(&signed_v1, &[V1_PAYLOAD], 2) {
        return error(format!("v1 stage failed: {e}"));
    }
    if let Err(e) = update.activate_staged(2) {
        return error(format!("v1 activate failed: {e}"));
    }
    let meta_v2 = build_metadata(
        ReleaseSpec {
            version: 2,
            serial: 2,
            issued_at: 2,
            expires_at: 1000,
            schema_version: 2,
            min_schema: 1,
            max_schema: 2,
        },
        V2_PAYLOAD,
    )?;
    let signed_v2 = match sign_release(&TEST_UPDATE_KEY, meta_v2) {
        Ok(value) => value,
        Err(e) => return error(format!("v2 sign failed: {e}")),
    };
    if let Err(e) = update.stage_release(&signed_v2, &[V2_PAYLOAD], 3) {
        return error(format!("v2 stage failed: {e}"));
    }
    if let Err(e) = update.activate_staged(3) {
        return error(format!("v2 activate failed: {e}"));
    }
    let _device = update.into_device();
    Ok(probe.durable())
}

fn build_source_durable(ack_count: usize) -> MigResult<(Vec<SectorBuf>, Vec<AckObject>)> {
    if ack_count > MAX_OBJECTS {
        return error("acknowledged object count exceeds MAX_OBJECTS");
    }
    let (mut disk, probe) = SimDisk::new_zero(SCRATCH_SECTORS as usize);
    if let Err(e) = format_scratch(&mut disk) {
        return error(format!("source format failed: {e}"));
    }
    let mut store = match StorageService::open(disk, &TEST_MASTER_KEY) {
        Ok(value) => value,
        Err(e) => return error(format!("source open failed: {e}")),
    };
    if let Err(e) = store.create_domain(MIGRATION_DOMAIN) {
        return error(format!("source create_domain failed: {e}"));
    }
    if let Err(e) = store.create_branch(MIGRATION_DOMAIN, MIGRATION_BRANCH) {
        return error(format!("source create_branch failed: {e}"));
    }
    let mut acknowledged = Vec::with_capacity(ack_count);
    for index in 0..ack_count {
        let name = format!("obj-{index}").into_bytes();
        let content = object_content(index);
        let id = match store.put_object(MIGRATION_DOMAIN, MIGRATION_BRANCH, &name, &content) {
            Ok(value) => value,
            Err(e) => return error(format!("source put_object failed: {e}")),
        };
        acknowledged.push(AckObject { id, name, content });
    }
    let _device = store.into_device();
    Ok((probe.durable(), acknowledged))
}

fn build_clean_target_durable() -> MigResult<Vec<SectorBuf>> {
    let (mut disk, probe) = SimDisk::new_zero(SCRATCH_SECTORS as usize);
    if let Err(e) = format_scratch(&mut disk) {
        return error(format!("target format failed: {e}"));
    }
    Ok(probe.durable())
}

pub fn build_fixture(ack_count: usize) -> MigResult<Fixture> {
    let (source_durable, acknowledged) = build_source_durable(ack_count)?;
    let clean_target_durable = build_clean_target_durable()?;
    let update_durable = build_update_durable()?;
    Ok(Fixture {
        source_durable,
        clean_target_durable,
        update_durable,
        acknowledged,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeResult {
    Ok,
    ErrDeviceIo,
}

impl NativeResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ErrDeviceIo => "err_device_io",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetObservation {
    Clean,
    Restored,
    Partial,
    Error,
}

impl TargetObservation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Restored => "Restored",
            Self::Partial => "Partial",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedState {
    pub target_presence: TargetObservation,
    pub target_object_count: usize,
    pub target_exact: bool,
    pub source_ack_intact: bool,
    pub source_object_count: usize,
    pub checkpoint_schema: u32,
    pub active_version: u64,
    pub boot_active_v2: bool,
    pub rollback_to_v1_allowed: bool,
    pub acknowledged_objects_lost: usize,
}

fn object_matches(store: &StorageService<SimDisk>, object: &AckObject) -> bool {
    match store.object_id_by_name(MIGRATION_DOMAIN, MIGRATION_BRANCH, &object.name) {
        Ok(id) if id == object.id => {}
        _ => return false,
    }
    let mut buffer = vec![0u8; MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS];
    match store.read_object(MIGRATION_DOMAIN, MIGRATION_BRANCH, object.id, &mut buffer) {
        Ok(length) => length == object.content.len() && buffer[..length] == object.content[..],
        Err(_) => false,
    }
}

fn observe_state(
    source_durable: &[SectorBuf],
    target_durable: &[SectorBuf],
    update_durable: &[SectorBuf],
    acknowledged: &[AckObject],
) -> MigResult<ObservedState> {
    let (source_disk, _) = SimDisk::from_durable(source_durable, None);
    let source = match StorageService::open(source_disk, &TEST_MASTER_KEY) {
        Ok(value) => value,
        Err(e) => return error(format!("source reopen failed: {e}")),
    };
    let source_count = source
        .branch_object_count(MIGRATION_DOMAIN, MIGRATION_BRANCH)
        .unwrap_or_default();
    let source_matches: Vec<bool> = acknowledged
        .iter()
        .map(|object| object_matches(&source, object))
        .collect();
    let source_ack_intact =
        source_count == acknowledged.len() && source_matches.iter().all(|value| *value);

    let (target_disk, _) = SimDisk::from_durable(target_durable, None);
    let target = match StorageService::open(target_disk, &TEST_MASTER_KEY) {
        Ok(value) => value,
        Err(e) => return error(format!("target reopen failed: {e}")),
    };
    let branch_present = match target.branch_object_count(MIGRATION_DOMAIN, MIGRATION_BRANCH) {
        Ok(count) => Some(count),
        Err(StorageError::BranchNotFound) => None,
        Err(e) => return error(format!("target branch observation failed: {e}")),
    };
    let target_object_count = branch_present.unwrap_or(0);
    let target_matches: Vec<bool> = acknowledged
        .iter()
        .map(|object| branch_present.is_some() && object_matches(&target, object))
        .collect();
    let target_presence = match branch_present {
        None => TargetObservation::Clean,
        Some(_) => {
            if target_object_count == acknowledged.len()
                && target_matches.iter().all(|value| *value)
            {
                TargetObservation::Restored
            } else {
                TargetObservation::Partial
            }
        }
    };
    let target_exact = matches!(
        target_presence,
        TargetObservation::Clean | TargetObservation::Restored
    );

    let mut acknowledged_objects_lost = 0usize;
    for (index, _) in acknowledged.iter().enumerate() {
        let in_source = source_matches[index];
        let in_target = target_presence == TargetObservation::Restored && target_matches[index];
        if !in_source && !in_target {
            acknowledged_objects_lost += 1;
        }
    }

    let (update_disk, _) = SimDisk::from_durable(update_durable, None);
    let update = match UpdateService::open(update_disk) {
        Ok(value) => value,
        Err(e) => return error(format!("update reopen failed: {e}")),
    };
    let checkpoint_schema = update.checkpoint().schema_version;
    let active_version = update.active_version().unwrap_or(0);
    let boot_active_v2 = matches!(
        update.verified_boot(),
        Ok(BootDecision::BootActive { version, .. })
            if version == MIGRATION_SCHEMA_V2 as u64
    );
    let (rollback_disk, _) = SimDisk::from_durable(update_durable, None);
    let mut rollback = match UpdateService::open(rollback_disk) {
        Ok(value) => value,
        Err(e) => return error(format!("rollback observation open failed: {e}")),
    };
    let rollback_to_v1_allowed = match rollback.rollback_to_previous(MIGRATION_NOW) {
        Ok(_) => true,
        Err(UpdateError::IncompatibleRollback) => false,
        Err(e) => return error(format!("unexpected rollback observation: {e}")),
    };

    Ok(ObservedState {
        target_presence,
        target_object_count,
        target_exact,
        source_ack_intact,
        source_object_count: source_count,
        checkpoint_schema,
        active_version,
        boot_active_v2,
        rollback_to_v1_allowed,
        acknowledged_objects_lost,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashAction {
    None,
    Restore(Fault),
    Checkpoint(Fault),
}

impl CrashAction {
    pub const fn action_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Restore(_) => "Restore",
            Self::Checkpoint(_) => "CommitCheckpoint",
        }
    }

    pub const fn fault(self) -> Option<Fault> {
        match self {
            Self::None => None,
            Self::Restore(fault) | Self::Checkpoint(fault) => Some(fault),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScenarioSpec {
    pub name: &'static str,
    pub crash: CrashAction,
}

pub const SCENARIOS: [ScenarioSpec; 9] = [
    ScenarioSpec {
        name: "clean",
        crash: CrashAction::None,
    },
    ScenarioSpec {
        name: "restore_before_flush_1",
        crash: CrashAction::Restore(Fault::BeforeFlush1),
    },
    ScenarioSpec {
        name: "restore_after_flush_1",
        crash: CrashAction::Restore(Fault::AfterFlush1),
    },
    ScenarioSpec {
        name: "restore_before_flush_2",
        crash: CrashAction::Restore(Fault::BeforeFlush2),
    },
    ScenarioSpec {
        name: "restore_after_flush_2",
        crash: CrashAction::Restore(Fault::AfterFlush2),
    },
    ScenarioSpec {
        name: "checkpoint_before_flush_1",
        crash: CrashAction::Checkpoint(Fault::BeforeFlush1),
    },
    ScenarioSpec {
        name: "checkpoint_after_flush_1",
        crash: CrashAction::Checkpoint(Fault::AfterFlush1),
    },
    ScenarioSpec {
        name: "checkpoint_before_flush_2",
        crash: CrashAction::Checkpoint(Fault::BeforeFlush2),
    },
    ScenarioSpec {
        name: "checkpoint_after_flush_2",
        crash: CrashAction::Checkpoint(Fault::AfterFlush2),
    },
];

#[derive(Debug, Clone)]
pub struct TraceStep {
    pub action: Action,
    pub fault: Fault,
    pub phase_before: Phase,
    pub phase_after: Phase,
    pub predicted_result: StepResult,
    pub observed_result: NativeResult,
    pub predicted: ModelObservation,
    pub observed: ObservedState,
    pub model_match: bool,
}

#[derive(Debug, Clone)]
pub struct ScenarioReport {
    pub name: String,
    pub object_count: usize,
    pub crash_action: &'static str,
    pub crash_fault: Option<&'static str>,
    pub steps: Vec<TraceStep>,
    pub model_match: bool,
    pub final_phase: Phase,
    pub final_target_restored: bool,
    pub final_checkpoint: u32,
    pub final_rollback_denied: bool,
    pub acknowledged_objects_lost: usize,
    pub mismatches: Vec<String>,
}

pub struct RunContext<'a> {
    fixture: &'a Fixture,
    source_durable: Vec<SectorBuf>,
    target_durable: Vec<SectorBuf>,
    update_durable: Vec<SectorBuf>,
    export_blob: Option<Vec<u8>>,
}

impl<'a> RunContext<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            source_durable: fixture.source_durable.clone(),
            target_durable: fixture.clean_target_durable.clone(),
            update_durable: fixture.update_durable.clone(),
            export_blob: None,
        }
    }

    fn observe(&self) -> MigResult<ObservedState> {
        observe_state(
            &self.source_durable,
            &self.target_durable,
            &self.update_durable,
            &self.fixture.acknowledged,
        )
    }

    fn execute(
        &mut self,
        action: Action,
        fault: Fault,
    ) -> MigResult<(NativeResult, ObservedState)> {
        if fault.is_crash() && !matches!(action, Action::Restore | Action::CommitCheckpoint) {
            return error("crash fault is only injectable on publish actions");
        }
        let crash_plan = fault.crash_plan().map(|(flush, after)| {
            if after {
                CrashPlan::AfterFlush(flush)
            } else {
                CrashPlan::BeforeFlush(flush)
            }
        });
        match action {
            Action::Export => {
                let (disk, _) = SimDisk::from_durable(&self.source_durable, None);
                let store = match StorageService::open(disk, &TEST_MASTER_KEY) {
                    Ok(value) => value,
                    Err(e) => return error(format!("export open failed: {e}")),
                };
                let mut buffer = vec![0u8; MAX_EXPORT_BYTES];
                let length =
                    match store.export_branch(MIGRATION_DOMAIN, MIGRATION_BRANCH, &mut buffer) {
                        Ok(value) => value,
                        Err(e) => return error(format!("export branch failed: {e}")),
                    };
                self.export_blob = Some(buffer[..length].to_vec());
                let observed = self.observe()?;
                Ok((NativeResult::Ok, observed))
            }
            Action::Restore => {
                let Some(blob) = self.export_blob.as_ref() else {
                    return error("restore executed before export");
                };
                let (disk, probe) = SimDisk::from_durable(&self.target_durable, crash_plan);
                let outcome = StorageService::restore_into_clean(
                    disk,
                    &TEST_MASTER_KEY,
                    blob,
                    MIGRATION_BRANCH,
                );
                let durable = probe.durable();
                self.target_durable = durable;
                let result = match outcome {
                    Ok(service) => {
                        drop(service);
                        NativeResult::Ok
                    }
                    Err(StorageError::Device(BlockError::Io)) => NativeResult::ErrDeviceIo,
                    Err(e) => return error(format!("unexpected restore error: {e}")),
                };
                let observed = self.observe()?;
                Ok((result, observed))
            }
            Action::CommitCheckpoint => {
                let (disk, probe) = SimDisk::from_durable(&self.update_durable, crash_plan);
                let mut update = match UpdateService::open(disk) {
                    Ok(value) => value,
                    Err(e) => return error(format!("checkpoint open failed: {e}")),
                };
                let outcome = update.commit_schema_checkpoint(MIGRATION_SCHEMA_V2);
                drop(update);
                let durable = probe.durable();
                self.update_durable = durable;
                let result = match outcome {
                    Ok(checkpoint) if checkpoint.schema_version == MIGRATION_SCHEMA_V2 => {
                        NativeResult::Ok
                    }
                    Ok(_) => return error("checkpoint committed unexpected schema"),
                    Err(UpdateError::Device(BlockError::Io)) => NativeResult::ErrDeviceIo,
                    Err(e) => return error(format!("unexpected checkpoint error: {e}")),
                };
                let observed = self.observe()?;
                Ok((result, observed))
            }
            Action::ConfirmComplete => {
                let observed = self.observe()?;
                Ok((NativeResult::Ok, observed))
            }
        }
    }
}

/// Choose the next native recovery action from durable target/checkpoint observations only.
pub fn recovery_action_for_observation(observed: &ObservedState) -> MigResult<Action> {
    if !observed.source_ack_intact {
        return error("durable source acknowledged objects are not intact");
    }
    if !observed.target_exact {
        return error(format!(
            "durable target is partial or inexact: {}",
            observed.target_presence.as_str()
        ));
    }
    match (observed.target_presence, observed.checkpoint_schema) {
        (TargetObservation::Clean, MIGRATION_SCHEMA_V1) => Ok(Action::Restore),
        (TargetObservation::Restored, MIGRATION_SCHEMA_V1) => Ok(Action::CommitCheckpoint),
        (TargetObservation::Restored, MIGRATION_SCHEMA_V2) => Ok(Action::ConfirmComplete),
        _ => error(format!(
            "no recovery action for durable target={} checkpoint={}",
            observed.target_presence.as_str(),
            observed.checkpoint_schema
        )),
    }
}

fn compare_observation(predicted: ModelObservation, observed: &ObservedState) -> Vec<String> {
    let mut mismatches = Vec::new();
    let observed_target = match observed.target_presence {
        TargetObservation::Clean => Some(TargetPresence::Clean),
        TargetObservation::Restored => Some(TargetPresence::Restored),
        TargetObservation::Partial | TargetObservation::Error => None,
    };
    if observed_target != Some(predicted.target_presence) {
        mismatches.push(format!(
            "target_presence model={} observed={}",
            predicted.target_presence.as_str(),
            observed.target_presence.as_str()
        ));
    }
    if observed.target_exact != predicted.target_exact {
        mismatches.push(format!(
            "target_exact model={} observed={}",
            predicted.target_exact, observed.target_exact
        ));
    }
    if observed.source_ack_intact != predicted.source_ack_intact {
        mismatches.push(format!(
            "source_ack_intact model={} observed={}",
            predicted.source_ack_intact, observed.source_ack_intact
        ));
    }
    if observed.checkpoint_schema != predicted.checkpoint_schema {
        mismatches.push(format!(
            "checkpoint_schema model={} observed={}",
            predicted.checkpoint_schema, observed.checkpoint_schema
        ));
    }
    if observed.active_version != predicted.active_version {
        mismatches.push(format!(
            "active_version model={} observed={}",
            predicted.active_version, observed.active_version
        ));
    }
    if observed.boot_active_v2 != predicted.boot_active_v2 {
        mismatches.push(format!(
            "boot_active_v2 model={} observed={}",
            predicted.boot_active_v2, observed.boot_active_v2
        ));
    }
    if observed.rollback_to_v1_allowed != predicted.rollback_to_v1_allowed {
        mismatches.push(format!(
            "rollback_to_v1_allowed model={} observed={}",
            predicted.rollback_to_v1_allowed, observed.rollback_to_v1_allowed
        ));
    }
    if observed.acknowledged_objects_lost != predicted.acknowledged_objects_lost {
        mismatches.push(format!(
            "acknowledged_objects_lost model={} observed={}",
            predicted.acknowledged_objects_lost, observed.acknowledged_objects_lost
        ));
    }
    mismatches
}

fn result_matches(predicted: StepResult, observed: NativeResult) -> bool {
    matches!(
        (predicted, observed),
        (StepResult::Ok, NativeResult::Ok) | (StepResult::ErrDeviceIo, NativeResult::ErrDeviceIo)
    )
}

pub struct ScenarioRunner<'a> {
    fixture: &'a Fixture,
    context: RunContext<'a>,
    model: ModelState,
    steps: Vec<TraceStep>,
    mismatches: Vec<String>,
    acknowledged_objects_lost: usize,
}

impl<'a> ScenarioRunner<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            context: RunContext::new(fixture),
            model: ModelState::new(Phase::SourceReady),
            steps: Vec::new(),
            mismatches: Vec::new(),
            acknowledged_objects_lost: 0,
        }
    }

    fn note_observation(&mut self, observed: &ObservedState) {
        if observed.acknowledged_objects_lost > self.acknowledged_objects_lost {
            self.acknowledged_objects_lost = observed.acknowledged_objects_lost;
        }
    }

    fn run_action(&mut self, action: Action, fault: Fault) -> MigResult<()> {
        let phase_before = self.model.phase;
        let transition = match self.model.apply(action, fault) {
            Ok(value) => value,
            Err(e) => return error(format!("model transition rejected: {e}")),
        };
        let (observed_result, observed) = self.context.execute(action, fault)?;
        self.note_observation(&observed);
        let predicted = ModelState::new(transition.next).observation();
        let mut step_mismatches = compare_observation(predicted, &observed);
        if !result_matches(transition.result, observed_result) {
            step_mismatches.push(format!(
                "result model={} observed={}",
                transition.result.as_str(),
                observed_result.as_str()
            ));
        }
        let model_match = step_mismatches.is_empty();
        for mismatch in &step_mismatches {
            self.mismatches.push(format!(
                "{} after {}/{}: {}",
                phase_before.as_str(),
                action.as_str(),
                fault.as_str(),
                mismatch
            ));
        }
        self.steps.push(TraceStep {
            action,
            fault,
            phase_before,
            phase_after: transition.next,
            predicted_result: transition.result,
            observed_result,
            predicted,
            observed,
            model_match,
        });
        self.model = ModelState::new(transition.next);
        Ok(())
    }

    fn finish(
        self,
        spec: &ScenarioSpec,
        object_count: usize,
        name: String,
    ) -> MigResult<ScenarioReport> {
        let Some(last) = self.steps.last() else {
            return error("scenario produced no trace steps");
        };
        let observed = &last.observed;
        let final_target_restored = observed.target_presence == TargetObservation::Restored
            && observed.target_exact
            && observed.target_object_count == self.fixture.acknowledged.len();
        let final_checkpoint = observed.checkpoint_schema;
        let final_rollback_denied = !observed.rollback_to_v1_allowed;
        let mut mismatches = self.mismatches;
        if self.model.phase != Phase::Migrated {
            mismatches.push(format!(
                "final model phase is {}",
                self.model.phase.as_str()
            ));
        }
        if !final_target_restored {
            mismatches.push("final target is not completely restored".to_string());
        }
        if final_checkpoint != MIGRATION_SCHEMA_V2 {
            mismatches.push(format!("final checkpoint is {final_checkpoint}"));
        }
        if !final_rollback_denied {
            mismatches.push("final v1 rollback is not denied".to_string());
        }
        if !observed.source_ack_intact {
            mismatches.push("final source acknowledged objects are not intact".to_string());
        }
        let final_ack_lost = self
            .acknowledged_objects_lost
            .max(observed.acknowledged_objects_lost);
        Ok(ScenarioReport {
            name,
            object_count,
            crash_action: spec.crash.action_str(),
            crash_fault: spec.crash.fault().map(Fault::as_str),
            steps: self.steps,
            model_match: mismatches.is_empty(),
            final_phase: self.model.phase,
            final_target_restored,
            final_checkpoint,
            final_rollback_denied,
            acknowledged_objects_lost: final_ack_lost,
            mismatches,
        })
    }
}

fn run_scenario(fixture: &Fixture, spec: &ScenarioSpec, name: String) -> MigResult<ScenarioReport> {
    let object_count = fixture.acknowledged.len();
    let mut runner = ScenarioRunner::new(fixture);
    let initial = runner.context.observe()?;
    runner.note_observation(&initial);
    let initial_predicted = runner.model.observation();
    for mismatch in compare_observation(initial_predicted, &initial) {
        runner
            .mismatches
            .push(format!("initial observation: {mismatch}"));
    }
    runner.run_action(Action::Export, Fault::None)?;
    match spec.crash {
        CrashAction::None => {
            runner.run_action(Action::Restore, Fault::None)?;
            runner.run_action(Action::CommitCheckpoint, Fault::None)?;
        }
        CrashAction::Restore(fault) => {
            runner.run_action(Action::Restore, fault)?;
        }
        CrashAction::Checkpoint(fault) => {
            runner.run_action(Action::Restore, Fault::None)?;
            runner.run_action(Action::CommitCheckpoint, fault)?;
        }
    }
    let mut confirmed = false;
    for _ in 0..8 {
        let observed = runner.context.observe()?;
        let action = recovery_action_for_observation(&observed)?;
        runner.run_action(action, Fault::None)?;
        if action == Action::ConfirmComplete {
            confirmed = true;
            break;
        }
    }
    if !confirmed {
        runner
            .mismatches
            .push("recovery planner did not confirm completion".to_string());
    }
    runner.finish(spec, object_count, name)
}

#[derive(Debug, Clone)]
pub struct DrillReport {
    pub status_pass: bool,
    pub scenarios: Vec<ScenarioReport>,
    pub scenarios_total: usize,
    pub clean_cases: usize,
    pub crash_cases: usize,
    pub boundaries_exercised: usize,
    pub object_configs: Vec<usize>,
    pub trace_steps: usize,
    pub trace_mismatches: usize,
    pub acknowledged_objects_lost: usize,
    pub phases_visited: Vec<String>,
    pub actions_visited: Vec<String>,
    pub faults_visited: Vec<String>,
    pub crash_faults_visited: Vec<String>,
    pub transitions_visited: Vec<String>,
    pub transitions_uncovered: Vec<String>,
    pub model_valid_transitions: usize,
    pub model_invariant_violations: usize,
    pub recovery_paths_ok: bool,
    pub gap_ids: Vec<&'static str>,
}

fn transition_key(phase_before: Phase, action: Action, fault: Fault, phase_after: Phase) -> String {
    format!(
        "{}/{}/{}->{}",
        phase_before.as_str(),
        action.as_str(),
        fault.as_str(),
        phase_after.as_str()
    )
}

pub fn run_all_scenarios() -> MigResult<DrillReport> {
    let mut scenarios = Vec::new();
    for object_count in OBJECT_COUNTS {
        let fixture = build_fixture(object_count)?;
        for spec in SCENARIOS {
            let name = format!("objects{object_count}_{}", spec.name);
            scenarios.push(run_scenario(&fixture, &spec, name)?);
        }
    }

    let mut phases = BTreeSet::new();
    let mut actions = BTreeSet::new();
    let mut faults = BTreeSet::new();
    let mut crash_faults = BTreeSet::new();
    let mut crash_boundaries = BTreeSet::new();
    let mut transitions_seen = BTreeSet::new();
    let mut trace_steps = 0usize;
    let mut trace_mismatches = 0usize;
    let mut acknowledged_lost = 0usize;
    for scenario in &scenarios {
        trace_steps += scenario.steps.len();
        trace_mismatches += scenario.mismatches.len();
        acknowledged_lost = acknowledged_lost.max(scenario.acknowledged_objects_lost);
        for step in &scenario.steps {
            phases.insert(step.phase_before.as_str());
            phases.insert(step.phase_after.as_str());
            actions.insert(step.action.as_str());
            faults.insert(step.fault.as_str());
            if step.fault.is_crash() {
                crash_faults.insert(step.fault.as_str());
                crash_boundaries.insert(format!(
                    "{}/{}",
                    step.action.as_str(),
                    step.fault.as_str()
                ));
            }
            transitions_seen.insert(transition_key(
                step.phase_before,
                step.action,
                step.fault,
                step.phase_after,
            ));
        }
    }
    // Record SourceReady even if no step were to start there.
    phases.insert(Phase::SourceReady.as_str());

    let mut model_valid_transitions = BTreeSet::new();
    let mut model_invariant_violations = 0usize;
    for phase in Phase::ALL {
        if !ModelState::new(phase).invariant_holds() {
            model_invariant_violations += 1;
        }
        for action in Action::ALL {
            for fault in Fault::ALL {
                if let Ok(transition) = ModelState::new(phase).apply(action, fault) {
                    if !ModelState::new(transition.next).invariant_holds() {
                        model_invariant_violations += 1;
                    }
                    let expected_err = fault.is_crash();
                    if (transition.result == StepResult::ErrDeviceIo) != expected_err {
                        model_invariant_violations += 1;
                    }
                    model_valid_transitions.insert(transition_key(
                        phase,
                        action,
                        fault,
                        transition.next,
                    ));
                }
            }
        }
    }
    let mut recovery_paths_ok = true;
    for phase in Phase::ALL {
        if phase == Phase::SourceReady {
            continue;
        }
        let mut current = phase;
        let mut ok = true;
        for _ in 0..2 {
            let action = match recovery_action(current) {
                Ok(value) => value,
                Err(_) => {
                    ok = false;
                    break;
                }
            };
            match ModelState::new(current).apply(action, Fault::None) {
                Ok(transition) => current = transition.next,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || current != Phase::Migrated {
            recovery_paths_ok = false;
        }
    }

    let transitions_uncovered: Vec<String> = model_valid_transitions
        .iter()
        .filter(|key| !transitions_seen.contains(*key))
        .cloned()
        .collect();
    let boundaries_exercised = crash_boundaries.len();
    let clean_cases = scenarios
        .iter()
        .filter(|scenario| scenario.crash_action == "none")
        .count();
    let crash_cases = scenarios.len() - clean_cases;
    let phases_visited: Vec<String> = phases.iter().map(|value| (*value).to_string()).collect();
    let actions_visited: Vec<String> = actions.iter().map(|value| (*value).to_string()).collect();
    let faults_visited: Vec<String> = faults.iter().map(|value| (*value).to_string()).collect();
    let crash_faults_visited: Vec<String> = crash_faults
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    let transitions_visited: Vec<String> = transitions_seen.iter().cloned().collect();
    let all_scenarios_complete = scenarios.iter().all(|scenario| {
        scenario.final_phase == Phase::Migrated
            && scenario.final_target_restored
            && scenario.final_checkpoint == MIGRATION_SCHEMA_V2
            && scenario.final_rollback_denied
            && scenario.acknowledged_objects_lost == 0
    });
    let status_pass = scenarios.iter().all(|scenario| scenario.model_match)
        && trace_mismatches == 0
        && acknowledged_lost == 0
        && model_invariant_violations == 0
        && recovery_paths_ok
        && all_scenarios_complete
        && phases_visited.len() == MODEL_PHASE_COUNT
        && actions_visited.len() == MODEL_ACTION_COUNT
        && faults_visited.len() == MODEL_FAULT_COUNT
        && boundaries_exercised == 8
        && crash_faults_visited.len() == 4
        && transitions_visited.len() == 14;

    Ok(DrillReport {
        status_pass,
        scenarios,
        scenarios_total: clean_cases + crash_cases,
        clean_cases,
        crash_cases,
        boundaries_exercised,
        object_configs: OBJECT_COUNTS.to_vec(),
        trace_steps,
        trace_mismatches,
        acknowledged_objects_lost: acknowledged_lost,
        phases_visited,
        actions_visited,
        faults_visited,
        crash_faults_visited,
        transitions_visited,
        transitions_uncovered,
        model_valid_transitions: model_valid_transitions.len(),
        model_invariant_violations,
        recovery_paths_ok,
        gap_ids: GAP_IDS.to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct GapProbe {
    pub restore_nonempty_rejected: bool,
    pub restore_retry_preserved_target: bool,
    pub checkpoint_commit_idempotent: bool,
    pub checkpoint_commit_persisted: bool,
    pub restore_rejection_error: String,
}

/// Observable native evidence for the two reported implementation gaps.
pub fn probe_implementation_gaps() -> MigResult<GapProbe> {
    let fixture = build_fixture(1)?;
    let (source_disk, _) = SimDisk::from_durable(&fixture.source_durable, None);
    let source = match StorageService::open(source_disk, &TEST_MASTER_KEY) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe source open failed: {e}")),
    };
    let mut blob = vec![0u8; MAX_EXPORT_BYTES];
    let length = match source.export_branch(MIGRATION_DOMAIN, MIGRATION_BRANCH, &mut blob) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe export failed: {e}")),
    };
    let blob = &blob[..length];
    let (target_disk, target_probe) = SimDisk::from_durable(&fixture.clean_target_durable, None);
    let restored = match StorageService::restore_into_clean(
        target_disk,
        &TEST_MASTER_KEY,
        blob,
        MIGRATION_BRANCH,
    ) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe first restore failed: {e}")),
    };
    let restored_durable = target_probe.durable();
    drop(restored);

    let (retry_disk, retry_probe) = SimDisk::from_durable(&restored_durable, None);
    let restore_rejection_error = match StorageService::restore_into_clean(
        retry_disk,
        &TEST_MASTER_KEY,
        blob,
        MIGRATION_BRANCH,
    ) {
        Ok(service) => {
            drop(service);
            "unexpected_success".to_string()
        }
        Err(e) => e.to_string(),
    };
    let restore_nonempty_rejected = restore_rejection_error == "target_not_empty";
    let retry_durable = retry_probe.durable();
    let (audit_disk, _) = SimDisk::from_durable(&retry_durable, None);
    let restored_target_preserved = match StorageService::open(audit_disk, &TEST_MASTER_KEY) {
        Ok(audit) => fixture
            .acknowledged
            .iter()
            .all(|object| object_matches(&audit, object)),
        Err(_) => false,
    };
    let restore_retry_preserved_target =
        restore_nonempty_rejected && retry_durable == restored_durable && restored_target_preserved;

    let (update_disk, update_probe) = SimDisk::from_durable(&fixture.update_durable, None);
    let mut update = match UpdateService::open(update_disk) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe update open failed: {e}")),
    };
    let checkpoint_before = update.checkpoint();
    let first = match update.commit_schema_checkpoint(MIGRATION_SCHEMA_V2) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe first checkpoint failed: {e}")),
    };
    let second = match update.commit_schema_checkpoint(MIGRATION_SCHEMA_V2) {
        Ok(value) => value,
        Err(e) => return error(format!("gap probe second checkpoint failed: {e}")),
    };
    let checkpoint_commit_idempotent = checkpoint_before.schema_version == MIGRATION_SCHEMA_V1
        && first.schema_version == MIGRATION_SCHEMA_V2
        && second == first;
    let durable_after_second = update_probe.durable();
    let (reopen_disk, _) = SimDisk::from_durable(&durable_after_second, None);
    let reopened_checkpoint_matches = match UpdateService::open(reopen_disk) {
        Ok(reopened) => reopened.checkpoint() == second,
        Err(_) => false,
    };
    let checkpoint_commit_persisted = checkpoint_commit_idempotent && reopened_checkpoint_matches;

    Ok(GapProbe {
        restore_nonempty_rejected,
        restore_retry_preserved_target,
        checkpoint_commit_idempotent,
        checkpoint_commit_persisted,
        restore_rejection_error,
    })
}
