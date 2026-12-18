//! Seeded power-loss drills against the real AuxOS block, storage, and memory services.
//!
//! This file is compiled on demand by ``verify/recovery/drill.py`` in a temporary
//! Cargo package with offline path dependencies to the workspace crates. It
//! simulates power loss at flush boundaries, including torn or dropped unflushed
//! sectors, and checks that acknowledged writes survive, mounted roots are a
//! complete previous or next state, and recovery can continue committing.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::env;
use std::process;
use std::rc::Rc;

use auxos_block_service::{
    BlockDevice, BlockError, BlockService, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch,
};
use auxos_memory_service::{
    DeletionRecord, FactKind, MemoryError, MemoryScope, MemoryService, NO_EXPIRY, Provenance,
    SaveRule,
};
use auxos_storage_service::{MAX_EXPORT_BYTES, StorageError, StorageService};

const MASTER_KEY: [u8; 32] = [0x55; 32];
const DEFAULT_TOTAL: u64 = 10_000;
const DEFAULT_SEED: u64 = 0x5245_434F_5645_5231;
const FACT_RECORD_BYTES: usize = 358;

type Sector = [u8; SECTOR_SIZE];

#[derive(Clone, Copy)]
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn payload(&mut self, min_len: usize, max_len: usize) -> Vec<u8> {
        let span = (max_len - min_len + 1) as u64;
        let length = min_len + self.below(span) as usize;
        let mut data = Vec::with_capacity(length);
        for index in 0..length {
            data.push(self.byte() ^ (index as u8));
        }
        data
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrashMode {
    Before,
    During,
    After,
}

impl CrashMode {
    fn label(self) -> &'static str {
        match self {
            Self::Before => "before_flush",
            Self::During => "during_flush",
            Self::After => "after_flush",
        }
    }
}

#[derive(Clone, Copy)]
struct CrashPlan {
    boundary: u32,
    mode: CrashMode,
    torn: bool,
}

fn choose_plan(q: u64, max_boundary: u32) -> CrashPlan {
    let boundary = 1 + (q % u64::from(max_boundary)) as u32;
    let rest = q / u64::from(max_boundary);
    let mode = match rest % 3 {
        0 => CrashMode::Before,
        1 => CrashMode::During,
        _ => CrashMode::After,
    };
    let torn = ((rest / 3) % 2) == 1;
    CrashPlan {
        boundary,
        mode,
        torn,
    }
}

struct DiskState {
    durable: Vec<Sector>,
    pending: BTreeMap<u32, Sector>,
    flush_calls: u32,
    crash: Option<CrashPlan>,
    crashed: bool,
    rng: Rng,
}

#[derive(Clone)]
struct SimDisk {
    state: Rc<RefCell<DiskState>>,
}

impl SimDisk {
    fn blank(sectors: usize, rng: Rng) -> Self {
        Self {
            state: Rc::new(RefCell::new(DiskState {
                durable: vec![[0u8; SECTOR_SIZE]; sectors],
                pending: BTreeMap::new(),
                flush_calls: 0,
                crash: None,
                crashed: false,
                rng,
            })),
        }
    }

    fn fresh(durable: &[Sector], rng: Rng) -> Self {
        Self {
            state: Rc::new(RefCell::new(DiskState {
                durable: durable.to_vec(),
                pending: BTreeMap::new(),
                flush_calls: 0,
                crash: None,
                crashed: false,
                rng,
            })),
        }
    }

    fn arm(&self, plan: CrashPlan) {
        let mut state = self.state.borrow_mut();
        state.pending.clear();
        state.flush_calls = 0;
        state.crash = Some(plan);
        state.crashed = false;
    }

    fn durable(&self) -> Vec<Sector> {
        self.state.borrow().durable.clone()
    }
}

fn torn_prefix(old: &Sector, new: &Sector, rng: &mut Rng) -> Sector {
    let cut = 1 + rng.below((SECTOR_SIZE - 1) as u64) as usize;
    let mut out = *old;
    out[..cut].copy_from_slice(&new[..cut]);
    out
}

fn apply_all_pending(state: &mut DiskState) {
    let pending = std::mem::take(&mut state.pending);
    for (sector, data) in pending {
        if let Some(slot) = state.durable.get_mut(sector as usize) {
            *slot = data;
        }
    }
}

fn materialize_crash(state: &mut DiskState, plan: CrashPlan) {
    let pending = std::mem::take(&mut state.pending);
    if plan.mode == CrashMode::After {
        for (sector, data) in pending {
            if let Some(slot) = state.durable.get_mut(sector as usize) {
                *slot = data;
            }
        }
        return;
    }
    if pending.is_empty() {
        return;
    }
    let ordered: Vec<(u32, Sector)> = pending.into_iter().collect();
    match plan.mode {
        CrashMode::Before => {
            if !plan.torn {
                return;
            }
            for (sector, data) in ordered {
                let index = sector as usize;
                let Some(old) = state.durable.get(index).copied() else {
                    continue;
                };
                let choice = state.rng.below(4);
                if choice == 0 {
                    continue;
                }
                if choice == 1 {
                    state.durable[index] = data;
                } else {
                    state.durable[index] = torn_prefix(&old, &data, &mut state.rng);
                }
            }
        }
        CrashMode::During => {
            if !plan.torn {
                let keep = ordered.len().saturating_sub(1);
                for (sector, data) in ordered.into_iter().take(keep) {
                    if let Some(slot) = state.durable.get_mut(sector as usize) {
                        *slot = data;
                    }
                }
                return;
            }
            for (position, (sector, data)) in ordered.into_iter().enumerate() {
                let index = sector as usize;
                let Some(old) = state.durable.get(index).copied() else {
                    continue;
                };
                if position == 0 {
                    state.durable[index] = torn_prefix(&old, &data, &mut state.rng);
                    continue;
                }
                let choice = state.rng.below(20);
                if choice < 3 {
                    continue;
                }
                if choice < 7 {
                    state.durable[index] = torn_prefix(&old, &data, &mut state.rng);
                } else {
                    state.durable[index] = data;
                }
            }
        }
        CrashMode::After => {}
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.state.borrow().durable.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut Sector) -> Result<(), BlockError> {
        let state = self.state.borrow();
        let Some(durable) = state.durable.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = match state.pending.get(&sector) {
            Some(data) => *data,
            None => *durable,
        };
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &Sector) -> Result<(), BlockError> {
        let mut state = self.state.borrow_mut();
        if state.crashed {
            return Err(BlockError::Io);
        }
        if sector as usize >= state.durable.len() {
            return Err(BlockError::OutOfRange);
        }
        state.pending.insert(sector, *data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        let mut state = self.state.borrow_mut();
        state.flush_calls += 1;
        let call = state.flush_calls;
        if let Some(plan) = state.crash {
            if plan.boundary == call {
                materialize_crash(&mut state, plan);
                state.crashed = true;
                state.crash = None;
                return Err(BlockError::Io);
            }
        }
        apply_all_pending(&mut state);
        Ok(())
    }
}

#[derive(Debug)]
enum FailureKind {
    LostAck,
    PartialRoot,
    Unbootable,
    Internal,
}

struct Failure {
    kind: FailureKind,
    message: String,
}

impl Failure {
    fn lost(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::LostAck,
            message: message.into(),
        }
    }

    fn partial(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::PartialRoot,
            message: message.into(),
        }
    }

    fn unbootable(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Unbootable,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Internal,
            message: message.into(),
        }
    }
}

#[derive(Default)]
struct ScenarioStats {
    previous: bool,
    next: bool,
    acknowledged_checks: u64,
    post_commits: u64,
}

#[derive(Default)]
struct Counters {
    scenarios: u64,
    block_scenarios: u64,
    storage_scenarios: u64,
    memory_scenarios: u64,
    previous_roots: u64,
    next_roots: u64,
    lost_acknowledged_writes: u64,
    partial_roots: u64,
    unbootable_slot_pairs: u64,
    acknowledged_write_checks: u64,
    post_recovery_commits: u64,
    internal_errors: u64,
    failures: u64,
    boundary_counts: BTreeMap<String, u64>,
}

impl Counters {
    fn record_boundary(&mut self, plan: CrashPlan) {
        let key = format!("{}:{}", plan.mode.label(), plan.boundary);
        let entry = self.boundary_counts.entry(key).or_insert(0);
        *entry += 1;
    }

    fn record_failure(&mut self, failure: Failure) {
        match failure.kind {
            FailureKind::LostAck => self.lost_acknowledged_writes += 1,
            FailureKind::PartialRoot => self.partial_roots += 1,
            FailureKind::Unbootable => self.unbootable_slot_pairs += 1,
            FailureKind::Internal => self.internal_errors += 1,
        }
        self.failures += 1;
        if self.failures <= 10 {
            eprintln!("recovery drill failure: {}", failure.message);
        }
    }

    fn record_stats(&mut self, stats: ScenarioStats) {
        if stats.previous {
            self.previous_roots += 1;
        }
        if stats.next {
            self.next_roots += 1;
        }
        self.acknowledged_write_checks += stats.acknowledged_checks;
        self.post_recovery_commits += stats.post_commits;
    }
}

fn formatted_block_durable() -> Vec<Sector> {
    let mut disk = SimDisk::blank(SCRATCH_SECTORS as usize, Rng::new(1));
    match format_scratch(&mut disk) {
        Ok(_) => disk.durable(),
        Err(error) => {
            eprintln!("initial format failed: {error}");
            process::exit(2);
        }
    }
}

fn scenario_seed(base_seed: u64, index: u64) -> u64 {
    base_seed
        ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0xA5A5_A5A5_A5A5_A5A5
}

fn block_snapshot(svc: &BlockService<SimDisk>) -> Result<Vec<(u64, Vec<u8>)>, Failure> {
    let root = svc.root();
    let mut entries = Vec::new();
    for index in 0..root.manifest.entry_count {
        let entry = root.manifest.entries[index];
        let mut buffer = vec![0u8; entry.length as usize];
        let length = svc
            .read_entry(entry.id, &mut buffer)
            .map_err(|error| Failure::partial(format!("entry read failed: {error}")))?;
        buffer.truncate(length);
        entries.push((entry.id, buffer));
    }
    Ok(entries)
}

fn block_publish_base(
    svc: &mut BlockService<SimDisk>,
    entry_id: u64,
    data: &[u8],
    entries: &mut Vec<(u64, Vec<u8>)>,
) -> Result<(), Failure> {
    svc.publish_entry(entry_id, data)
        .map_err(|error| Failure::internal(format!("base publish failed: {error}")))?;
    if let Some(existing) = entries.iter_mut().find(|(id, _)| *id == entry_id) {
        existing.1 = data.to_vec();
    } else {
        entries.push((entry_id, data.to_vec()));
    }
    Ok(())
}

fn run_block(
    cat: u64,
    q: u64,
    index: u64,
    mut rng: Rng,
    formatted: &[Sector],
) -> Result<ScenarioStats, Failure> {
    let plan = choose_plan(q, 2);
    let disk = SimDisk::fresh(formatted, rng);
    let mut svc = BlockService::open(disk)
        .map_err(|error| Failure::unbootable(format!("block open failed: {error}")))?;
    let mut base_entries: Vec<(u64, Vec<u8>)> = Vec::new();
    let base_one = format!("base-{index}").into_bytes();
    block_publish_base(&mut svc, 1, &base_one, &mut base_entries)?;
    let (op_id, op_data): (u64, Vec<u8>);
    let mut next_entries = base_entries.clone();
    match cat {
        0 => {
            op_id = 2;
            op_data = rng.payload(1, 257);
            next_entries.push((op_id, op_data.clone()));
        }
        1 => {
            let base_two = format!("second-{index}").into_bytes();
            block_publish_base(&mut svc, 2, &base_two, &mut base_entries)?;
            next_entries = base_entries.clone();
            op_id = 1;
            op_data = rng.payload(1, 200);
            next_entries[0] = (op_id, op_data.clone());
        }
        2 => {
            let empty: Vec<u8> = Vec::new();
            block_publish_base(&mut svc, 2, &empty, &mut base_entries)?;
            next_entries = base_entries.clone();
            op_id = 2;
            op_data = rng.payload(513, 1200);
            next_entries[1] = (op_id, op_data.clone());
        }
        _ => {
            let empty: Vec<u8> = Vec::new();
            block_publish_base(&mut svc, 2, &empty, &mut base_entries)?;
            next_entries = base_entries.clone();
            op_id = 3;
            op_data = rng.payload(600, 1300);
            next_entries.push((op_id, op_data.clone()));
        }
    }
    let base_seq = svc.root().sequence;
    let acknowledged_checks = base_entries.len() as u64;
    svc.device_mut().arm(plan);
    match svc.publish_entry(op_id, &op_data) {
        Err(BlockError::Io) => {}
        Ok(_) => return Err(Failure::internal("publish completed despite armed crash")),
        Err(error) => return Err(Failure::internal(format!("unexpected publish error: {error}"))),
    }
    let durable = svc.device().durable();
    let recovered_disk = SimDisk::fresh(&durable, Rng::new(0));
    let recovered = BlockService::open(recovered_disk)
        .map_err(|error| Failure::unbootable(format!("block recover open failed: {error}")))?;
    recovered
        .verify_media()
        .map_err(|error| Failure::partial(format!("verify_media failed: {error}")))?;
    let sequence = recovered.root().sequence;
    let snapshot = block_snapshot(&recovered)?;
    let matches_prev = sequence == base_seq && snapshot == base_entries;
    let matches_next = sequence == base_seq + 1 && snapshot == next_entries;
    if !matches_prev && !matches_next {
        return Err(Failure::partial(format!(
            "block scenario {index} mounted unexpected root sequence={sequence}"
        )));
    }
    for (id, old_data) in &base_entries {
        let expected = if matches_next {
            match next_entries.iter().find(|(entry_id, _)| entry_id == id) {
                Some((_, data)) => data.as_slice(),
                None => old_data.as_slice(),
            }
        } else {
            old_data.as_slice()
        };
        match snapshot.iter().find(|(entry_id, _)| entry_id == id) {
            Some((_, found)) if found == expected => {}
            _ => {
                return Err(Failure::lost(format!(
                    "acknowledged block entry {id} missing in scenario {index}"
                )))
            }
        }
    }
    let mut recovered = recovered;
    let mut expected_final = snapshot.clone();
    let sentinel = format!("post-{index}").into_bytes();
    recovered
        .publish_entry(99, &sentinel)
        .map_err(|error| Failure::partial(format!("post-recovery publish failed: {error}")))?;
    expected_final.push((99, sentinel.clone()));
    let final_durable = recovered.device().durable();
    let expected_final_sequence = recovered.root().sequence;
    let final_service = BlockService::open(SimDisk::fresh(&final_durable, Rng::new(0)))
        .map_err(|error| Failure::unbootable(format!("post-commit mount failed: {error}")))?;
    if final_service.root().sequence != expected_final_sequence {
        return Err(Failure::partial(format!(
            "post-recovery sequence mismatch in scenario {index}"
        )));
    }
    let final_snapshot = block_snapshot(&final_service)?;
    if final_snapshot != expected_final {
        return Err(Failure::partial(format!(
            "post-recovery commit snapshot mismatch in scenario {index}"
        )));
    }
    Ok(ScenarioStats {
        previous: matches_prev,
        next: matches_next,
        acknowledged_checks,
        post_commits: 1,
    })
}

fn store_fail(context: &str, error: StorageError) -> Failure {
    Failure::internal(format!("{context}: {error}"))
}

fn read_object(
    store: &StorageService<SimDisk>,
    domain: u16,
    branch: u16,
    object_id: u64,
    expected: &[u8],
) -> Result<(), Failure> {
    let mut buffer = vec![0u8; expected.len().max(1)];
    let length = store
        .read_object(domain, branch, object_id, &mut buffer)
        .map_err(|error| Failure::partial(format!("read_object failed: {error}")))?;
    if &buffer[..length] != expected {
        return Err(Failure::lost(format!(
            "acknowledged storage object {object_id} changed"
        )));
    }
    Ok(())
}

fn run_storage_merge(
    cat: u64,
    q: u64,
    index: u64,
    rng: Rng,
    formatted: &[Sector],
) -> Result<ScenarioStats, Failure> {
    let plan = choose_plan(q, 2);
    let disk = SimDisk::fresh(formatted, rng);
    let shared = disk.clone();
    let mut store = StorageService::open(disk, &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("store open failed: {error}")))?;
    store
        .create_domain(1)
        .map_err(|error| store_fail("create_domain", error))?;
    store
        .create_branch(1, 10)
        .map_err(|error| store_fail("create_branch target", error))?;
    let base_data = format!("base-{index}").into_bytes();
    let base_id = store
        .put_object(1, 10, b"base", &base_data)
        .map_err(|error| store_fail("put base", error))?;
    store
        .clone_branch(1, 10, 20)
        .map_err(|error| store_fail("clone branch", error))?;
    let feature_data = format!("feature-{index}").into_bytes();
    let feature_id = store
        .put_object(1, 20, b"feature", &feature_data)
        .map_err(|error| store_fail("put feature", error))?;
    let extra = if cat == 5 {
        let extra_data = format!("extra-{index}").into_bytes();
        let extra_id = store
            .put_object(1, 20, b"extra", &extra_data)
            .map_err(|error| store_fail("put extra", error))?;
        Some((extra_id, extra_data))
    } else {
        None
    };
    let next_count = if extra.is_some() { 3 } else { 2 };
    shared.arm(plan);
    match store.merge_branch(1, 20, 10) {
        Err(StorageError::Device(BlockError::Io)) => {}
        Ok(_) => return Err(Failure::internal("merge completed despite armed crash")),
        Err(error) => return Err(Failure::internal(format!("unexpected merge error: {error}"))),
    }
    let durable = shared.durable();
    let recovered = StorageService::open(SimDisk::fresh(&durable, Rng::new(0)), &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("store recover open failed: {error}")))?;
    let target_count = recovered
        .branch_object_count(1, 10)
        .map_err(|error| Failure::partial(format!("target count failed: {error}")))?;
    let source_count = recovered
        .branch_object_count(1, 20)
        .map_err(|error| Failure::partial(format!("source count failed: {error}")))?;
    if source_count != next_count {
        return Err(Failure::lost(format!(
            "source branch objects changed in scenario {index}"
        )));
    }
    let matches_prev = target_count == 1;
    let matches_next = target_count == next_count;
    if !matches_prev && !matches_next {
        return Err(Failure::partial(format!(
            "merge scenario {index} mounted unexpected target count {target_count}"
        )));
    }
    let base_target_id = recovered
        .object_id_by_name(1, 10, b"base")
        .map_err(|error| Failure::lost(format!("base name missing: {error}")))?;
    if base_target_id != base_id {
        return Err(Failure::lost("base stable id changed"));
    }
    read_object(&recovered, 1, 10, base_id, &base_data)?;
    let source_base_id = recovered
        .object_id_by_name(1, 20, b"base")
        .map_err(|error| Failure::lost(format!("source base name missing: {error}")))?;
    read_object(&recovered, 1, 20, source_base_id, &base_data)?;
    let source_feature_id = recovered
        .object_id_by_name(1, 20, b"feature")
        .map_err(|error| Failure::lost(format!("source feature name missing: {error}")))?;
    read_object(&recovered, 1, 20, source_feature_id, &feature_data)?;
    if let Some((extra_id, extra_data)) = &extra {
        let source_extra_id = recovered
            .object_id_by_name(1, 20, b"extra")
            .map_err(|error| Failure::lost(format!("source extra name missing: {error}")))?;
        if source_extra_id != *extra_id {
            return Err(Failure::lost("source extra stable id changed"));
        }
        read_object(&recovered, 1, 20, *extra_id, extra_data)?;
    }
    if matches_next {
        if recovered.object_id_by_name(1, 10, b"feature").ok() != Some(feature_id) {
            return Err(Failure::partial(format!(
                "merged feature id missing in scenario {index}"
            )));
        }
        read_object(&recovered, 1, 10, feature_id, &feature_data)?;
        if let Some((extra_id, extra_data)) = &extra {
            if recovered.object_id_by_name(1, 10, b"extra").ok() != Some(*extra_id) {
                return Err(Failure::partial(format!(
                    "merged extra id missing in scenario {index}"
                )));
            }
            read_object(&recovered, 1, 10, *extra_id, extra_data)?;
        }
    } else if matches!(recovered.object_id_by_name(1, 10, b"feature"), Ok(_)) {
        return Err(Failure::partial(format!(
            "previous merge root exposed feature in scenario {index}"
        )));
    }
    let acknowledged_checks = if extra.is_some() { 4 } else { 3 };
    let mut recovered = recovered;
    let after_data = format!("after-{index}").into_bytes();
    let after_id = recovered
        .put_object(1, 10, b"after", &after_data)
        .map_err(|error| Failure::partial(format!("post-recovery put failed: {error}")))?;
    let final_durable = recovered.into_device().durable();
    let reopened = StorageService::open(SimDisk::fresh(&final_durable, Rng::new(0)), &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("post-commit store open failed: {error}")))?;
    let final_count = reopened
        .branch_object_count(1, 10)
        .map_err(|error| Failure::partial(format!("final count failed: {error}")))?;
    if final_count != target_count + 1 {
        return Err(Failure::partial(format!(
            "post-recovery object count mismatch in scenario {index}"
        )));
    }
    read_object(&reopened, 1, 10, after_id, &after_data)?;
    read_object(&reopened, 1, 10, base_id, &base_data)?;
    Ok(ScenarioStats {
        previous: matches_prev,
        next: matches_next,
        acknowledged_checks,
        post_commits: 1,
    })
}

fn run_storage_restore(
    q: u64,
    index: u64,
    mut rng: Rng,
    formatted: &[Sector],
) -> Result<ScenarioStats, Failure> {
    let plan = choose_plan(q, 2);
    let crash_rng = rng;
    let source_disk = SimDisk::fresh(formatted, Rng::new(0));
    let mut source = StorageService::open(source_disk, &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("source store open failed: {error}")))?;
    source
        .create_domain(1)
        .map_err(|error| store_fail("source create_domain", error))?;
    source
        .create_branch(1, 10)
        .map_err(|error| store_fail("source create_branch", error))?;
    let first_data = rng.payload(1, 120);
    let second_data = rng.payload(1, 120);
    let first_name = format!("a{}", index % 1000).into_bytes();
    let second_name = format!("b{}", index % 1000).into_bytes();
    let first_id = source
        .put_object(1, 10, &first_name, &first_data)
        .map_err(|error| store_fail("source put a", error))?;
    let second_id = source
        .put_object(1, 10, &second_name, &second_data)
        .map_err(|error| store_fail("source put b", error))?;
    let mut export = [0u8; MAX_EXPORT_BYTES];
    let export_len = source
        .export_branch(1, 10, &mut export)
        .map_err(|error| store_fail("export", error))?;
    let export_bytes = &export[..export_len];
    let target = SimDisk::fresh(formatted, crash_rng);
    let target_handle = target.clone();
    target_handle.arm(plan);
    match StorageService::restore_into_clean(target, &MASTER_KEY, export_bytes, 50) {
        Err(StorageError::Device(BlockError::Io)) => {}
        Ok(_) => return Err(Failure::internal("restore completed despite armed crash")),
        Err(error) => {
            return Err(Failure::internal(format!(
                "unexpected restore error: {error}"
            )))
        }
    }
    let durable = target_handle.durable();
    let recovered = StorageService::open(SimDisk::fresh(&durable, Rng::new(0)), &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("target recover open failed: {error}")))?;
    let branch_count = recovered.branch_count();
    let (matches_prev, matches_next) = if branch_count == 0 {
        (true, false)
    } else if branch_count == 1
        && recovered.branch_object_count(1, 50).unwrap_or(99) == 2
    {
        (false, true)
    } else {
        return Err(Failure::partial(format!(
            "restore scenario {index} mounted unexpected state branch_count={branch_count}"
        )));
    };
    let first_name_copy = first_name.clone();
    let second_name_copy = second_name.clone();
    if matches_next {
        let found_first = recovered
            .object_id_by_name(1, 50, &first_name_copy)
            .map_err(|error| Failure::partial(format!("restored name missing: {error}")))?;
        let found_second = recovered
            .object_id_by_name(1, 50, &second_name_copy)
            .map_err(|error| Failure::partial(format!("restored name missing: {error}")))?;
        if found_first != first_id || found_second != second_id {
            return Err(Failure::partial(format!(
                "restored stable ids changed in scenario {index}"
            )));
        }
        read_object(&recovered, 1, 50, first_id, &first_data)?;
        read_object(&recovered, 1, 50, second_id, &second_data)?;
    }
    let mut recovered = recovered;
    if matches_prev {
        let retried = StorageService::restore_into_clean(
            recovered.into_device(),
            &MASTER_KEY,
            export_bytes,
            50,
        )
        .map_err(|error| Failure::partial(format!("restore retry failed: {error}")))?;
        let found = retried
            .object_id_by_name(1, 50, &first_name_copy)
            .map_err(|error| Failure::partial(format!("retried name missing: {error}")))?;
        if found != first_id {
            return Err(Failure::partial("retried stable id changed"));
        }
        read_object(&retried, 1, 50, first_id, &first_data)?;
        read_object(&retried, 1, 50, second_id, &second_data)?;
        let final_durable = retried.into_device().durable();
        let reopened = StorageService::open(
            SimDisk::fresh(&final_durable, Rng::new(0)),
            &MASTER_KEY,
        )
        .map_err(|error| Failure::unbootable(format!("retry reopen failed: {error}")))?;
        read_object(&reopened, 1, 50, second_id, &second_data)?;
    } else {
        let after_data = format!("after-{index}").into_bytes();
        let after_id = recovered
            .put_object(1, 50, b"after", &after_data)
            .map_err(|error| Failure::partial(format!("post-restore put failed: {error}")))?;
        let final_durable = recovered.into_device().durable();
        let reopened = StorageService::open(
            SimDisk::fresh(&final_durable, Rng::new(0)),
            &MASTER_KEY,
        )
        .map_err(|error| Failure::unbootable(format!("restored reopen failed: {error}")))?;
        let count = reopened
            .branch_object_count(1, 50)
            .map_err(|error| Failure::partial(format!("restored count failed: {error}")))?;
        if count != 3 {
            return Err(Failure::partial("post-restore object count mismatch"));
        }
        read_object(&reopened, 1, 50, after_id, &after_data)?;
    }
    Ok(ScenarioStats {
        previous: matches_prev,
        next: matches_next,
        acknowledged_checks: if matches_next { 2 } else { 0 },
        post_commits: 1,
    })
}

struct FactExpectation {
    id: u32,
    workspace: u16,
    value: Vec<u8>,
    expires_tick: u64,
}

fn run_memory(
    cat: u64,
    q: u64,
    index: u64,
    mut rng: Rng,
    formatted: &[Sector],
) -> Result<ScenarioStats, Failure> {
    let crash_rng = rng;
    let fact_count: usize = if cat == 7 {
        if q % 2 == 0 { 2 } else { 3 }
    } else {
        3
    };
    let plan = choose_plan(q, (fact_count * 2) as u32);
    let mut source = MemoryService::new(200);
    let mut facts: Vec<FactExpectation> = Vec::new();
    for slot in 0..fact_count {
        let (workspace, scope, expires, key, value): (u16, MemoryScope, u64, Vec<u8>, Vec<u8>) =
            if cat == 8 && slot == 2 {
                let value = format!("temp-{}-{}", index % 100, rng.byte()).into_bytes();
                (
                    2,
                    MemoryScope::new(FactKind::TemporaryContext, SaveRule::SessionOnly),
                    250,
                    format!("temp{slot}").into_bytes(),
                    value,
                )
            } else if slot == 1 {
                let value = format!("pref-{}-{}", index % 100, rng.byte()).into_bytes();
                (
                    1,
                    MemoryScope::new(FactKind::SavedPreference, SaveRule::ExplicitSave),
                    NO_EXPIRY,
                    format!("pref{slot}").into_bytes(),
                    value,
                )
            } else {
                let value = format!("fact-{}-{}", index % 100, rng.byte()).into_bytes();
                (
                    1,
                    MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
                    NO_EXPIRY,
                    format!("fact{slot}").into_bytes(),
                    value,
                )
            };
        let provenance = Provenance {
            author: b"user:robert",
            source: b"recover/test",
            source_digest: [0x5A; 32],
        };
        let fact_id = source
            .put_fact(
                workspace,
                scope,
                &key,
                &value,
                provenance,
                expires,
            )
            .map_err(|error| Failure::internal(format!("memory put_fact failed: {error}")))?;
        facts.push(FactExpectation {
            id: fact_id,
            workspace,
            value,
            expires_tick: expires,
        });
    }
    let backup_disk = SimDisk::fresh(formatted, crash_rng);
    let shared = backup_disk.clone();
    let mut backup_store = StorageService::open(backup_disk, &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("backup store open failed: {error}")))?;
    backup_store
        .create_domain(1)
        .map_err(|error| store_fail("backup create_domain", error))?;
    backup_store
        .create_branch(1, 1)
        .map_err(|error| store_fail("backup create_branch", error))?;
    shared.arm(plan);
    match source.backup_to_storage(&mut backup_store, 1, 1) {
        Err(MemoryError::Storage(StorageError::Device(BlockError::Io))) => {}
        Ok(_) => return Err(Failure::internal("backup completed despite armed crash")),
        Err(error) => {
            return Err(Failure::internal(format!(
                "unexpected backup error: {error}"
            )))
        }
    }
    let durable = shared.durable();
    let recovered_store = StorageService::open(SimDisk::fresh(&durable, Rng::new(0)), &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("backup recover open failed: {error}")))?;
    let count = recovered_store
        .branch_object_count(1, 1)
        .map_err(|error| Failure::partial(format!("backup count failed: {error}")))?;
    let boundary = plan.boundary;
    let completed = ((boundary - 1) / 2) as usize;
    let prev_count = completed;
    let next_count = if boundary % 2 == 0 {
        completed + 1
    } else {
        completed
    };
    if count != prev_count && count != next_count {
        return Err(Failure::partial(format!(
            "memory scenario {index} recovered backup count {count} not in {prev_count}..={next_count}"
        )));
    }
    let matches_prev = count == prev_count;
    let matches_next = count == next_count && next_count != prev_count;
    for slot in 0..count.min(fact_count) {
        let name = format!("mem-{slot}").into_bytes();
        let object_id = recovered_store
            .object_id_by_name(1, 1, &name)
            .map_err(|error| Failure::lost(format!("backup object missing: {error}")))?;
        let mut buffer = vec![0u8; FACT_RECORD_BYTES];
        let length = recovered_store
            .read_object(1, 1, object_id, &mut buffer)
            .map_err(|error| Failure::lost(format!("backup object unreadable: {error}")))?;
        if length != FACT_RECORD_BYTES {
            return Err(Failure::partial(format!(
                "backup object wrong length in scenario {index}"
            )));
        }
    }
    let deletion_log: Vec<DeletionRecord> = if cat == 8 {
        source
            .delete_fact(1, facts[1].id)
            .map_err(|error| Failure::internal(format!("delete_fact failed: {error}")))?;
        source.deletion_records().to_vec()
    } else {
        Vec::new()
    };
    let now_ticks = 260u64;
    let (restored, report) = MemoryService::restore_from_storage(
        &recovered_store,
        1,
        1,
        &deletion_log,
        now_ticks,
    )
    .map_err(|error| Failure::partial(format!("restore_from_storage failed: {error}")))?;
    if report.backup_objects != count {
        return Err(Failure::partial(format!(
            "restore report backup_objects mismatch in scenario {index}"
        )));
    }
    let mut expected_restored = 0usize;
    let mut expected_deleted = 0usize;
    let mut expected_expired = 0usize;
    for slot in 0..count.min(fact_count) {
        let fact = &facts[slot];
        let deleted = cat == 8 && slot == 1;
        let expired = fact.expires_tick != NO_EXPIRY && now_ticks >= fact.expires_tick;
        if deleted {
            expected_deleted += 1;
        } else if expired {
            expected_expired += 1;
        } else {
            expected_restored += 1;
            let restored_fact = restored
                .get_fact(fact.workspace, fact.id)
                .map_err(|error| Failure::lost(format!("restored fact missing: {error}")))?;
            if restored_fact.value_bytes() != fact.value.as_slice() {
                return Err(Failure::lost("restored fact value changed"));
            }
        }
        if deleted || expired {
            if restored.get_fact(fact.workspace, fact.id).is_ok() {
                return Err(Failure::partial(format!(
                    "deleted or expired fact resurrected in scenario {index}"
                )));
            }
        }
    }
    if report.restored_facts != expected_restored
        || report.filtered_deleted != expected_deleted
        || report.filtered_expired != expected_expired
        || report.retained_inaccessible_copies != expected_deleted + expected_expired
        || report.deletion_records_reapplied != deletion_log.len()
        || restored.live_fact_count() != expected_restored
    {
        return Err(Failure::partial(format!(
            "restore report mismatch in scenario {index}"
        )));
    }
    let acknowledged_checks = completed as u64;
    let mut recovered_store = recovered_store;
    let after_id = recovered_store
        .put_object(1, 1, b"after", b"post-crash")
        .map_err(|error| Failure::partial(format!("post-recovery backup put failed: {error}")))?;
    let final_durable = recovered_store.into_device().durable();
    let reopened = StorageService::open(SimDisk::fresh(&final_durable, Rng::new(0)), &MASTER_KEY)
        .map_err(|error| Failure::unbootable(format!("backup post-commit open failed: {error}")))?;
    let final_count = reopened
        .branch_object_count(1, 1)
        .map_err(|error| Failure::partial(format!("final backup count failed: {error}")))?;
    if final_count != count + 1 {
        return Err(Failure::partial(
            "post-recovery backup object count mismatch",
        ));
    }
    read_object(&reopened, 1, 1, after_id, b"post-crash")?;
    Ok(ScenarioStats {
        previous: matches_prev,
        next: matches_next,
        acknowledged_checks,
        post_commits: 1,
    })
}

fn parse_args() -> (u64, u64) {
    let mut total = DEFAULT_TOTAL;
    let mut seed = DEFAULT_SEED;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--total" => {
                let Some(value) = args.next() else {
                    eprintln!("missing value for --total");
                    process::exit(2);
                };
                let Ok(parsed) = value.parse::<u64>() else {
                    eprintln!("invalid --total value: {value}");
                    process::exit(2);
                };
                if parsed == 0 {
                    eprintln!("--total must be positive");
                    process::exit(2);
                }
                total = parsed;
            }
            "--seed" => {
                let Some(value) = args.next() else {
                    eprintln!("missing value for --seed");
                    process::exit(2);
                };
                let Ok(parsed) = value.parse::<u64>() else {
                    eprintln!("invalid --seed value: {value}");
                    process::exit(2);
                };
                seed = parsed;
            }
            _ => {
                eprintln!("unknown argument: {arg}");
                process::exit(2);
            }
        }
    }
    (total, seed)
}

fn main() {
    let (total, base_seed) = parse_args();
    let formatted = formatted_block_durable();
    let mut counters = Counters::default();
    for index in 0..total {
        let cat = index % 10;
        if cat == 9 {
            continue;
        }
        let q = index / 10;
        let rng = Rng::new(scenario_seed(base_seed, index));
        let plan_boundary = if cat <= 3 || (4..=6).contains(&cat) {
            2
        } else {
            if cat == 7 && q % 2 == 0 { 4 } else { 6 }
        };
        let plan = choose_plan(q, plan_boundary);
        let result = match cat {
            0..=3 => {
                counters.block_scenarios += 1;
                run_block(cat, q, index, rng, &formatted)
            }
            4..=5 => {
                counters.storage_scenarios += 1;
                run_storage_merge(cat, q, index, rng, &formatted)
            }
            6 => {
                counters.storage_scenarios += 1;
                run_storage_restore(q, index, rng, &formatted)
            }
            7..=8 => {
                counters.memory_scenarios += 1;
                run_memory(cat, q, index, rng, &formatted)
            }
            _ => continue,
        };
        counters.scenarios += 1;
        counters.record_boundary(plan);
        match result {
            Ok(stats) => counters.record_stats(stats),
            Err(failure) => counters.record_failure(failure),
        }
    }
    let boundary_json = format!("{{{}}}", counters
        .boundary_counts
        .iter()
        .map(|(key, value)| format!("\"{key}\":{value}"))
        .collect::<Vec<_>>()
        .join(","));
    println!(
        "RECOVER_RUST_RESULT {{\"scenarios\":{},\"block_scenarios\":{},\"storage_scenarios\":{},\"memory_scenarios\":{},\"previous_roots\":{},\"next_roots\":{},\"lost_acknowledged_writes\":{},\"partial_roots\":{},\"unbootable_slot_pairs\":{},\"acknowledged_write_checks\":{},\"post_recovery_commits\":{},\"internal_errors\":{},\"failures\":{},\"boundary_counts\":{}}}",
        counters.scenarios,
        counters.block_scenarios,
        counters.storage_scenarios,
        counters.memory_scenarios,
        counters.previous_roots,
        counters.next_roots,
        counters.lost_acknowledged_writes,
        counters.partial_roots,
        counters.unbootable_slot_pairs,
        counters.acknowledged_write_checks,
        counters.post_recovery_commits,
        counters.internal_errors,
        counters.failures,
        boundary_json
    );
    if counters.failures != 0 {
        process::exit(1);
    }
}
