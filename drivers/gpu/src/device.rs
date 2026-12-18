use crate::types::{
    AccountSnapshot, BudgetLimits, CounterSources, DeviceProfile, DeviceState, DriverError,
    Identity, JobReceipt, ResetOutcome, SafetyClass, Usage,
};
use crate::{
    DEVICE_MEMORY_BYTES, MAX_JOB_BYTES, MAX_PRINCIPALS, MAX_QUEUE_DEPTH, MAX_ROUNDS, digest_bytes,
};

const SIM_ENGINE_SETUP_CYCLES: u64 = 8;
const SIM_ENGINE_CYCLES_PER_BYTE_ROUND: u64 = 3;
const SIM_ENGINE_COUNTER_QUANTUM_CYCLES: u64 = 4;

/// Result of beginning a reset: queued work was canceled and reservations released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetProgress {
    pub generation: u64,
    pub canceled_jobs: u64,
    pub released_reservations: Usage,
}

/// Result of completing a reset attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetResult {
    pub generation: u64,
    pub state: DeviceState,
    pub confirmed: bool,
    pub memory_clear_confirmed: bool,
    pub memory_cleared_bytes: u64,
    pub canceled_jobs: u64,
    pub released_reservations: Usage,
}

/// Validated ledger totals and queued-work view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconciliation {
    pub total_charged: Usage,
    pub total_reserved: Usage,
    pub queued_jobs: usize,
    pub queued_residency_cycles: u64,
    pub device_clock_cycles: u64,
}

/// Driver counters and state snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverStats {
    pub state: DeviceState,
    pub generation: u64,
    pub submitted_jobs: u64,
    pub completed_jobs: u64,
    pub canceled_jobs: u64,
    pub queued_jobs: usize,
    pub resets_confirmed: u64,
    pub quarantines: u64,
    pub job_memory_cleared_bytes: u64,
    pub reset_memory_cleared_bytes: u64,
    pub reuse_preclears: u64,
    pub device_clock_cycles: u64,
}

#[derive(Debug, Clone, Copy)]
struct PrincipalAccount {
    principal: Identity,
    limits: BudgetLimits,
    reserved: Usage,
    charged: Usage,
    active: bool,
}

const INACTIVE_ACCOUNT: PrincipalAccount = PrincipalAccount {
    principal: Identity::EMPTY,
    limits: BudgetLimits::ZERO,
    reserved: Usage::ZERO,
    charged: Usage::ZERO,
    active: false,
};

#[derive(Debug, Clone, Copy)]
struct QueuedJob {
    job_id: u64,
    principal: Identity,
    input: [u8; MAX_JOB_BYTES],
    input_len: usize,
    rounds: u16,
    cost: Usage,
    counters: CounterSources,
}

#[derive(Debug, Clone, Copy)]
struct PendingReset {
    canceled_jobs: u64,
    released_reservations: Usage,
}

#[derive(Debug, Clone, Copy)]
struct DeviceMemory {
    bytes: [u8; DEVICE_MEMORY_BYTES],
    active_len: usize,
    reuse_preclears: u64,
}

impl DeviceMemory {
    const fn new() -> Self {
        Self {
            bytes: [0; DEVICE_MEMORY_BYTES],
            active_len: 0,
            reuse_preclears: 0,
        }
    }

    fn in_use(&self) -> bool {
        self.active_len != 0
    }

    fn allocate(&mut self, len: usize) -> Result<(), DriverError> {
        if self.in_use() {
            return Err(DriverError::MemoryInUse);
        }
        if len == 0 || len > DEVICE_MEMORY_BYTES {
            return Err(DriverError::MemoryExhausted);
        }
        let region = self
            .bytes
            .get_mut(..len)
            .ok_or(DriverError::MemoryExhausted)?;
        let dirty = region.iter().any(|byte| *byte != 0);
        if dirty {
            for byte in region.iter_mut() {
                *byte = 0;
            }
            self.reuse_preclears = self
                .reuse_preclears
                .checked_add(1)
                .ok_or(DriverError::CounterOverflow)?;
        }
        self.active_len = len;
        Ok(())
    }

    fn write_active(&mut self, data: &[u8]) -> Result<(), DriverError> {
        if data.len() != self.active_len {
            return Err(DriverError::MemoryLengthMismatch);
        }
        let region = self
            .bytes
            .get_mut(..self.active_len)
            .ok_or(DriverError::MemoryInUse)?;
        region.copy_from_slice(data);
        Ok(())
    }

    fn transform_round(&mut self, round: u16) -> Result<(), DriverError> {
        let len = self.active_len;
        if len == 0 {
            return Err(DriverError::MemoryInUse);
        }
        let round_byte = u8::try_from(round).map_err(|_| DriverError::InvalidJobRounds)?;
        let region = self.bytes.get_mut(..len).ok_or(DriverError::MemoryInUse)?;
        for (index, byte) in region.iter_mut().enumerate() {
            let index_byte = u8::try_from(index).map_err(|_| DriverError::MemoryExhausted)?;
            *byte = byte
                .wrapping_mul(31)
                .wrapping_add(index_byte.wrapping_mul(17))
                .wrapping_add(round_byte.wrapping_mul(0x5a))
                .rotate_left(1);
        }
        Ok(())
    }

    fn read_active_into(&self, out: &mut [u8]) -> Result<(), DriverError> {
        let len = self.active_len;
        if len == 0 {
            return Err(DriverError::MemoryInUse);
        }
        let src = self.bytes.get(..len).ok_or(DriverError::MemoryInUse)?;
        let dst = out.get_mut(..len).ok_or(DriverError::BufferTooSmall)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn release_and_clear(&mut self) -> Result<u64, DriverError> {
        let len = self.active_len;
        if len == 0 {
            return Err(DriverError::MemoryInUse);
        }
        let cleared = u64::try_from(len).map_err(|_| DriverError::CounterOverflow)?;
        let region = self.bytes.get_mut(..len).ok_or(DriverError::MemoryInUse)?;
        for byte in region.iter_mut() {
            *byte = 0;
        }
        self.active_len = 0;
        Ok(cleared)
    }

    fn clear_all(&mut self) -> u64 {
        for byte in self.bytes.iter_mut() {
            *byte = 0;
        }
        self.active_len = 0;
        u64::try_from(DEVICE_MEMORY_BYTES).unwrap_or(0)
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn reuse_preclears(&self) -> u64 {
        self.reuse_preclears
    }
}

fn simulated_engine_cycles(input_len: usize, rounds: u16) -> Result<u64, DriverError> {
    let bytes = u64::try_from(input_len).map_err(|_| DriverError::CounterOverflow)?;
    let rounds = u64::from(rounds);
    let per_round = bytes
        .checked_mul(rounds)
        .ok_or(DriverError::CounterOverflow)?;
    let operations = per_round
        .checked_mul(SIM_ENGINE_CYCLES_PER_BYTE_ROUND)
        .ok_or(DriverError::CounterOverflow)?;
    let raw = SIM_ENGINE_SETUP_CYCLES
        .checked_add(operations)
        .ok_or(DriverError::CounterOverflow)?;
    let quantum_rounding = SIM_ENGINE_COUNTER_QUANTUM_CYCLES
        .checked_sub(1)
        .ok_or(DriverError::CounterOverflow)?;
    let adjusted = raw
        .checked_add(quantum_rounding)
        .ok_or(DriverError::CounterOverflow)?;
    let quantized = adjusted / SIM_ENGINE_COUNTER_QUANTUM_CYCLES;
    quantized
        .checked_mul(SIM_ENGINE_COUNTER_QUANTUM_CYCLES)
        .ok_or(DriverError::CounterOverflow)
}

/// Deterministic software GPU driver fixture with a bounded queue and charging ledger.
///
/// This is explicitly a **simulation for development only**. It is not a physical hardware
/// driver and never claims physical qualification.
#[derive(Debug, Clone)]
pub struct SimulatedGpu {
    profile: DeviceProfile,
    state: DeviceState,
    generation: u64,
    owner: Option<Identity>,
    accounts: [PrincipalAccount; MAX_PRINCIPALS],
    queue: [Option<QueuedJob>; MAX_QUEUE_DEPTH],
    queue_len: usize,
    memory: DeviceMemory,
    next_job_id: u64,
    clock_cycles: u64,
    submitted_jobs: u64,
    completed_jobs: u64,
    canceled_jobs: u64,
    resets_confirmed: u64,
    quarantines: u64,
    job_memory_cleared_bytes: u64,
    reset_memory_cleared_bytes: u64,
    pending_reset: Option<PendingReset>,
}

impl SimulatedGpu {
    /// Opens a simulated device from a profile.
    ///
    /// Profiles lacking reset or memory-clear capability are rejected because the driver can
    /// never safely reuse such a device. Missing counters do not prevent opening, but job
    /// admission rejects them with [`DriverError::CounterUnavailable`].
    pub fn open(profile: DeviceProfile) -> Result<Self, DriverError> {
        if !profile.reset_supported || !profile.memory_clear_supported {
            return Err(DriverError::UnsupportedDeviceProfile);
        }
        Ok(Self {
            profile,
            state: DeviceState::Ready,
            generation: 1,
            owner: None,
            accounts: [INACTIVE_ACCOUNT; MAX_PRINCIPALS],
            queue: [None; MAX_QUEUE_DEPTH],
            queue_len: 0,
            memory: DeviceMemory::new(),
            next_job_id: 1,
            clock_cycles: 0,
            submitted_jobs: 0,
            completed_jobs: 0,
            canceled_jobs: 0,
            resets_confirmed: 0,
            quarantines: 0,
            job_memory_cleared_bytes: 0,
            reset_memory_cleared_bytes: 0,
            pending_reset: None,
        })
    }

    pub const fn profile(&self) -> DeviceProfile {
        self.profile
    }

    pub const fn safety_class(&self) -> SafetyClass {
        self.profile.safety_class()
    }

    pub const fn state(&self) -> DeviceState {
        self.state
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn owner(&self) -> Option<Identity> {
        self.owner
    }

    pub const fn queue_len(&self) -> usize {
        self.queue_len
    }

    /// This simulation can never claim physical qualification.
    pub const fn physical_qualified(&self) -> bool {
        false
    }

    pub fn stats(&self) -> DriverStats {
        DriverStats {
            state: self.state,
            generation: self.generation,
            submitted_jobs: self.submitted_jobs,
            completed_jobs: self.completed_jobs,
            canceled_jobs: self.canceled_jobs,
            queued_jobs: self.queue_len,
            resets_confirmed: self.resets_confirmed,
            quarantines: self.quarantines,
            job_memory_cleared_bytes: self.job_memory_cleared_bytes,
            reset_memory_cleared_bytes: self.reset_memory_cleared_bytes,
            reuse_preclears: self.memory.reuse_preclears(),
            device_clock_cycles: self.clock_cycles,
        }
    }

    /// Read-only view of the simulated device-memory arena (test/diagnostic use only).
    pub fn simulated_device_memory(&self) -> &[u8] {
        self.memory.bytes()
    }

    /// Binds the single owner of an exclusive device; idempotent for the same principal.
    pub fn bind_owner(&mut self, principal: Identity) -> Result<(), DriverError> {
        self.ensure_ready()?;
        if self.safety_class() != SafetyClass::Exclusive {
            return Err(DriverError::DeviceNotExclusive);
        }
        match self.owner {
            Some(existing) if existing != principal => Err(DriverError::DeviceExclusive),
            _ => {
                self.owner = Some(principal);
                Ok(())
            }
        }
    }

    /// Releases exclusive ownership. Pending work must be drained or reset first.
    pub fn release_owner(&mut self, principal: Identity) -> Result<(), DriverError> {
        self.ensure_ready()?;
        if self.safety_class() != SafetyClass::Exclusive {
            return Err(DriverError::DeviceNotExclusive);
        }
        match self.owner {
            None => Err(DriverError::DeviceUnclaimed),
            Some(existing) if existing != principal => Err(DriverError::DeviceExclusive),
            Some(_) => {
                if self.queue_len != 0 {
                    return Err(DriverError::QueueNotEmpty);
                }
                self.owner = None;
                Ok(())
            }
        }
    }

    /// Registers a principal and its cumulative budget limits.
    pub fn register_principal(
        &mut self,
        principal: Identity,
        limits: BudgetLimits,
    ) -> Result<(), DriverError> {
        if self.account_index(principal).is_some() {
            return Err(DriverError::PrincipalAlreadyRegistered);
        }
        let slot = self
            .accounts
            .iter_mut()
            .find(|account| !account.active)
            .ok_or(DriverError::PrincipalTableFull)?;
        *slot = PrincipalAccount {
            principal,
            limits,
            reserved: Usage::ZERO,
            charged: Usage::ZERO,
            active: true,
        };
        Ok(())
    }

    /// Returns the current limits and reserved/charged usage for a principal.
    pub fn account_snapshot(&self, principal: Identity) -> Result<AccountSnapshot, DriverError> {
        let index = self
            .account_index(principal)
            .ok_or(DriverError::UnknownPrincipal)?;
        let account = self
            .accounts
            .get(index)
            .ok_or(DriverError::UnknownPrincipal)?;
        Ok(AccountSnapshot {
            principal: account.principal,
            limits: account.limits,
            reserved: account.reserved,
            charged: account.charged,
        })
    }

    /// Submits a bounded job into the FIFO queue, reserving its complete cost up front.
    pub fn submit(
        &mut self,
        principal: Identity,
        input: &[u8],
        rounds: u16,
    ) -> Result<u64, DriverError> {
        self.ensure_ready()?;
        if self.safety_class() == SafetyClass::Exclusive {
            match self.owner {
                None => return Err(DriverError::DeviceUnclaimed),
                Some(owner) if owner != principal => return Err(DriverError::DeviceExclusive),
                Some(_) => {}
            }
        }
        let input_len = input.len();
        if input_len == 0 || input_len > MAX_JOB_BYTES {
            return Err(DriverError::InvalidJobPayload);
        }
        if rounds == 0 || rounds > MAX_ROUNDS {
            return Err(DriverError::InvalidJobRounds);
        }
        if self.profile.counters.any_unavailable() {
            return Err(DriverError::CounterUnavailable);
        }
        if self.queue_len >= MAX_QUEUE_DEPTH {
            return Err(DriverError::QueueFull);
        }
        let account_index = self
            .account_index(principal)
            .ok_or(DriverError::UnknownPrincipal)?;
        let account = self
            .accounts
            .get(account_index)
            .copied()
            .ok_or(DriverError::UnknownPrincipal)?;
        let (_sums, _count, queue_wait_cycles) = self.queued_account_usage()?;
        let engine_cycles = simulated_engine_cycles(input_len, rounds)?;
        let transfer_each = u64::try_from(input_len).map_err(|_| DriverError::CounterOverflow)?;
        let transfer_bytes = transfer_each
            .checked_mul(2)
            .ok_or(DriverError::CounterOverflow)?;
        let residency_cycles = engine_cycles
            .checked_add(transfer_bytes)
            .ok_or(DriverError::CounterOverflow)?;
        let cost = Usage {
            engine_cycles,
            queue_wait_cycles,
            residency_cycles,
            transfer_bytes,
        };
        let new_reserved = account
            .reserved
            .checked_add(cost)
            .ok_or(DriverError::BudgetExceeded)?;
        let committed = new_reserved
            .checked_add(account.charged)
            .ok_or(DriverError::BudgetExceeded)?;
        if !committed.fits_within(account.limits) {
            return Err(DriverError::BudgetExceeded);
        }
        let job_id = self.next_job_id;
        let next_job_id = self
            .next_job_id
            .checked_add(1)
            .ok_or(DriverError::CounterOverflow)?;
        let submitted_jobs = self
            .submitted_jobs
            .checked_add(1)
            .ok_or(DriverError::CounterOverflow)?;
        let mut staged = [0u8; MAX_JOB_BYTES];
        let staged_slice = staged
            .get_mut(..input_len)
            .ok_or(DriverError::InvalidJobPayload)?;
        staged_slice.copy_from_slice(input);
        let job = QueuedJob {
            job_id,
            principal,
            input: staged,
            input_len,
            rounds,
            cost,
            counters: self.profile.counters,
        };
        let updated_account = PrincipalAccount {
            reserved: new_reserved,
            ..account
        };
        let queue_slot = self
            .queue
            .get_mut(self.queue_len)
            .ok_or(DriverError::QueueFull)?;
        *queue_slot = Some(job);
        self.queue_len = self
            .queue_len
            .checked_add(1)
            .ok_or(DriverError::AccountingInconsistent)?;
        let account_slot = self
            .accounts
            .get_mut(account_index)
            .ok_or(DriverError::UnknownPrincipal)?;
        *account_slot = updated_account;
        self.next_job_id = next_job_id;
        self.submitted_jobs = submitted_jobs;
        Ok(job_id)
    }

    /// Executes the next queued job in FIFO order and returns its receipt.
    pub fn execute_next(&mut self, out: &mut [u8]) -> Result<Option<JobReceipt>, DriverError> {
        self.ensure_ready()?;
        let Some(job) = self.front_job()? else {
            return Ok(None);
        };
        if out.len() < job.input_len {
            return Err(DriverError::BufferTooSmall);
        }
        if self.safety_class() == SafetyClass::Exclusive {
            match self.owner {
                Some(owner) if owner == job.principal => {}
                Some(_) => return Err(DriverError::DeviceExclusive),
                None => return Err(DriverError::DeviceUnclaimed),
            }
        }
        let account_index = self
            .account_index(job.principal)
            .ok_or(DriverError::UnknownPrincipal)?;
        let account = self
            .accounts
            .get(account_index)
            .copied()
            .ok_or(DriverError::UnknownPrincipal)?;
        let new_reserved = account
            .reserved
            .checked_sub(job.cost)
            .ok_or(DriverError::AccountingInconsistent)?;
        let new_charged = account
            .charged
            .checked_add(job.cost)
            .ok_or(DriverError::CounterOverflow)?;
        let committed = new_charged
            .checked_add(new_reserved)
            .ok_or(DriverError::CounterOverflow)?;
        if !committed.fits_within(account.limits) {
            return Err(DriverError::AccountingInconsistent);
        }
        let new_clock = self
            .clock_cycles
            .checked_add(job.cost.residency_cycles)
            .ok_or(DriverError::CounterOverflow)?;
        let completed_jobs = self
            .completed_jobs
            .checked_add(1)
            .ok_or(DriverError::CounterOverflow)?;
        let transfer_each =
            u64::try_from(job.input_len).map_err(|_| DriverError::CounterOverflow)?;
        let expected_transfer = transfer_each
            .checked_mul(2)
            .ok_or(DriverError::CounterOverflow)?;
        if job.cost.transfer_bytes != expected_transfer {
            return Err(DriverError::AccountingInconsistent);
        }
        let new_memory_total = self
            .job_memory_cleared_bytes
            .checked_add(transfer_each)
            .ok_or(DriverError::CounterOverflow)?;
        if self.memory.in_use() {
            return Err(DriverError::MemoryInUse);
        }
        let staged_input = job
            .input
            .get(..job.input_len)
            .ok_or(DriverError::InvalidJobPayload)?;
        self.memory.allocate(job.input_len)?;
        self.memory.write_active(staged_input)?;
        for step in 0..job.rounds {
            let round = step.checked_add(1).ok_or(DriverError::InvalidJobRounds)?;
            self.memory.transform_round(round)?;
        }
        self.memory.read_active_into(out)?;
        let output_slice = out
            .get(..job.input_len)
            .ok_or(DriverError::BufferTooSmall)?;
        let output_digest = digest_bytes(output_slice);
        let memory_cleared_bytes = self.memory.release_and_clear()?;
        if memory_cleared_bytes != transfer_each {
            return Err(DriverError::AccountingInconsistent);
        }
        let updated_account = PrincipalAccount {
            reserved: new_reserved,
            charged: new_charged,
            ..account
        };
        let account_slot = self
            .accounts
            .get_mut(account_index)
            .ok_or(DriverError::UnknownPrincipal)?;
        *account_slot = updated_account;
        self.pop_front()?;
        self.clock_cycles = new_clock;
        self.completed_jobs = completed_jobs;
        self.job_memory_cleared_bytes = new_memory_total;
        Ok(Some(JobReceipt {
            job_id: job.job_id,
            principal: job.principal,
            device_generation: self.generation,
            input_len: job.input_len,
            output_len: job.input_len,
            rounds: job.rounds,
            output_digest,
            engine_cycles: job.cost.engine_cycles,
            queue_wait_cycles: job.cost.queue_wait_cycles,
            residency_cycles: job.cost.residency_cycles,
            transfer_bytes_in: transfer_each,
            transfer_bytes_out: transfer_each,
            memory_cleared_bytes,
            counters: job.counters,
        }))
    }

    /// Begins a reset, canceling all queued work and releasing every reservation.
    pub fn begin_reset(&mut self) -> Result<ResetProgress, DriverError> {
        match self.state {
            DeviceState::Ready => {}
            DeviceState::Resetting => return Err(DriverError::AlreadyResetting),
            DeviceState::Quarantined => return Err(DriverError::DeviceQuarantined),
        }
        if self.memory.in_use() {
            return Err(DriverError::MemoryInUse);
        }
        let (sums, queued_jobs, _residency) = self.queued_account_usage()?;
        let mut released = Usage::ZERO;
        for (account, sum) in self.accounts.iter().zip(sums.iter()) {
            if account.active {
                if account.reserved != *sum {
                    return Err(DriverError::AccountingInconsistent);
                }
            } else if !sum.is_zero() {
                return Err(DriverError::AccountingInconsistent);
            }
            released = released
                .checked_add(*sum)
                .ok_or(DriverError::CounterOverflow)?;
        }
        let canceled = u64::try_from(queued_jobs).map_err(|_| DriverError::CounterOverflow)?;
        let new_canceled = self
            .canceled_jobs
            .checked_add(canceled)
            .ok_or(DriverError::CounterOverflow)?;
        for account in self.accounts.iter_mut() {
            account.reserved = Usage::ZERO;
        }
        for slot in self.queue.iter_mut() {
            *slot = None;
        }
        self.queue_len = 0;
        self.owner = None;
        self.canceled_jobs = new_canceled;
        self.pending_reset = Some(PendingReset {
            canceled_jobs: canceled,
            released_reservations: released,
        });
        self.state = DeviceState::Resetting;
        Ok(ResetProgress {
            generation: self.generation,
            canceled_jobs: canceled,
            released_reservations: released,
        })
    }

    /// Completes a reset. Only a confirmed-clean device returns to service; otherwise the
    /// device is quarantined permanently for this driver instance.
    pub fn complete_reset(&mut self, outcome: ResetOutcome) -> Result<ResetResult, DriverError> {
        if self.state != DeviceState::Resetting {
            return Err(DriverError::ResetNotInProgress);
        }
        let pending = self.pending_reset.ok_or(DriverError::ResetNotInProgress)?;
        let confirmed = matches!(outcome, ResetOutcome::ConfirmedClean);
        let new_generation = self
            .generation
            .checked_add(1)
            .ok_or(DriverError::CounterOverflow)?;
        let planned_clear =
            u64::try_from(DEVICE_MEMORY_BYTES).map_err(|_| DriverError::CounterOverflow)?;
        let new_reset_memory_total = if confirmed {
            self.reset_memory_cleared_bytes
                .checked_add(planned_clear)
                .ok_or(DriverError::CounterOverflow)?
        } else {
            self.reset_memory_cleared_bytes
        };
        let new_resets_confirmed = if confirmed {
            self.resets_confirmed
                .checked_add(1)
                .ok_or(DriverError::CounterOverflow)?
        } else {
            self.resets_confirmed
        };
        let new_quarantines = if confirmed {
            self.quarantines
        } else {
            self.quarantines
                .checked_add(1)
                .ok_or(DriverError::CounterOverflow)?
        };
        let memory_cleared_bytes = if confirmed {
            let cleared = self.memory.clear_all();
            if cleared != planned_clear {
                return Err(DriverError::AccountingInconsistent);
            }
            cleared
        } else {
            0
        };
        self.pending_reset = None;
        self.generation = new_generation;
        self.owner = None;
        self.resets_confirmed = new_resets_confirmed;
        self.quarantines = new_quarantines;
        if confirmed {
            self.reset_memory_cleared_bytes = new_reset_memory_total;
            self.state = DeviceState::Ready;
        } else {
            self.state = DeviceState::Quarantined;
        }
        Ok(ResetResult {
            generation: new_generation,
            state: self.state,
            confirmed,
            memory_clear_confirmed: confirmed,
            memory_cleared_bytes,
            canceled_jobs: pending.canceled_jobs,
            released_reservations: pending.released_reservations,
        })
    }

    /// Validates and returns the complete ledger/queue reconciliation.
    pub fn reconcile(&self) -> Result<Reconciliation, DriverError> {
        let (sums, queued_jobs, queued_residency_cycles) = self.queued_account_usage()?;
        let mut total_charged = Usage::ZERO;
        let mut total_reserved = Usage::ZERO;
        for (account, sum) in self.accounts.iter().zip(sums.iter()) {
            if account.active {
                if account.reserved != *sum {
                    return Err(DriverError::AccountingInconsistent);
                }
                let committed = account
                    .charged
                    .checked_add(account.reserved)
                    .ok_or(DriverError::CounterOverflow)?;
                if !committed.fits_within(account.limits) {
                    return Err(DriverError::AccountingInconsistent);
                }
                total_charged = total_charged
                    .checked_add(account.charged)
                    .ok_or(DriverError::CounterOverflow)?;
                total_reserved = total_reserved
                    .checked_add(account.reserved)
                    .ok_or(DriverError::CounterOverflow)?;
            } else if !sum.is_zero() || !account.reserved.is_zero() || !account.charged.is_zero() {
                return Err(DriverError::AccountingInconsistent);
            }
        }
        if self.safety_class() == SafetyClass::Exclusive {
            for slot in self.queue.iter().take(self.queue_len) {
                let job = slot.ok_or(DriverError::AccountingInconsistent)?;
                if self.owner != Some(job.principal) {
                    return Err(DriverError::AccountingInconsistent);
                }
            }
        } else if self.owner.is_some() {
            return Err(DriverError::AccountingInconsistent);
        }
        match self.state {
            DeviceState::Ready => {
                if self.pending_reset.is_some() {
                    return Err(DriverError::AccountingInconsistent);
                }
            }
            DeviceState::Resetting => {
                if self.pending_reset.is_none() || queued_jobs != 0 || self.owner.is_some() {
                    return Err(DriverError::AccountingInconsistent);
                }
            }
            DeviceState::Quarantined => {
                if self.pending_reset.is_some() || queued_jobs != 0 || self.owner.is_some() {
                    return Err(DriverError::AccountingInconsistent);
                }
            }
        }
        Ok(Reconciliation {
            total_charged,
            total_reserved,
            queued_jobs,
            queued_residency_cycles,
            device_clock_cycles: self.clock_cycles,
        })
    }

    fn ensure_ready(&self) -> Result<(), DriverError> {
        match self.state {
            DeviceState::Ready => Ok(()),
            DeviceState::Resetting => Err(DriverError::DeviceResetting),
            DeviceState::Quarantined => Err(DriverError::DeviceQuarantined),
        }
    }

    fn account_index(&self, principal: Identity) -> Option<usize> {
        self.accounts
            .iter()
            .position(|account| account.active && account.principal == principal)
    }

    fn front_job(&self) -> Result<Option<QueuedJob>, DriverError> {
        if self.queue_len == 0 {
            return Ok(None);
        }
        if self.queue_len > MAX_QUEUE_DEPTH {
            return Err(DriverError::AccountingInconsistent);
        }
        let slot = self
            .queue
            .first()
            .ok_or(DriverError::AccountingInconsistent)?;
        let job = slot.ok_or(DriverError::AccountingInconsistent)?;
        Ok(Some(job))
    }

    fn pop_front(&mut self) -> Result<(), DriverError> {
        if self.queue_len == 0 {
            return Err(DriverError::AccountingInconsistent);
        }
        let slice = self
            .queue
            .get_mut(..self.queue_len)
            .ok_or(DriverError::AccountingInconsistent)?;
        slice.rotate_left(1);
        let last = self
            .queue_len
            .checked_sub(1)
            .ok_or(DriverError::AccountingInconsistent)?;
        let slot = self
            .queue
            .get_mut(last)
            .ok_or(DriverError::AccountingInconsistent)?;
        *slot = None;
        self.queue_len = last;
        Ok(())
    }

    fn queued_account_usage(&self) -> Result<([Usage; MAX_PRINCIPALS], usize, u64), DriverError> {
        if self.queue_len > MAX_QUEUE_DEPTH {
            return Err(DriverError::AccountingInconsistent);
        }
        let mut sums = [Usage::ZERO; MAX_PRINCIPALS];
        let mut count = 0usize;
        let mut residency_total = 0u64;
        for (index, slot) in self.queue.iter().enumerate() {
            if index < self.queue_len {
                let job = slot.ok_or(DriverError::AccountingInconsistent)?;
                count = count.checked_add(1).ok_or(DriverError::CounterOverflow)?;
                let account_index = self
                    .account_index(job.principal)
                    .ok_or(DriverError::AccountingInconsistent)?;
                let sum = sums
                    .get_mut(account_index)
                    .ok_or(DriverError::AccountingInconsistent)?;
                *sum = sum
                    .checked_add(job.cost)
                    .ok_or(DriverError::CounterOverflow)?;
                residency_total = residency_total
                    .checked_add(job.cost.residency_cycles)
                    .ok_or(DriverError::CounterOverflow)?;
            } else if slot.is_some() {
                return Err(DriverError::AccountingInconsistent);
            }
        }
        if count != self.queue_len {
            return Err(DriverError::AccountingInconsistent);
        }
        Ok((sums, count, residency_total))
    }
}
