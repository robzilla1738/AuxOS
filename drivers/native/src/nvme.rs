use crate::error::IoError;
use crate::types::{DeviceTick, ReclaimReport, ResourceUsage};

/// Block sector size used by the simulated NVMe namespace.
pub const SECTOR_SIZE: usize = 512;
/// Number of sectors in the simulated NVMe backing store.
pub const NVME_BACKING_SECTORS: u64 = 16;
/// Fixed depth of the simulated NVMe submission/completion queue.
pub const NVME_QUEUE_DEPTH: usize = 4;
/// Maximum sectors transferred by one simulated NVMe request.
pub const NVME_MAX_TRANSFER_SECTORS: u16 = 4;
/// Maximum bytes transferred by one simulated NVMe request.
pub const NVME_MAX_TRANSFER_BYTES: usize = NVME_MAX_TRANSFER_SECTORS as usize * SECTOR_SIZE;
/// Default deterministic completion latency for simulated NVMe requests.
pub const NVME_DEFAULT_LATENCY_TICKS: u64 = 1;

const BACKING_BYTES: usize = NVME_BACKING_SECTORS as usize * SECTOR_SIZE;
const SECTOR_SIZE_U64: u64 = SECTOR_SIZE as u64;

/// Monotonic simulated NVMe request identifier.
pub type NvmeRequestId = u32;

/// Result of polling one simulated NVMe request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmePoll {
    /// Request is still pending on the simulated controller.
    Pending,
    /// Request completed and its queue slot/buffer was reaped.
    Completed {
        /// Bytes transferred for reads/writes; zero for flush.
        bytes: usize,
    },
}

/// Observable status of the simulated NVMe fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeStatus {
    /// Occupied queue slots (pending or completed-not-reaped).
    pub queue_used: usize,
    /// Maximum queue depth.
    pub queue_depth: usize,
    /// Requests still pending completion.
    pub pending: usize,
    /// Completed requests still awaiting reaping.
    pub completed_unreaped: usize,
    /// Current future-request completion latency in ticks.
    pub latency_ticks: u64,
    /// Total accepted requests since fixture creation.
    pub requests_submitted: u64,
    /// Total requests completed by the simulated controller.
    pub requests_completed: u64,
    /// Write requests committed to the simulated backing store.
    pub writes_committed: u64,
    /// Flush requests completed.
    pub flushes_completed: u64,
    /// Simulated namespace size in sectors.
    pub backing_sectors: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NvmeOpcode {
    Read,
    Write,
    Flush,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NvmeEntryState {
    Pending,
    Completed,
}

#[derive(Debug, Clone, Copy)]
struct NvmeEntry {
    used: bool,
    request_id: NvmeRequestId,
    opcode: NvmeOpcode,
    lba: u64,
    sector_count: u16,
    state: NvmeEntryState,
    complete_tick: u64,
    deadline_tick: u64,
    buffer: [u8; NVME_MAX_TRANSFER_BYTES],
}

impl NvmeEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            request_id: 0,
            opcode: NvmeOpcode::Flush,
            lba: 0,
            sector_count: 0,
            state: NvmeEntryState::Pending,
            complete_tick: 0,
            deadline_tick: 0,
            buffer: [0; NVME_MAX_TRANSFER_BYTES],
        }
    }

    fn transfer_bytes(&self) -> u64 {
        match self.opcode {
            NvmeOpcode::Read | NvmeOpcode::Write => u64::from(self.sector_count) * SECTOR_SIZE_U64,
            NvmeOpcode::Flush => 0,
        }
    }
}

/// Deterministic software fixture for the NVMe block-request protocol.
///
/// This is explicitly a simulation: it owns a fixed in-memory namespace and a bounded
/// queue. It performs no PCIe, MMIO, DMA or NVMe controller access.
#[derive(Debug)]
pub(crate) struct SimulatedNvme {
    queue: [NvmeEntry; NVME_QUEUE_DEPTH],
    backing: [u8; BACKING_BYTES],
    latency_ticks: u64,
    next_request_id: NvmeRequestId,
    requests_submitted: u64,
    requests_completed: u64,
    writes_committed: u64,
    flushes_completed: u64,
}

impl SimulatedNvme {
    pub(crate) const fn new() -> Self {
        Self {
            queue: [NvmeEntry::empty(); NVME_QUEUE_DEPTH],
            backing: [0; BACKING_BYTES],
            latency_ticks: NVME_DEFAULT_LATENCY_TICKS,
            next_request_id: 1,
            requests_submitted: 0,
            requests_completed: 0,
            writes_committed: 0,
            flushes_completed: 0,
        }
    }

    pub(crate) fn set_latency(&mut self, latency_ticks: u64) -> Result<(), IoError> {
        if latency_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        self.latency_ticks = latency_ticks;
        Ok(())
    }

    fn validate_range(lba: u64, sector_count: u16) -> Result<(), IoError> {
        if sector_count == 0 || sector_count > NVME_MAX_TRANSFER_SECTORS {
            return Err(IoError::NvmeInvalidLength);
        }
        let end = lba
            .checked_add(u64::from(sector_count))
            .ok_or(IoError::NvmeOutOfRange)?;
        if end > NVME_BACKING_SECTORS {
            return Err(IoError::NvmeOutOfRange);
        }
        Ok(())
    }

    fn next_timing(&self, now: u64, timeout_ticks: u64) -> Result<(u64, u64), IoError> {
        let complete_tick = now
            .checked_add(self.latency_ticks)
            .ok_or(IoError::CounterExhausted)?;
        let deadline_tick = now
            .checked_add(timeout_ticks)
            .ok_or(IoError::CounterExhausted)?;
        Ok((complete_tick, deadline_tick))
    }

    fn next_identifier(&self) -> Result<(NvmeRequestId, NvmeRequestId), IoError> {
        let request_id = self.next_request_id;
        let next = request_id.checked_add(1).ok_or(IoError::CounterExhausted)?;
        Ok((request_id, next))
    }

    pub(crate) fn submit_read(
        &mut self,
        now: u64,
        lba: u64,
        sector_count: u16,
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        if timeout_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        Self::validate_range(lba, sector_count)?;
        let slot_index = self
            .queue
            .iter()
            .position(|entry| !entry.used)
            .ok_or(IoError::NvmeQueueFull)?;
        let (complete_tick, deadline_tick) = self.next_timing(now, timeout_ticks)?;
        let (request_id, next_request_id) = self.next_identifier()?;
        let Some(slot) = self.queue.get_mut(slot_index) else {
            return Err(IoError::NvmeQueueFull);
        };
        *slot = NvmeEntry {
            used: true,
            request_id,
            opcode: NvmeOpcode::Read,
            lba,
            sector_count,
            state: NvmeEntryState::Pending,
            complete_tick,
            deadline_tick,
            buffer: [0; NVME_MAX_TRANSFER_BYTES],
        };
        self.next_request_id = next_request_id;
        self.requests_submitted = self.requests_submitted.saturating_add(1);
        Ok(request_id)
    }

    pub(crate) fn submit_write(
        &mut self,
        now: u64,
        lba: u64,
        data: &[u8],
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        if timeout_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        if data.is_empty()
            || data.len() > NVME_MAX_TRANSFER_BYTES
            || !data.len().is_multiple_of(SECTOR_SIZE)
        {
            return Err(IoError::NvmeInvalidLength);
        }
        let sector_count =
            u16::try_from(data.len() / SECTOR_SIZE).map_err(|_| IoError::NvmeInvalidLength)?;
        Self::validate_range(lba, sector_count)?;
        let slot_index = self
            .queue
            .iter()
            .position(|entry| !entry.used)
            .ok_or(IoError::NvmeQueueFull)?;
        let (complete_tick, deadline_tick) = self.next_timing(now, timeout_ticks)?;
        let (request_id, next_request_id) = self.next_identifier()?;
        let mut buffer = [0u8; NVME_MAX_TRANSFER_BYTES];
        let Some(destination) = buffer.get_mut(..data.len()) else {
            return Err(IoError::NvmeInvalidLength);
        };
        destination.copy_from_slice(data);
        let Some(slot) = self.queue.get_mut(slot_index) else {
            return Err(IoError::NvmeQueueFull);
        };
        *slot = NvmeEntry {
            used: true,
            request_id,
            opcode: NvmeOpcode::Write,
            lba,
            sector_count,
            state: NvmeEntryState::Pending,
            complete_tick,
            deadline_tick,
            buffer,
        };
        self.next_request_id = next_request_id;
        self.requests_submitted = self.requests_submitted.saturating_add(1);
        Ok(request_id)
    }

    pub(crate) fn submit_flush(
        &mut self,
        now: u64,
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        if timeout_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        let slot_index = self
            .queue
            .iter()
            .position(|entry| !entry.used)
            .ok_or(IoError::NvmeQueueFull)?;
        let (complete_tick, deadline_tick) = self.next_timing(now, timeout_ticks)?;
        let (request_id, next_request_id) = self.next_identifier()?;
        let Some(slot) = self.queue.get_mut(slot_index) else {
            return Err(IoError::NvmeQueueFull);
        };
        *slot = NvmeEntry {
            used: true,
            request_id,
            opcode: NvmeOpcode::Flush,
            lba: 0,
            sector_count: 0,
            state: NvmeEntryState::Pending,
            complete_tick,
            deadline_tick,
            buffer: [0; NVME_MAX_TRANSFER_BYTES],
        };
        self.next_request_id = next_request_id;
        self.requests_submitted = self.requests_submitted.saturating_add(1);
        Ok(request_id)
    }

    pub(crate) fn poll(
        &mut self,
        request_id: NvmeRequestId,
        read_out: &mut [u8],
    ) -> Result<NvmePoll, IoError> {
        let Some(index) = self
            .queue
            .iter()
            .position(|entry| entry.used && entry.request_id == request_id)
        else {
            return Err(IoError::NvmeInvalidRequest);
        };
        let Some(entry) = self.queue.get(index) else {
            return Err(IoError::NvmeInvalidRequest);
        };
        if entry.state == NvmeEntryState::Pending {
            return Ok(NvmePoll::Pending);
        }
        let opcode = entry.opcode;
        let bytes = if opcode == NvmeOpcode::Flush {
            0
        } else {
            usize::from(entry.sector_count) * SECTOR_SIZE
        };
        if opcode == NvmeOpcode::Read {
            if read_out.len() < bytes {
                return Err(IoError::BufferTooSmall);
            }
            let Some(source) = entry.buffer.get(..bytes) else {
                return Err(IoError::BufferTooSmall);
            };
            let Some(destination) = read_out.get_mut(..bytes) else {
                return Err(IoError::BufferTooSmall);
            };
            destination.copy_from_slice(source);
        }
        let Some(slot) = self.queue.get_mut(index) else {
            return Err(IoError::NvmeInvalidRequest);
        };
        *slot = NvmeEntry::empty();
        Ok(NvmePoll::Completed { bytes })
    }

    pub(crate) fn advance(&mut self, now: u64) -> DeviceTick {
        let mut completed = 0u32;
        let mut timed_out = 0u32;
        let mut requests_completed = self.requests_completed;
        let mut writes_committed = self.writes_committed;
        let mut flushes_completed = self.flushes_completed;
        let queue = &mut self.queue;
        let backing = &mut self.backing;
        loop {
            let mut next: Option<(usize, NvmeEntry)> = None;
            for (index, entry) in queue.iter().enumerate() {
                if !entry.used
                    || entry.state != NvmeEntryState::Pending
                    || entry.complete_tick > entry.deadline_tick
                    || entry.complete_tick > now
                {
                    continue;
                }
                let replace = match next {
                    None => true,
                    Some((_, best)) => {
                        (entry.complete_tick, entry.request_id)
                            < (best.complete_tick, best.request_id)
                    }
                };
                if replace {
                    next = Some((index, *entry));
                }
            }
            let Some((index, mut entry)) = next else {
                break;
            };
            let bytes = usize::from(entry.sector_count) * SECTOR_SIZE;
            let offset = usize::try_from(entry.lba)
                .ok()
                .and_then(|lba| lba.checked_mul(SECTOR_SIZE));
            if let Some(start) = offset
                && let Some(end) = start.checked_add(bytes)
            {
                match entry.opcode {
                    NvmeOpcode::Read => {
                        if let (Some(source), Some(destination)) =
                            (backing.get(start..end), entry.buffer.get_mut(..bytes))
                        {
                            destination.copy_from_slice(source);
                        }
                    }
                    NvmeOpcode::Write => {
                        if let (Some(destination), Some(source)) =
                            (backing.get_mut(start..end), entry.buffer.get(..bytes))
                        {
                            destination.copy_from_slice(source);
                            writes_committed = writes_committed.saturating_add(1);
                        }
                    }
                    NvmeOpcode::Flush => {
                        flushes_completed = flushes_completed.saturating_add(1);
                    }
                }
            }
            entry.state = NvmeEntryState::Completed;
            if let Some(slot) = queue.get_mut(index) {
                *slot = entry;
            }
            requests_completed = requests_completed.saturating_add(1);
            completed = completed.saturating_add(1);
        }
        for entry in queue.iter() {
            if entry.used
                && entry.state == NvmeEntryState::Pending
                && entry.complete_tick > entry.deadline_tick
                && entry.deadline_tick <= now
            {
                timed_out = timed_out.saturating_add(1);
            }
        }
        self.requests_completed = requests_completed;
        self.writes_committed = writes_committed;
        self.flushes_completed = flushes_completed;
        DeviceTick {
            completed,
            timed_out,
        }
    }

    pub(crate) fn resource_usage(&self) -> ResourceUsage {
        let mut queue_used = 0u32;
        let mut reserved_bytes = 0u64;
        for entry in &self.queue {
            if entry.used {
                queue_used = queue_used.saturating_add(1);
                reserved_bytes = reserved_bytes.saturating_add(entry.transfer_bytes());
            }
        }
        ResourceUsage {
            pending_operations: queue_used,
            queued_items: 0,
            owned_buffers: 0,
            reserved_bytes,
        }
    }

    pub(crate) fn reset_for_restart(&mut self, _now: u64) -> ReclaimReport {
        let mut pending_operations = 0u32;
        let mut reserved_bytes = 0u64;
        for entry in &mut self.queue {
            if entry.used {
                pending_operations = pending_operations.saturating_add(1);
                reserved_bytes = reserved_bytes.saturating_add(entry.transfer_bytes());
            }
            *entry = NvmeEntry::empty();
        }
        ReclaimReport {
            pending_operations,
            reserved_bytes,
            ..ReclaimReport::ZERO
        }
    }

    pub(crate) fn status(&self) -> NvmeStatus {
        let mut queue_used = 0usize;
        let mut pending = 0usize;
        let mut completed_unreaped = 0usize;
        for entry in &self.queue {
            if !entry.used {
                continue;
            }
            queue_used += 1;
            match entry.state {
                NvmeEntryState::Pending => pending += 1,
                NvmeEntryState::Completed => completed_unreaped += 1,
            }
        }
        NvmeStatus {
            queue_used,
            queue_depth: NVME_QUEUE_DEPTH,
            pending,
            completed_unreaped,
            latency_ticks: self.latency_ticks,
            requests_submitted: self.requests_submitted,
            requests_completed: self.requests_completed,
            writes_committed: self.writes_committed,
            flushes_completed: self.flushes_completed,
            backing_sectors: NVME_BACKING_SECTORS,
        }
    }
}
