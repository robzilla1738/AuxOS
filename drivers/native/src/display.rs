use crate::digest_bytes;
use crate::error::IoError;
use crate::types::{DeviceTick, ReclaimReport, ResourceUsage};

/// Simulated fixed scanout width in pixels.
pub const DISPLAY_WIDTH: u16 = 16;
/// Simulated fixed scanout height in pixels.
pub const DISPLAY_HEIGHT: u16 = 8;
/// Simulated RGBA8888 bytes per pixel.
pub const DISPLAY_BYTES_PER_PIXEL: u8 = 4;
/// Fixed size of one simulated scanout buffer in bytes.
pub const DISPLAY_FRAME_BYTES: usize =
    (DISPLAY_WIDTH as usize) * (DISPLAY_HEIGHT as usize) * (DISPLAY_BYTES_PER_PIXEL as usize);
/// Maximum display buffers allocated at once.
pub const DISPLAY_MAX_BUFFERS: usize = 3;
/// Maximum queued/pending scanout operations.
pub const DISPLAY_MAX_PENDING_SCANOUTS: usize = 2;
/// Bound on retained terminal fence records in driver status.
pub const DISPLAY_FENCE_HISTORY: usize = 8;
/// Default deterministic scanout completion latency in ticks.
pub const DISPLAY_DEFAULT_SCANOUT_LATENCY_TICKS: u64 = 1;

/// Monotonic simulated display buffer identifier. Identifiers are never reused.
pub type DisplayBufferId = u32;
/// Monotonic simulated display scanout fence identifier. Identifiers are never reused.
pub type DisplayFenceId = u32;

/// Observable state of one scanout completion fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayFenceStatus {
    /// Scanout has not completed yet.
    Pending,
    /// Scanout completed at `at_tick`; the buffer returned to host ownership.
    Signaled {
        /// Deterministic tick at which scanout completed.
        at_tick: u64,
    },
}

/// Observable status of the simulated display fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayStatus {
    /// Fixed scanout width.
    pub width: u16,
    /// Fixed scanout height.
    pub height: u16,
    /// Bytes per pixel.
    pub bytes_per_pixel: u8,
    /// Allocated buffers (host owned or device owned).
    pub allocated_buffers: usize,
    /// Maximum allocatable buffers.
    pub max_buffers: usize,
    /// Pending scanouts/fences.
    pub pending_scanouts: usize,
    /// Maximum pending scanouts.
    pub max_pending_scanouts: usize,
    /// Future scanout completion latency in ticks.
    pub scanout_latency_ticks: u64,
    /// Total completed scanouts.
    pub frames_presented: u64,
    /// Fence identifier of the most recent completed scanout.
    pub last_fence_id: Option<DisplayFenceId>,
    /// FNV-1a digest of the most recent completed scanout buffer.
    pub last_frame_digest: Option<u64>,
    /// Tick at which the most recent completed scanout finished.
    pub last_frame_tick: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct DisplayBuffer {
    id: DisplayBufferId,
    pixels: [u8; DISPLAY_FRAME_BYTES],
    device_owned: bool,
}

#[derive(Debug, Clone, Copy)]
struct DisplayPending {
    fence_id: DisplayFenceId,
    buffer_id: DisplayBufferId,
    complete_tick: u64,
    deadline_tick: u64,
    digest: u64,
}

#[derive(Debug, Clone, Copy)]
struct FenceRecord {
    fence_id: DisplayFenceId,
    at_tick: u64,
}

/// Deterministic software fixture for the display scanout/fence protocol.
///
/// This is explicitly a simulation: it owns fixed buffers and serialized scanout
/// completions. It performs no display-controller, MMIO, DMA, framebuffer or interrupt access.
#[derive(Debug)]
pub(crate) struct SimulatedDisplay {
    buffers: [Option<DisplayBuffer>; DISPLAY_MAX_BUFFERS],
    pending: [Option<DisplayPending>; DISPLAY_MAX_PENDING_SCANOUTS],
    history: [Option<FenceRecord>; DISPLAY_FENCE_HISTORY],
    history_next: usize,
    hw_busy_until: u64,
    scanout_latency_ticks: u64,
    next_buffer_id: DisplayBufferId,
    next_fence_id: DisplayFenceId,
    frames_presented: u64,
    last_fence_id: Option<DisplayFenceId>,
    last_frame_digest: Option<u64>,
    last_frame_tick: Option<u64>,
}

impl SimulatedDisplay {
    pub(crate) const fn new() -> Self {
        Self {
            buffers: [None; DISPLAY_MAX_BUFFERS],
            pending: [None; DISPLAY_MAX_PENDING_SCANOUTS],
            history: [None; DISPLAY_FENCE_HISTORY],
            history_next: 0,
            hw_busy_until: 0,
            scanout_latency_ticks: DISPLAY_DEFAULT_SCANOUT_LATENCY_TICKS,
            next_buffer_id: 1,
            next_fence_id: 1,
            frames_presented: 0,
            last_fence_id: None,
            last_frame_digest: None,
            last_frame_tick: None,
        }
    }

    pub(crate) fn set_latency(&mut self, latency_ticks: u64) -> Result<(), IoError> {
        if latency_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        self.scanout_latency_ticks = latency_ticks;
        Ok(())
    }

    pub(crate) fn allocate_buffer(&mut self) -> Result<DisplayBufferId, IoError> {
        let slot_index = self
            .buffers
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IoError::DisplayBufferLimit)?;
        let buffer_id = self.next_buffer_id;
        let next_buffer_id = buffer_id.checked_add(1).ok_or(IoError::CounterExhausted)?;
        let Some(slot) = self.buffers.get_mut(slot_index) else {
            return Err(IoError::DisplayBufferLimit);
        };
        *slot = Some(DisplayBuffer {
            id: buffer_id,
            pixels: [0; DISPLAY_FRAME_BYTES],
            device_owned: false,
        });
        self.next_buffer_id = next_buffer_id;
        Ok(buffer_id)
    }

    pub(crate) fn write_buffer(
        &mut self,
        buffer_id: DisplayBufferId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), IoError> {
        let Some(index) = self
            .buffers
            .iter()
            .position(|slot| matches!(slot, Some(buffer) if buffer.id == buffer_id))
        else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        let Some(buffer) = self.buffers.get_mut(index).and_then(|slot| slot.as_mut()) else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        if buffer.device_owned {
            return Err(IoError::DisplayBufferBusy);
        }
        let end = offset
            .checked_add(data.len())
            .ok_or(IoError::DisplayBounds)?;
        if end > DISPLAY_FRAME_BYTES {
            return Err(IoError::DisplayBounds);
        }
        let Some(destination) = buffer.pixels.get_mut(offset..end) else {
            return Err(IoError::DisplayBounds);
        };
        destination.copy_from_slice(data);
        Ok(())
    }

    pub(crate) fn present(
        &mut self,
        now: u64,
        buffer_id: DisplayBufferId,
        timeout_ticks: u64,
    ) -> Result<DisplayFenceId, IoError> {
        if timeout_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        let Some(buffer_index) = self
            .buffers
            .iter()
            .position(|slot| matches!(slot, Some(buffer) if buffer.id == buffer_id))
        else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        let Some(buffer) = self
            .buffers
            .get(buffer_index)
            .and_then(|slot| slot.as_ref())
        else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        if buffer.device_owned {
            return Err(IoError::DisplayBufferBusy);
        }
        if self.pending.iter().filter(|slot| slot.is_some()).count() >= DISPLAY_MAX_PENDING_SCANOUTS
        {
            return Err(IoError::DisplayQueueFull);
        }
        let Some(pending_index) = self.pending.iter().position(|slot| slot.is_none()) else {
            return Err(IoError::DisplayQueueFull);
        };
        let start_tick = if self.hw_busy_until > now {
            self.hw_busy_until
        } else {
            now
        };
        let complete_tick = start_tick
            .checked_add(self.scanout_latency_ticks)
            .ok_or(IoError::CounterExhausted)?;
        let deadline_tick = now
            .checked_add(timeout_ticks)
            .ok_or(IoError::CounterExhausted)?;
        let fence_id = self.next_fence_id;
        let next_fence_id = fence_id.checked_add(1).ok_or(IoError::CounterExhausted)?;
        let digest = digest_bytes(&buffer.pixels);

        let Some(buffer_slot) = self.buffers.get_mut(buffer_index) else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        let Some(buffer_slot) = buffer_slot.as_mut() else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        buffer_slot.device_owned = true;
        let Some(pending_slot) = self.pending.get_mut(pending_index) else {
            return Err(IoError::DisplayQueueFull);
        };
        *pending_slot = Some(DisplayPending {
            fence_id,
            buffer_id,
            complete_tick,
            deadline_tick,
            digest,
        });
        self.next_fence_id = next_fence_id;
        if complete_tick > self.hw_busy_until {
            self.hw_busy_until = complete_tick;
        }
        Ok(fence_id)
    }

    pub(crate) fn fence_status(
        &self,
        fence_id: DisplayFenceId,
    ) -> Result<DisplayFenceStatus, IoError> {
        if self
            .pending
            .iter()
            .flatten()
            .any(|pending| pending.fence_id == fence_id)
        {
            return Ok(DisplayFenceStatus::Pending);
        }
        let Some(record) = self
            .history
            .iter()
            .flatten()
            .find(|record| record.fence_id == fence_id)
        else {
            return Err(IoError::DisplayInvalidFence);
        };
        Ok(DisplayFenceStatus::Signaled {
            at_tick: record.at_tick,
        })
    }

    pub(crate) fn release_buffer(&mut self, buffer_id: DisplayBufferId) -> Result<(), IoError> {
        let Some(index) = self
            .buffers
            .iter()
            .position(|slot| matches!(slot, Some(buffer) if buffer.id == buffer_id))
        else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        let Some(slot) = self.buffers.get(index) else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        let Some(buffer) = slot.as_ref() else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        if buffer.device_owned {
            return Err(IoError::DisplayBufferBusy);
        }
        let Some(slot) = self.buffers.get_mut(index) else {
            return Err(IoError::DisplayInvalidBuffer);
        };
        *slot = None;
        Ok(())
    }

    pub(crate) fn advance(&mut self, now: u64) -> DeviceTick {
        let mut completed = 0u32;
        let mut timed_out = 0u32;
        loop {
            let mut next: Option<(usize, DisplayPending)> = None;
            for (index, slot) in self.pending.iter().enumerate() {
                let Some(pending) = *slot else {
                    continue;
                };
                if pending.complete_tick > pending.deadline_tick || pending.complete_tick > now {
                    continue;
                }
                let replace = match next {
                    None => true,
                    Some((_, best)) => {
                        (pending.complete_tick, pending.fence_id)
                            < (best.complete_tick, best.fence_id)
                    }
                };
                if replace {
                    next = Some((index, pending));
                }
            }
            let Some((pending_index, pending)) = next else {
                break;
            };
            if let Some(slot) = self.pending.get_mut(pending_index) {
                *slot = None;
            }
            if let Some(buffer_index) = self.buffers.iter().position(
                |candidate| matches!(candidate, Some(buffer) if buffer.id == pending.buffer_id),
            ) && let Some(Some(buffer)) = self.buffers.get_mut(buffer_index)
            {
                buffer.device_owned = false;
            }
            if let Some(record_slot) = self.history.get_mut(self.history_next) {
                *record_slot = Some(FenceRecord {
                    fence_id: pending.fence_id,
                    at_tick: pending.complete_tick,
                });
            }
            self.history_next = if self.history_next + 1 >= DISPLAY_FENCE_HISTORY {
                0
            } else {
                self.history_next + 1
            };
            self.frames_presented = self.frames_presented.saturating_add(1);
            self.last_fence_id = Some(pending.fence_id);
            self.last_frame_digest = Some(pending.digest);
            self.last_frame_tick = Some(pending.complete_tick);
            completed = completed.saturating_add(1);
        }
        for slot in &self.pending {
            if let Some(pending) = slot.as_ref()
                && pending.complete_tick > pending.deadline_tick
                && pending.deadline_tick <= now
            {
                timed_out = timed_out.saturating_add(1);
            }
        }
        DeviceTick {
            completed,
            timed_out,
        }
    }

    pub(crate) fn resource_usage(&self) -> ResourceUsage {
        let pending = self.pending.iter().filter(|slot| slot.is_some()).count();
        let buffers = self.buffers.iter().filter(|slot| slot.is_some()).count();
        ResourceUsage {
            pending_operations: pending as u32,
            queued_items: 0,
            owned_buffers: buffers as u32,
            reserved_bytes: (buffers as u64).saturating_mul(DISPLAY_FRAME_BYTES as u64),
        }
    }

    pub(crate) fn reset_for_restart(&mut self, _now: u64) -> ReclaimReport {
        let pending = self.pending.iter().filter(|slot| slot.is_some()).count() as u32;
        let buffers = self.buffers.iter().filter(|slot| slot.is_some()).count() as u32;
        self.pending = [None; DISPLAY_MAX_PENDING_SCANOUTS];
        self.buffers = [None; DISPLAY_MAX_BUFFERS];
        self.history = [None; DISPLAY_FENCE_HISTORY];
        self.history_next = 0;
        self.hw_busy_until = 0;
        self.last_fence_id = None;
        self.last_frame_digest = None;
        self.last_frame_tick = None;
        ReclaimReport {
            pending_operations: pending,
            owned_buffers: buffers,
            reserved_bytes: u64::from(buffers).saturating_mul(DISPLAY_FRAME_BYTES as u64),
            fences_cancelled: pending,
            ..ReclaimReport::ZERO
        }
    }

    pub(crate) fn status(&self) -> DisplayStatus {
        DisplayStatus {
            width: DISPLAY_WIDTH,
            height: DISPLAY_HEIGHT,
            bytes_per_pixel: DISPLAY_BYTES_PER_PIXEL,
            allocated_buffers: self.buffers.iter().filter(|slot| slot.is_some()).count(),
            max_buffers: DISPLAY_MAX_BUFFERS,
            pending_scanouts: self.pending.iter().filter(|slot| slot.is_some()).count(),
            max_pending_scanouts: DISPLAY_MAX_PENDING_SCANOUTS,
            scanout_latency_ticks: self.scanout_latency_ticks,
            frames_presented: self.frames_presented,
            last_fence_id: self.last_fence_id,
            last_frame_digest: self.last_frame_digest,
            last_frame_tick: self.last_frame_tick,
        }
    }
}
