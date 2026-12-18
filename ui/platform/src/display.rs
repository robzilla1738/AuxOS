//! Double-buffered display surface handoff with explicit completion fences.

use core::fmt;

pub const VIEWPORT_WIDTH: u32 = 640;
pub const VIEWPORT_HEIGHT: u32 = 400;
pub const BYTES_PER_PIXEL: usize = 4;
pub const FRAME_BYTES: usize =
    (VIEWPORT_WIDTH as usize) * (VIEWPORT_HEIGHT as usize) * BYTES_PER_PIXEL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayError {
    InvalidProducer,
    BufferBusy,
    StaleLease,
    FenceNotSignaled,
    InvalidBufferSize,
    StateCorrupt,
    SequenceExhausted,
}

impl fmt::Display for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidProducer => "invalid_display_producer",
            Self::BufferBusy => "back_buffer_busy",
            Self::StaleLease => "stale_frame_lease",
            Self::FenceNotSignaled => "completion_fence_not_signaled",
            Self::InvalidBufferSize => "invalid_surface_buffer_size",
            Self::StateCorrupt => "display_state_corrupt",
            Self::SequenceExhausted => "display_sequence_exhausted",
        })
    }
}

/// Completion fence for acquire (before producer writes) or release/present (before scanout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionFence {
    sequence: u64,
    signaled: bool,
}

impl CompletionFence {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn is_signaled(&self) -> bool {
        self.signaled
    }
}

/// Producer ownership lease for the back buffer after the acquire fence completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLease {
    surface: u8,
    generation: u64,
    producer: u32,
    acquire_sequence: u64,
}

impl FrameLease {
    pub fn surface(&self) -> u8 {
        self.surface
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn producer(&self) -> u32 {
        self.producer
    }

    pub fn acquire_sequence(&self) -> u64 {
        self.acquire_sequence
    }
}

/// Release/present lease holding the pending release fence that must be signaled before scanout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentLease {
    frame: FrameLease,
    release_fence: CompletionFence,
    buffered: bool,
}

impl PresentLease {
    pub fn frame(&self) -> FrameLease {
        self.frame
    }

    pub fn release_fence(&self) -> CompletionFence {
        self.release_fence
    }

    pub fn signal_release(&mut self) -> Result<(), DisplayError> {
        if self.buffered {
            return Err(DisplayError::StateCorrupt);
        }
        self.release_fence.signaled = true;
        self.buffered = true;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentReceipt {
    pub frame_sequence: u64,
    pub surface_generation: u64,
    pub bytes_scanned_out: usize,
    pub release_fence_sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackState {
    Free,
    Writing,
    ReleasePending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BackSlot {
    state: BackState,
    generation: u64,
    producer: u32,
    acquire_sequence: u64,
    release_sequence: u64,
}

impl BackSlot {
    const fn free() -> Self {
        Self {
            state: BackState::Free,
            generation: 0,
            producer: 0,
            acquire_sequence: 0,
            release_sequence: 0,
        }
    }
}

/// Display service state; pixel buffers cross the handoff boundary explicitly at scanout.
#[derive(Debug)]
pub struct DisplayService {
    back: BackSlot,
    front_generation: u64,
    next_sequence: u64,
    presented_frames: u64,
    handoffs: u64,
    last_acquire_fence: Option<CompletionFence>,
    last_release_fence: Option<CompletionFence>,
}

impl DisplayService {
    pub const fn new() -> Self {
        Self {
            back: BackSlot::free(),
            front_generation: 0,
            next_sequence: 0,
            presented_frames: 0,
            handoffs: 0,
            last_acquire_fence: None,
            last_release_fence: None,
        }
    }

    pub fn front_generation(&self) -> u64 {
        self.front_generation
    }

    pub fn presented_frames(&self) -> u64 {
        self.presented_frames
    }

    pub fn handoff_count(&self) -> u64 {
        self.handoffs
    }

    pub fn last_acquire_fence(&self) -> Option<CompletionFence> {
        self.last_acquire_fence
    }

    pub fn last_release_fence(&self) -> Option<CompletionFence> {
        self.last_release_fence
    }

    fn next_sequence(&mut self) -> Result<u64, DisplayError> {
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(DisplayError::SequenceExhausted)?;
        Ok(self.next_sequence)
    }

    /// Acquire the back buffer for a single producer after the acquire completion fence.
    pub fn acquire_back_buffer(
        &mut self,
        producer: u32,
    ) -> Result<(FrameLease, CompletionFence), DisplayError> {
        if producer == 0 {
            return Err(DisplayError::InvalidProducer);
        }
        if self.back.state != BackState::Free {
            return Err(DisplayError::BufferBusy);
        }
        let sequence = self.next_sequence()?;
        let generation = self
            .back
            .generation
            .checked_add(1)
            .ok_or(DisplayError::SequenceExhausted)?;
        self.back = BackSlot {
            state: BackState::Writing,
            generation,
            producer,
            acquire_sequence: sequence,
            release_sequence: 0,
        };
        let acquire = CompletionFence {
            sequence,
            signaled: true,
        };
        self.last_acquire_fence = Some(acquire);
        self.handoffs += 1;
        Ok((
            FrameLease {
                surface: 1,
                generation,
                producer,
                acquire_sequence: sequence,
            },
            acquire,
        ))
    }

    /// Move the owned back buffer to the pending-release state and return its present fence.
    pub fn prepare_present(&mut self, lease: FrameLease) -> Result<PresentLease, DisplayError> {
        if self.back.state != BackState::Writing
            || self.back.generation != lease.generation
            || self.back.producer != lease.producer
            || self.back.acquire_sequence != lease.acquire_sequence
            || lease.surface != 1
        {
            return Err(DisplayError::StaleLease);
        }
        let release_sequence = self.next_sequence()?;
        self.back.state = BackState::ReleasePending;
        self.back.release_sequence = release_sequence;
        Ok(PresentLease {
            frame: lease,
            release_fence: CompletionFence {
                sequence: release_sequence,
                signaled: false,
            },
            buffered: false,
        })
    }

    /// Scan out the back buffer into the front buffer only after the release fence is signaled.
    pub fn scanout(
        &mut self,
        present: PresentLease,
        back: &[u8],
        front: &mut [u8],
    ) -> Result<PresentReceipt, DisplayError> {
        if back.len() != FRAME_BYTES || front.len() != FRAME_BYTES {
            return Err(DisplayError::InvalidBufferSize);
        }
        if self.back.state != BackState::ReleasePending
            || self.back.generation != present.frame.generation
            || self.back.producer != present.frame.producer
            || self.back.acquire_sequence != present.frame.acquire_sequence
            || self.back.release_sequence != present.release_fence.sequence
        {
            return Err(DisplayError::StaleLease);
        }
        if !present.release_fence.signaled {
            return Err(DisplayError::FenceNotSignaled);
        }
        front.copy_from_slice(back);
        self.presented_frames += 1;
        self.front_generation = present.frame.generation;
        self.last_release_fence = Some(present.release_fence);
        self.back = BackSlot {
            state: BackState::Free,
            generation: self.back.generation,
            producer: 0,
            acquire_sequence: 0,
            release_sequence: 0,
        };
        Ok(PresentReceipt {
            frame_sequence: self.presented_frames,
            surface_generation: self.front_generation,
            bytes_scanned_out: FRAME_BYTES,
            release_fence_sequence: present.release_fence.sequence,
        })
    }
}

impl Default for DisplayService {
    fn default() -> Self {
        Self::new()
    }
}
