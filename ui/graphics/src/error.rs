//! Presentation error and device-loss reason vocabulary.

use core::fmt;

/// Cause of a device-loss transition in the accelerated presentation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLossReason {
    QueueReset,
    FenceTimeout,
    DeviceHang,
    HardwareRemoved,
    SimulationInjected,
}

impl DeviceLossReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueueReset => "queue_reset",
            Self::FenceTimeout => "fence_timeout",
            Self::DeviceHang => "device_hang",
            Self::HardwareRemoved => "hardware_removed",
            Self::SimulationInjected => "simulation_injected",
        }
    }
}

/// Deterministic presentation, fence, scene and tolerance-comparison errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphicsError {
    InvalidFrameId,
    InvalidFrameSize,
    BufferSizeMismatch,
    FrameBusy,
    SceneLimitExceeded,
    SceneInvalid,
    ProtectedRegionOverlap,
    ProtectedSurfaceDamaged,
    FenceNotSignaled,
    StaleFence,
    StaleFrameTarget,
    DeviceLost(DeviceLossReason),
    SequenceExhausted,
    EditTooLarge,
}

impl fmt::Display for GraphicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceLost(reason) => write!(f, "device_lost:{reason}"),
            other => f.write_str(match other {
                Self::InvalidFrameId => "invalid_frame_id",
                Self::InvalidFrameSize => "invalid_frame_size",
                Self::BufferSizeMismatch => "buffer_size_mismatch",
                Self::FrameBusy => "frame_busy",
                Self::SceneLimitExceeded => "scene_limit_exceeded",
                Self::SceneInvalid => "scene_invalid",
                Self::ProtectedRegionOverlap => "protected_region_overlap",
                Self::ProtectedSurfaceDamaged => "protected_surface_damaged",
                Self::FenceNotSignaled => "fence_not_signaled",
                Self::StaleFence => "stale_fence",
                Self::StaleFrameTarget => "stale_frame_target",
                Self::SequenceExhausted => "sequence_exhausted",
                Self::EditTooLarge => "edit_too_large",
                Self::DeviceLost(_) => "device_lost",
            }),
        }
    }
}
