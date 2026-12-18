//! AuxOS Release 3 Rune presentation backend with explicit fences, device-loss handling and
//! CPU recovery (`RENDER`).
//!
//! The crate models a native presentation pipeline over the pinned Rune grant-inspector
//! semantic contract. Because no physical GPU driver or hardware is qualified in this workspace,
//! the accelerated backend is a deterministic **software-simulated device fixture** that executes
//! Rune frames through a real acquire/render/release fence state machine and fault-injection
//! points. Physical acceleration is explicitly reported as `blocked`; the CPU reference backend is
//! the recovery path and is also used for semantic, text and image tolerance comparison.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use core::fmt;

pub mod backend;
pub mod compare;
pub mod error;
pub mod presenter;
pub mod protected;
pub mod raster;
pub mod renderer;
pub mod scene;

pub use backend::{
    BackendInfo, BackendKind, CpuFallbackBackend, DeviceLossPoint, DeviceStatus, Fence,
    FenceRecord, FenceRole, FrameTarget, PresentReceipt, PresentRequest, PresentationBackend,
    RenderSubmission, SimulatedAcceleratedBackend,
};
pub use compare::{TolerancePolicy, ToleranceReport, compare_rendering};
pub use error::{DeviceLossReason, GraphicsError};
pub use presenter::RunePresenter;
pub use protected::ProtectedSurface;
pub use raster::{
    Color, FrameBuffer, ImagePattern, PaintOp, RenderArtifact, TextRun, render_protected_reference,
};
pub use renderer::{
    PresentationReport, Renderer, RendererMode, RestartReport, present_frame_with_backend,
};
pub use scene::{EditField, EditStore, RuneFrame, SemanticNode, SemanticOutput};

pub const RASTER_WIDTH: u32 = auxos_surface_platform::display::VIEWPORT_WIDTH;
pub const RASTER_HEIGHT: u32 = auxos_surface_platform::display::VIEWPORT_HEIGHT;
pub const BYTES_PER_PIXEL: u32 = auxos_surface_platform::display::BYTES_PER_PIXEL as u32;
pub const FRAME_BYTES: usize = auxos_surface_platform::display::FRAME_BYTES;
pub const PIXEL_COUNT: usize = (RASTER_WIDTH as usize) * (RASTER_HEIGHT as usize);

/// Honest qualification status for the accelerated presentation path.
pub const PHYSICAL_ACCELERATION_STATUS: &str = "blocked";

/// Why physical accelerated GPU qualification is blocked in this workspace.
pub const PHYSICAL_ACCELERATION_BLOCKER: &str = "no qualified physical GPU hardware, native GPU driver or DMA/IOMMU display path exists in this workspace";

/// Label used for the deterministic software/simulated accelerated device fixture.
pub const SIMULATED_ACCELERATED_LABEL: &str = "software_simulated_accelerated_fixture";

/// Label used for the deterministic CPU reference/recovery renderer.
pub const CPU_FALLBACK_LABEL: &str = "cpu_reference_renderer";

impl fmt::Display for DeviceLossReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
