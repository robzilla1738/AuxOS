//! Presentation renderer state machine with explicit fences, device-loss fallback and restart.

use crate::backend::{
    BackendInfo, CpuFallbackBackend, DeviceLossPoint, PresentReceipt, PresentationBackend,
    SimulatedAcceleratedBackend,
};
use crate::error::{DeviceLossReason, GraphicsError};
use crate::raster::{FrameBuffer, RenderArtifact};
use crate::scene::RuneFrame;

/// Active presentation mode. Fallback remains latched until an explicit renderer restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RendererMode {
    SoftwareSimulatedAccelerated,
    CpuFallback {
        reason: DeviceLossReason,
        since_frame: u64,
    },
}

impl RendererMode {
    pub const fn is_fallback(self) -> bool {
        matches!(self, Self::CpuFallback { .. })
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::SoftwareSimulatedAccelerated => "software_simulated_accelerated",
            Self::CpuFallback { .. } => "cpu_fallback_recovery",
        }
    }

    pub const fn loss_reason(self) -> Option<DeviceLossReason> {
        match self {
            Self::SoftwareSimulatedAccelerated => None,
            Self::CpuFallback { reason, .. } => Some(reason),
        }
    }
}

/// Result of an explicit renderer restart after device loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartReport {
    pub restart_count: u32,
    pub previous_mode: RendererMode,
    pub new_epoch: u64,
}

/// Complete presentation result for one frame.
#[derive(Debug, Clone, PartialEq)]
pub struct PresentationReport {
    pub frame_id: u64,
    pub backend: BackendInfo,
    pub fallback_used: bool,
    pub recovered_loss: Option<DeviceLossReason>,
    pub receipt: PresentReceipt,
    pub artifact: RenderArtifact,
}

/// Drives a backend transaction through the strict acquire -> render-complete -> release fence
/// order. Any device loss returns `DeviceLost` before scanout commits a partial frame.
pub fn present_frame_with_backend<B: PresentationBackend + ?Sized>(
    backend: &mut B,
    frame: &RuneFrame,
    front: &mut FrameBuffer,
) -> Result<(PresentReceipt, RenderArtifact), GraphicsError> {
    let target = backend.begin_frame(frame.id())?;
    backend.wait_fence(target.acquire_fence())?;
    let submission = backend.submit_render(target, frame)?;
    backend.wait_fence(submission.complete_fence())?;
    let request = backend.prepare_present(submission)?;
    backend.wait_fence(request.release_fence())?;
    backend.commit_present(request, front)
}

/// Renderer owning both the software-simulated accelerated device and the CPU recovery backend.
#[derive(Debug)]
pub struct Renderer {
    accelerated: SimulatedAcceleratedBackend,
    cpu: CpuFallbackBackend,
    mode: RendererMode,
    loss_count: u32,
    restart_count: u32,
    accelerated_frames: u64,
    fallback_frames: u64,
}

impl Renderer {
    pub fn new() -> Self {
        Self {
            accelerated: SimulatedAcceleratedBackend::new(),
            cpu: CpuFallbackBackend::new(),
            mode: RendererMode::SoftwareSimulatedAccelerated,
            loss_count: 0,
            restart_count: 0,
            accelerated_frames: 0,
            fallback_frames: 0,
        }
    }

    pub const fn mode(&self) -> RendererMode {
        self.mode
    }

    pub const fn is_fallback(&self) -> bool {
        self.mode.is_fallback()
    }

    pub fn backend_info(&self) -> BackendInfo {
        match self.mode {
            RendererMode::SoftwareSimulatedAccelerated => self.accelerated.info(),
            RendererMode::CpuFallback { .. } => self.cpu.info(),
        }
    }

    pub const fn loss_count(&self) -> u32 {
        self.loss_count
    }

    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    pub const fn accelerated_frames(&self) -> u64 {
        self.accelerated_frames
    }

    pub const fn fallback_frames(&self) -> u64 {
        self.fallback_frames
    }

    pub fn accelerated_epoch(&self) -> u64 {
        self.accelerated.epoch()
    }

    /// Arm a deterministic device-loss fault at an explicit fence/commit point.
    pub fn arm_accelerated_device_loss(
        &mut self,
        point: DeviceLossPoint,
        reason: DeviceLossReason,
    ) {
        self.accelerated.arm_device_loss(point, reason);
    }

    /// Immediately mark the simulated accelerated device lost, taking effect on the next frame.
    pub fn inject_accelerated_loss(
        &mut self,
        reason: DeviceLossReason,
    ) -> Result<(), GraphicsError> {
        self.accelerated.inject_device_loss(reason)
    }

    pub fn present_frame(
        &mut self,
        frame: &RuneFrame,
        front: &mut FrameBuffer,
    ) -> Result<PresentationReport, GraphicsError> {
        match self.mode {
            RendererMode::SoftwareSimulatedAccelerated => {
                match present_frame_with_backend(&mut self.accelerated, frame, front) {
                    Ok((receipt, artifact)) => {
                        self.accelerated_frames = self.accelerated_frames.saturating_add(1);
                        Ok(PresentationReport {
                            frame_id: frame.id(),
                            backend: receipt.backend(),
                            fallback_used: false,
                            recovered_loss: None,
                            receipt,
                            artifact,
                        })
                    }
                    Err(GraphicsError::DeviceLost(reason)) => {
                        self.loss_count = self.loss_count.saturating_add(1);
                        self.mode = RendererMode::CpuFallback {
                            reason,
                            since_frame: frame.id(),
                        };
                        let (receipt, artifact) =
                            present_frame_with_backend(&mut self.cpu, frame, front)?;
                        self.fallback_frames = self.fallback_frames.saturating_add(1);
                        Ok(PresentationReport {
                            frame_id: frame.id(),
                            backend: receipt.backend(),
                            fallback_used: true,
                            recovered_loss: Some(reason),
                            receipt,
                            artifact,
                        })
                    }
                    Err(error) => Err(error),
                }
            }
            RendererMode::CpuFallback { .. } => {
                let (receipt, artifact) = present_frame_with_backend(&mut self.cpu, frame, front)?;
                self.fallback_frames = self.fallback_frames.saturating_add(1);
                Ok(PresentationReport {
                    frame_id: frame.id(),
                    backend: receipt.backend(),
                    fallback_used: true,
                    recovered_loss: None,
                    receipt,
                    artifact,
                })
            }
        }
    }

    /// Restart the accelerated device in a fresh epoch, clearing fallback mode.
    pub fn restart(&mut self) -> Result<RestartReport, GraphicsError> {
        let previous_mode = self.mode;
        self.accelerated.reset()?;
        self.mode = RendererMode::SoftwareSimulatedAccelerated;
        self.restart_count = self.restart_count.saturating_add(1);
        Ok(RestartReport {
            restart_count: self.restart_count,
            previous_mode,
            new_epoch: self.accelerated.epoch(),
        })
    }
}

impl Default for Renderer {
    fn default() -> Self {
        Self::new()
    }
}
