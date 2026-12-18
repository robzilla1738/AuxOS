//! Presentation session tying the renderer to durable document edits and the protected surface.

use alloc::vec::Vec;

use auxos_surface_platform::inspector::{FRAME_STEP_MS, InspectorState};

use crate::backend::DeviceLossPoint;
use crate::error::{DeviceLossReason, GraphicsError};
use crate::protected::ProtectedSurface;
use crate::raster::{FrameBuffer, render_protected_reference};
use crate::renderer::{PresentationReport, Renderer, RendererMode, RestartReport};
use crate::scene::{EditField, EditStore, RuneFrame};

/// Session-level presenter owning durable state that must survive renderer loss and restart:
/// inspector state, user edits, the canonical protected surface and the front scanout buffer.
#[derive(Debug)]
pub struct RunePresenter {
    renderer: Renderer,
    state: InspectorState,
    edits: EditStore,
    protected: ProtectedSurface,
    protected_band: Vec<u8>,
    front: FrameBuffer,
    next_frame_id: u64,
    presented_frames: u64,
}

impl RunePresenter {
    pub fn new() -> Self {
        let protected = ProtectedSurface::system();
        let protected_band = render_protected_reference(&protected).crop_bgra(protected.rect());
        Self {
            renderer: Renderer::new(),
            state: InspectorState::new(),
            edits: EditStore::new(),
            protected,
            protected_band,
            front: FrameBuffer::new(),
            next_frame_id: 1,
            presented_frames: 0,
        }
    }

    pub fn with_state(state: InspectorState) -> Self {
        let mut presenter = Self::new();
        presenter.state = state;
        presenter
    }

    pub fn renderer(&self) -> &Renderer {
        &self.renderer
    }

    pub fn renderer_mode(&self) -> RendererMode {
        self.renderer.mode()
    }

    pub const fn state(&self) -> &InspectorState {
        &self.state
    }

    pub fn set_state(&mut self, state: InspectorState) {
        self.state = state;
    }

    pub fn edits(&self) -> &EditStore {
        &self.edits
    }

    pub fn edit(&self, field: EditField) -> &str {
        self.edits.as_str(field)
    }

    pub fn set_edit(&mut self, field: EditField, text: &str) -> Result<(), GraphicsError> {
        self.edits.set(field, text)
    }

    pub fn protected(&self) -> &ProtectedSurface {
        &self.protected
    }

    pub fn protected_band(&self) -> &[u8] {
        &self.protected_band
    }

    pub fn front(&self) -> &FrameBuffer {
        &self.front
    }

    pub const fn presented_frames(&self) -> u64 {
        self.presented_frames
    }

    pub const fn next_frame_id(&self) -> u64 {
        self.next_frame_id
    }

    pub fn arm_device_loss(&mut self, point: DeviceLossPoint, reason: DeviceLossReason) {
        self.renderer.arm_accelerated_device_loss(point, reason);
    }

    pub fn inject_device_loss(&mut self, reason: DeviceLossReason) -> Result<(), GraphicsError> {
        self.renderer.inject_accelerated_loss(reason)
    }

    /// Render and present the next inspector frame. Protected surface exactness is verified before
    /// success is reported, including fallback frames.
    pub fn render_frame(&mut self) -> Result<PresentationReport, GraphicsError> {
        let frame_id = self.next_frame_id;
        let next = frame_id
            .checked_add(1)
            .ok_or(GraphicsError::SequenceExhausted)?;
        let time_ms = frame_id.saturating_mul(FRAME_STEP_MS);
        let frame = RuneFrame::from_inspector(frame_id, &self.state, &self.edits, time_ms)?;
        let report = self.renderer.present_frame(&frame, &mut self.front)?;
        self.verify_protected()?;
        self.next_frame_id = next;
        self.presented_frames = self.presented_frames.saturating_add(1);
        Ok(report)
    }

    /// Restart the accelerated renderer while leaving the front buffer, protected surface, edits
    /// and inspector state untouched.
    pub fn restart_renderer(&mut self) -> Result<RestartReport, GraphicsError> {
        let report = self.renderer.restart()?;
        if self.presented_frames > 0 {
            self.verify_protected()?;
        }
        Ok(report)
    }

    fn verify_protected(&self) -> Result<(), GraphicsError> {
        let actual = self.front.crop_bgra(self.protected.rect());
        if actual == self.protected_band {
            Ok(())
        } else {
            Err(GraphicsError::ProtectedSurfaceDamaged)
        }
    }
}

impl Default for RunePresenter {
    fn default() -> Self {
        Self::new()
    }
}
