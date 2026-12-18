//! Presentation backend trait, explicit fence state machine, and deterministic fixtures.
//!
//! `SimulatedAcceleratedBackend` is a **software-simulated accelerated device fixture**. It runs
//! the same deterministic rasterizer as the CPU reference path while enforcing an asynchronous
//! acquire/render-complete/release fence protocol, staged scanout, epoch-based reset and
//! injectable device-loss points. It is not physical GPU acceleration.

use alloc::vec::Vec;
use core::fmt;

use crate::error::{DeviceLossReason, GraphicsError};
use crate::raster::{FrameBuffer, RenderArtifact, rasterize_frame};
use crate::scene::RuneFrame;
use crate::{
    CPU_FALLBACK_LABEL, FRAME_BYTES, PHYSICAL_ACCELERATION_STATUS, RASTER_HEIGHT, RASTER_WIDTH,
    SIMULATED_ACCELERATED_LABEL,
};

const MAX_FENCE_HISTORY: usize = 64;

/// Which concrete presentation backend is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    SoftwareSimulatedAccelerated,
    CpuReferenceFallback,
}

impl BackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareSimulatedAccelerated => "software_simulated_accelerated",
            Self::CpuReferenceFallback => "cpu_reference_fallback",
        }
    }
}

/// Honest capability descriptor; no backend reports physical acceleration in this workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendInfo {
    kind: BackendKind,
    label: &'static str,
    simulated_accelerated: bool,
    physical_acceleration: bool,
}

impl BackendInfo {
    pub const fn simulated() -> Self {
        Self {
            kind: BackendKind::SoftwareSimulatedAccelerated,
            label: SIMULATED_ACCELERATED_LABEL,
            simulated_accelerated: true,
            physical_acceleration: false,
        }
    }

    pub const fn cpu() -> Self {
        Self {
            kind: BackendKind::CpuReferenceFallback,
            label: CPU_FALLBACK_LABEL,
            simulated_accelerated: false,
            physical_acceleration: false,
        }
    }

    pub const fn kind(self) -> BackendKind {
        self.kind
    }

    pub const fn label(self) -> &'static str {
        self.label
    }

    pub const fn simulated_accelerated(self) -> bool {
        self.simulated_accelerated
    }

    pub const fn physical_acceleration(self) -> bool {
        self.physical_acceleration
    }

    pub const fn qualification_status(self) -> &'static str {
        PHYSICAL_ACCELERATION_STATUS
    }
}

/// Ordered fence roles for one presented frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceRole {
    Acquire,
    RenderComplete,
    Release,
}

impl FenceRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acquire => "acquire",
            Self::RenderComplete => "render_complete",
            Self::Release => "release",
        }
    }
}

/// Explicit frame fence token bound to a device epoch and monotonic sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    epoch: u64,
    sequence: u64,
    role: FenceRole,
}

impl Fence {
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    pub const fn role(self) -> FenceRole {
        self.role
    }
}

/// Current signaled state of an issued fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceRecord {
    fence: Fence,
    signaled: bool,
}

impl FenceRecord {
    pub const fn fence(self) -> Fence {
        self.fence
    }

    pub const fn signaled(self) -> bool {
        self.signaled
    }
}

/// Device availability state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Ready,
    Lost(DeviceLossReason),
}

/// Fault-injection point where the simulated accelerated device can lose the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLossPoint {
    Acquire,
    RenderComplete,
    Release,
    Commit,
}

impl DeviceLossPoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acquire => "acquire_fence",
            Self::RenderComplete => "render_complete_fence",
            Self::Release => "release_fence",
            Self::Commit => "commit_scanout",
        }
    }
}

/// Acquired write target returned after the acquire fence is issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTarget {
    frame_id: u64,
    epoch: u64,
    ticket: u64,
    acquire_fence: Fence,
}

impl FrameTarget {
    pub const fn frame_id(self) -> u64 {
        self.frame_id
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn ticket(self) -> u64 {
        self.ticket
    }

    pub const fn acquire_fence(self) -> Fence {
        self.acquire_fence
    }
}

/// Submitted render work with its explicit completion fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderSubmission {
    frame_id: u64,
    epoch: u64,
    ticket: u64,
    acquire_fence: Fence,
    complete_fence: Fence,
}

impl RenderSubmission {
    pub const fn frame_id(self) -> u64 {
        self.frame_id
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn ticket(self) -> u64 {
        self.ticket
    }

    pub const fn acquire_fence(self) -> Fence {
        self.acquire_fence
    }

    pub const fn complete_fence(self) -> Fence {
        self.complete_fence
    }
}

/// Present request holding the release fence that must signal before scanout commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentRequest {
    frame_id: u64,
    epoch: u64,
    ticket: u64,
    complete_fence: Fence,
    release_fence: Fence,
}

impl PresentRequest {
    pub const fn frame_id(self) -> u64 {
        self.frame_id
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn ticket(self) -> u64 {
        self.ticket
    }

    pub const fn complete_fence(self) -> Fence {
        self.complete_fence
    }

    pub const fn release_fence(self) -> Fence {
        self.release_fence
    }
}

/// Receipt for a committed scanout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentReceipt {
    frame_id: u64,
    epoch: u64,
    ticket: u64,
    backend: BackendInfo,
    acquire_fence: Fence,
    complete_fence: Fence,
    release_fence: Fence,
    bytes_written: usize,
}

impl PresentReceipt {
    pub const fn frame_id(self) -> u64 {
        self.frame_id
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn ticket(self) -> u64 {
        self.ticket
    }

    pub const fn backend(self) -> BackendInfo {
        self.backend
    }

    pub const fn acquire_fence(self) -> Fence {
        self.acquire_fence
    }

    pub const fn complete_fence(self) -> Fence {
        self.complete_fence
    }

    pub const fn release_fence(self) -> Fence {
        self.release_fence
    }

    pub const fn bytes_written(self) -> usize {
        self.bytes_written
    }
}

/// Real deterministic presentation protocol implemented by both fixture backends.
pub trait PresentationBackend {
    fn info(&self) -> BackendInfo;

    fn epoch(&self) -> u64;

    fn status(&self) -> DeviceStatus;

    fn begin_frame(&mut self, frame_id: u64) -> Result<FrameTarget, GraphicsError>;

    fn submit_render(
        &mut self,
        target: FrameTarget,
        frame: &RuneFrame,
    ) -> Result<RenderSubmission, GraphicsError>;

    fn prepare_present(
        &mut self,
        submission: RenderSubmission,
    ) -> Result<PresentRequest, GraphicsError>;

    fn commit_present(
        &mut self,
        request: PresentRequest,
        front: &mut FrameBuffer,
    ) -> Result<(PresentReceipt, RenderArtifact), GraphicsError>;

    fn fence_signaled(&self, fence: Fence) -> Result<bool, GraphicsError>;

    fn fence_records(&self) -> &[FenceRecord];

    fn signaled_fences(&self) -> &[Fence];

    fn advance_next_fence(&mut self) -> Result<Option<Fence>, GraphicsError>;

    fn wait_fence(&mut self, fence: Fence) -> Result<(), GraphicsError>;

    fn inject_device_loss(&mut self, reason: DeviceLossReason) -> Result<(), GraphicsError>;

    fn reset(&mut self) -> Result<(), GraphicsError>;
}

#[derive(Debug, Clone, Copy)]
struct ArmedLoss {
    point: DeviceLossPoint,
    reason: DeviceLossReason,
}

#[derive(Debug)]
enum Stage {
    Idle,
    Acquired {
        frame_id: u64,
        epoch: u64,
        ticket: u64,
        acquire: Fence,
    },
    Submitted {
        frame_id: u64,
        epoch: u64,
        ticket: u64,
        acquire: Fence,
        complete: Fence,
        artifact: RenderArtifact,
    },
    ReadyToPresent {
        frame_id: u64,
        epoch: u64,
        ticket: u64,
        acquire: Fence,
        complete: Fence,
        release: Fence,
        artifact: RenderArtifact,
    },
}

#[derive(Debug)]
struct BackendCore {
    info: BackendInfo,
    defer_fences: bool,
    epoch: u64,
    next_sequence: u64,
    next_ticket: u64,
    status: DeviceStatus,
    stage: Stage,
    records: Vec<FenceRecord>,
    completed: Vec<Fence>,
    armed_loss: Option<ArmedLoss>,
}

impl BackendCore {
    fn new(info: BackendInfo, defer_fences: bool) -> Self {
        Self {
            info,
            defer_fences,
            epoch: 1,
            next_sequence: 0,
            next_ticket: 0,
            status: DeviceStatus::Ready,
            stage: Stage::Idle,
            records: Vec::new(),
            completed: Vec::new(),
            armed_loss: None,
        }
    }

    fn info(&self) -> BackendInfo {
        self.info
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn status(&self) -> DeviceStatus {
        self.status
    }

    fn ensure_ready(&self) -> Result<(), GraphicsError> {
        match self.status {
            DeviceStatus::Ready => Ok(()),
            DeviceStatus::Lost(reason) => Err(GraphicsError::DeviceLost(reason)),
        }
    }

    fn arm_loss(&mut self, point: DeviceLossPoint, reason: DeviceLossReason) {
        self.armed_loss = Some(ArmedLoss { point, reason });
    }

    fn trigger_loss(&mut self, reason: DeviceLossReason) -> GraphicsError {
        self.status = DeviceStatus::Lost(reason);
        self.stage = Stage::Idle;
        self.armed_loss = None;
        GraphicsError::DeviceLost(reason)
    }

    fn push_record(&mut self, record: FenceRecord) {
        if self.records.len() >= MAX_FENCE_HISTORY && !self.records.is_empty() {
            let _ = self.records.remove(0);
        }
        self.records.push(record);
    }

    fn push_completed(&mut self, fence: Fence) {
        if self.completed.len() >= MAX_FENCE_HISTORY && !self.completed.is_empty() {
            let _ = self.completed.remove(0);
        }
        self.completed.push(fence);
    }

    fn issue_fence(&mut self, role: FenceRole) -> Result<Fence, GraphicsError> {
        let sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(GraphicsError::SequenceExhausted)?;
        self.next_sequence = sequence;
        let fence = Fence {
            epoch: self.epoch,
            sequence,
            role,
        };
        let signaled = !self.defer_fences;
        self.push_record(FenceRecord { fence, signaled });
        if signaled {
            self.push_completed(fence);
        }
        Ok(fence)
    }

    fn fence_signaled(&self, fence: Fence) -> Result<bool, GraphicsError> {
        if fence.epoch != self.epoch {
            return Err(GraphicsError::StaleFence);
        }
        for record in &self.records {
            if record.fence == fence {
                return Ok(record.signaled);
            }
        }
        Err(GraphicsError::StaleFence)
    }

    fn begin_frame(&mut self, frame_id: u64) -> Result<FrameTarget, GraphicsError> {
        self.ensure_ready()?;
        if frame_id == 0 {
            return Err(GraphicsError::InvalidFrameId);
        }
        if !matches!(self.stage, Stage::Idle) {
            return Err(GraphicsError::FrameBusy);
        }
        let ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or(GraphicsError::SequenceExhausted)?;
        self.next_ticket = ticket;
        let acquire = self.issue_fence(FenceRole::Acquire)?;
        self.stage = Stage::Acquired {
            frame_id,
            epoch: self.epoch,
            ticket,
            acquire,
        };
        Ok(FrameTarget {
            frame_id,
            epoch: self.epoch,
            ticket,
            acquire_fence: acquire,
        })
    }

    fn submit_render(
        &mut self,
        target: FrameTarget,
        frame: &RuneFrame,
    ) -> Result<RenderSubmission, GraphicsError> {
        self.ensure_ready()?;
        let (frame_id, epoch, ticket, acquire) = match &self.stage {
            Stage::Acquired {
                frame_id,
                epoch,
                ticket,
                acquire,
            } => (*frame_id, *epoch, *ticket, *acquire),
            _ => return Err(GraphicsError::StaleFrameTarget),
        };
        if target.frame_id != frame_id
            || target.epoch != epoch
            || target.ticket != ticket
            || target.frame_id != frame.id()
            || target.epoch != self.epoch
        {
            return Err(GraphicsError::StaleFrameTarget);
        }
        if !self.fence_signaled(acquire)? {
            return Err(GraphicsError::FenceNotSignaled);
        }
        if let Err(error) = frame.validate() {
            self.stage = Stage::Idle;
            return Err(error);
        }
        let artifact = match rasterize_frame(frame) {
            Ok(artifact) => artifact,
            Err(error) => {
                self.stage = Stage::Idle;
                return Err(error);
            }
        };
        let complete = match self.issue_fence(FenceRole::RenderComplete) {
            Ok(fence) => fence,
            Err(error) => {
                self.stage = Stage::Idle;
                return Err(error);
            }
        };
        self.stage = Stage::Submitted {
            frame_id,
            epoch,
            ticket,
            acquire,
            complete,
            artifact,
        };
        Ok(RenderSubmission {
            frame_id,
            epoch,
            ticket,
            acquire_fence: acquire,
            complete_fence: complete,
        })
    }

    fn prepare_present(
        &mut self,
        submission: RenderSubmission,
    ) -> Result<PresentRequest, GraphicsError> {
        self.ensure_ready()?;
        let (frame_id, epoch, ticket, acquire, complete) = match &self.stage {
            Stage::Submitted {
                frame_id,
                epoch,
                ticket,
                acquire,
                complete,
                ..
            } => (*frame_id, *epoch, *ticket, *acquire, *complete),
            _ => return Err(GraphicsError::StaleFrameTarget),
        };
        if submission.frame_id != frame_id
            || submission.epoch != epoch
            || submission.ticket != ticket
            || submission.acquire_fence != acquire
            || submission.complete_fence != complete
            || submission.epoch != self.epoch
        {
            return Err(GraphicsError::StaleFrameTarget);
        }
        if !self.fence_signaled(complete)? {
            return Err(GraphicsError::FenceNotSignaled);
        }
        let release = self.issue_fence(FenceRole::Release)?;
        let previous = core::mem::replace(&mut self.stage, Stage::Idle);
        let artifact = match previous {
            Stage::Submitted { artifact, .. } => artifact,
            _ => return Err(GraphicsError::StaleFrameTarget),
        };
        self.stage = Stage::ReadyToPresent {
            frame_id,
            epoch,
            ticket,
            acquire,
            complete,
            release,
            artifact,
        };
        Ok(PresentRequest {
            frame_id,
            epoch,
            ticket,
            complete_fence: complete,
            release_fence: release,
        })
    }

    fn commit_present(
        &mut self,
        request: PresentRequest,
        front: &mut FrameBuffer,
    ) -> Result<(PresentReceipt, RenderArtifact), GraphicsError> {
        self.ensure_ready()?;
        if !front.is_canonical_size()
            || front.width() != RASTER_WIDTH
            || front.height() != RASTER_HEIGHT
            || front.byte_len() != FRAME_BYTES
        {
            return Err(GraphicsError::BufferSizeMismatch);
        }
        let (frame_id, epoch, ticket, acquire, complete, release) = match &self.stage {
            Stage::ReadyToPresent {
                frame_id,
                epoch,
                ticket,
                acquire,
                complete,
                release,
                ..
            } => (*frame_id, *epoch, *ticket, *acquire, *complete, *release),
            _ => return Err(GraphicsError::StaleFrameTarget),
        };
        if request.frame_id != frame_id
            || request.epoch != epoch
            || request.ticket != ticket
            || request.complete_fence != complete
            || request.release_fence != release
            || request.epoch != self.epoch
        {
            return Err(GraphicsError::StaleFrameTarget);
        }
        if !self.fence_signaled(release)? {
            return Err(GraphicsError::FenceNotSignaled);
        }
        if let Some(armed) = self.armed_loss
            && armed.point == DeviceLossPoint::Commit
        {
            return Err(self.trigger_loss(armed.reason));
        }
        let previous = core::mem::replace(&mut self.stage, Stage::Idle);
        let artifact = match previous {
            Stage::ReadyToPresent { artifact, .. } => artifact,
            _ => return Err(GraphicsError::StaleFrameTarget),
        };
        front.copy_from(&artifact.pixels)?;
        let receipt = PresentReceipt {
            frame_id,
            epoch,
            ticket,
            backend: self.info,
            acquire_fence: acquire,
            complete_fence: complete,
            release_fence: release,
            bytes_written: FRAME_BYTES,
        };
        Ok((receipt, artifact))
    }

    fn advance_next_fence(&mut self) -> Result<Option<Fence>, GraphicsError> {
        self.ensure_ready()?;
        let next = self
            .records
            .iter()
            .position(|record| !record.signaled)
            .map(|index| {
                let fence = self.records[index].fence;
                (index, fence)
            });
        let Some((index, fence)) = next else {
            return Ok(None);
        };
        if let Some(armed) = self.armed_loss
            && role_loss_point(fence.role) == Some(armed.point)
        {
            return Err(self.trigger_loss(armed.reason));
        }
        self.records[index].signaled = true;
        self.push_completed(fence);
        Ok(Some(fence))
    }

    fn wait_fence(&mut self, fence: Fence) -> Result<(), GraphicsError> {
        self.ensure_ready()?;
        if fence.epoch != self.epoch {
            return Err(GraphicsError::StaleFence);
        }
        if !self.records.iter().any(|record| record.fence == fence) {
            return Err(GraphicsError::StaleFence);
        }
        let limit = self.records.len();
        let mut steps = 0usize;
        while steps <= limit {
            if self.fence_signaled(fence)? {
                return Ok(());
            }
            match self.advance_next_fence()? {
                Some(_) => steps += 1,
                None => return Err(GraphicsError::FenceNotSignaled),
            }
        }
        Err(GraphicsError::FenceNotSignaled)
    }

    fn inject_device_loss(&mut self, reason: DeviceLossReason) -> Result<(), GraphicsError> {
        self.status = DeviceStatus::Lost(reason);
        self.stage = Stage::Idle;
        self.armed_loss = None;
        Ok(())
    }

    fn reset(&mut self) -> Result<(), GraphicsError> {
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or(GraphicsError::SequenceExhausted)?;
        self.epoch = epoch;
        self.next_sequence = 0;
        self.next_ticket = 0;
        self.status = DeviceStatus::Ready;
        self.stage = Stage::Idle;
        self.records.clear();
        self.completed.clear();
        self.armed_loss = None;
        Ok(())
    }
}

fn role_loss_point(role: FenceRole) -> Option<DeviceLossPoint> {
    match role {
        FenceRole::Acquire => Some(DeviceLossPoint::Acquire),
        FenceRole::RenderComplete => Some(DeviceLossPoint::RenderComplete),
        FenceRole::Release => Some(DeviceLossPoint::Release),
    }
}

/// Deterministic software fixture that simulates an asynchronous accelerated device.
#[derive(Debug)]
pub struct SimulatedAcceleratedBackend {
    core: BackendCore,
}

impl SimulatedAcceleratedBackend {
    pub fn new() -> Self {
        Self {
            core: BackendCore::new(BackendInfo::simulated(), true),
        }
    }

    /// Arm a device loss to trigger at the selected fence or scanout-commit point.
    pub fn arm_device_loss(&mut self, point: DeviceLossPoint, reason: DeviceLossReason) {
        self.core.arm_loss(point, reason);
    }
}

impl Default for SimulatedAcceleratedBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PresentationBackend for SimulatedAcceleratedBackend {
    fn info(&self) -> BackendInfo {
        self.core.info()
    }

    fn epoch(&self) -> u64 {
        self.core.epoch()
    }

    fn status(&self) -> DeviceStatus {
        self.core.status()
    }

    fn begin_frame(&mut self, frame_id: u64) -> Result<FrameTarget, GraphicsError> {
        self.core.begin_frame(frame_id)
    }

    fn submit_render(
        &mut self,
        target: FrameTarget,
        frame: &RuneFrame,
    ) -> Result<RenderSubmission, GraphicsError> {
        self.core.submit_render(target, frame)
    }

    fn prepare_present(
        &mut self,
        submission: RenderSubmission,
    ) -> Result<PresentRequest, GraphicsError> {
        self.core.prepare_present(submission)
    }

    fn commit_present(
        &mut self,
        request: PresentRequest,
        front: &mut FrameBuffer,
    ) -> Result<(PresentReceipt, RenderArtifact), GraphicsError> {
        self.core.commit_present(request, front)
    }

    fn fence_signaled(&self, fence: Fence) -> Result<bool, GraphicsError> {
        self.core.fence_signaled(fence)
    }

    fn fence_records(&self) -> &[FenceRecord] {
        &self.core.records
    }

    fn signaled_fences(&self) -> &[Fence] {
        &self.core.completed
    }

    fn advance_next_fence(&mut self) -> Result<Option<Fence>, GraphicsError> {
        self.core.advance_next_fence()
    }

    fn wait_fence(&mut self, fence: Fence) -> Result<(), GraphicsError> {
        self.core.wait_fence(fence)
    }

    fn inject_device_loss(&mut self, reason: DeviceLossReason) -> Result<(), GraphicsError> {
        self.core.inject_device_loss(reason)
    }

    fn reset(&mut self) -> Result<(), GraphicsError> {
        self.core.reset()
    }
}

/// Deterministic CPU reference and recovery backend; fences complete synchronously.
#[derive(Debug)]
pub struct CpuFallbackBackend {
    core: BackendCore,
}

impl CpuFallbackBackend {
    pub fn new() -> Self {
        Self {
            core: BackendCore::new(BackendInfo::cpu(), false),
        }
    }
}

impl Default for CpuFallbackBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PresentationBackend for CpuFallbackBackend {
    fn info(&self) -> BackendInfo {
        self.core.info()
    }

    fn epoch(&self) -> u64 {
        self.core.epoch()
    }

    fn status(&self) -> DeviceStatus {
        self.core.status()
    }

    fn begin_frame(&mut self, frame_id: u64) -> Result<FrameTarget, GraphicsError> {
        self.core.begin_frame(frame_id)
    }

    fn submit_render(
        &mut self,
        target: FrameTarget,
        frame: &RuneFrame,
    ) -> Result<RenderSubmission, GraphicsError> {
        self.core.submit_render(target, frame)
    }

    fn prepare_present(
        &mut self,
        submission: RenderSubmission,
    ) -> Result<PresentRequest, GraphicsError> {
        self.core.prepare_present(submission)
    }

    fn commit_present(
        &mut self,
        request: PresentRequest,
        front: &mut FrameBuffer,
    ) -> Result<(PresentReceipt, RenderArtifact), GraphicsError> {
        self.core.commit_present(request, front)
    }

    fn fence_signaled(&self, fence: Fence) -> Result<bool, GraphicsError> {
        self.core.fence_signaled(fence)
    }

    fn fence_records(&self) -> &[FenceRecord] {
        &self.core.records
    }

    fn signaled_fences(&self) -> &[Fence] {
        &self.core.completed
    }

    fn advance_next_fence(&mut self) -> Result<Option<Fence>, GraphicsError> {
        self.core.advance_next_fence()
    }

    fn wait_fence(&mut self, fence: Fence) -> Result<(), GraphicsError> {
        self.core.wait_fence(fence)
    }

    fn inject_device_loss(&mut self, reason: DeviceLossReason) -> Result<(), GraphicsError> {
        self.core.inject_device_loss(reason)
    }

    fn reset(&mut self) -> Result<(), GraphicsError> {
        self.core.reset()
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
