//! AuxOS media service (`MEDIA`, Release 3).
//!
//! Deterministic, allocation-free software media core: bounded low-latency stereo audio
//! mixing with underrun accounting, scoped capture/screen-sharing/recording grants with
//! lease expiry and immediate revocation, device ownership, frame capture counters, and a
//! trusted capture indicator derived solely from authoritative active-capture state.
//!
//! Physical audio/camera/display hardware is integrated behind [`CaptureBackend`] and
//! raw PCM submission; this crate contains no device mocks or test-only paths.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Software audio pipeline sample rate in hertz.
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;
/// Interleaved stereo frame channels.
pub const AUDIO_CHANNELS: u8 = 2;
/// Maximum concurrent audio input channels.
pub const MAX_AUDIO_INPUTS: usize = 4;
/// Bounded per-input queue capacity in stereo frames (1.33 ms at 48 kHz).
pub const MAX_QUEUED_FRAMES: usize = 64;
/// Maximum stereo frames returned by one mix call.
pub const MAX_MIX_FRAMES: usize = 64;
/// Maximum registered media devices.
pub const MAX_DEVICES: usize = 8;
/// Maximum retained capture grants, including revoked and expired records.
pub const MAX_GRANTS: usize = 16;
/// Maximum concurrent active captures.
pub const MAX_ACTIVE_CAPTURES: usize = 4;
/// Maximum frame buffer accepted by capture calls.
pub const MAX_CAPTURE_FRAME_BYTES: usize = 256;

/// Device identifier in the media service registry.
pub type DeviceId = u16;
/// Session identifier that owns capture grants.
pub type SessionId = u16;
/// Monotonic grant identifier assigned by the media service.
pub type GrantId = u32;
/// Audio mixer input slot identifier.
pub type AudioInputId = u8;

/// Structured media failures; rejected transitions leave state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaError {
    UnknownDevice,
    InvalidDevice,
    DuplicateDevice,
    TooManyDevices,
    InvalidSession,
    TooManyGrants,
    UnknownGrant,
    InvalidExpiry,
    ClockWentBackwards,
    GrantExpired,
    GrantRevoked,
    RecordingNotGranted,
    CaptureAlreadyActive,
    CaptureNotActive,
    CaptureDenied,
    DeviceBusy,
    TooManyCaptures,
    MicrophoneRequired,
    AudioInputLimit,
    UnknownAudioInput,
    AudioInputInactive,
    InvalidMixLength,
    InvalidCaptureBuffer,
    InvalidCaptureOutput,
    BackendFault,
    ArithmeticOverflow,
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::UnknownDevice => "unknown_device",
            Self::InvalidDevice => "invalid_device",
            Self::DuplicateDevice => "duplicate_device",
            Self::TooManyDevices => "too_many_devices",
            Self::InvalidSession => "invalid_session",
            Self::TooManyGrants => "too_many_grants",
            Self::UnknownGrant => "unknown_grant",
            Self::InvalidExpiry => "invalid_expiry",
            Self::ClockWentBackwards => "clock_went_backwards",
            Self::GrantExpired => "grant_expired",
            Self::GrantRevoked => "grant_revoked",
            Self::RecordingNotGranted => "recording_not_granted",
            Self::CaptureAlreadyActive => "capture_already_active",
            Self::CaptureNotActive => "capture_not_active",
            Self::CaptureDenied => "capture_denied",
            Self::DeviceBusy => "device_busy",
            Self::TooManyCaptures => "too_many_captures",
            Self::MicrophoneRequired => "microphone_required",
            Self::AudioInputLimit => "audio_input_limit",
            Self::UnknownAudioInput => "unknown_audio_input",
            Self::AudioInputInactive => "audio_input_inactive",
            Self::InvalidMixLength => "invalid_mix_length",
            Self::InvalidCaptureBuffer => "invalid_capture_buffer",
            Self::InvalidCaptureOutput => "invalid_capture_output",
            Self::BackendFault => "backend_fault",
            Self::ArithmeticOverflow => "arithmetic_overflow",
        };
        f.write_str(name)
    }
}

/// One interleaved stereo sample frame (signed 16-bit PCM per channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AudioFrame {
    pub left: i16,
    pub right: i16,
}

impl AudioFrame {
    /// Silent stereo frame.
    pub const SILENCE: Self = Self { left: 0, right: 0 };

    /// Construct a stereo frame from left and right samples.
    pub const fn new(left: i16, right: i16) -> Self {
        Self { left, right }
    }

    /// True when both channels are zero.
    pub const fn is_silent(self) -> bool {
        self.left == 0 && self.right == 0
    }
}

/// Cumulative mixer accounting since construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AudioStats {
    /// Output frames produced across all mix calls.
    pub frames_mixed: u64,
    /// Active unmuted inputs that ran short in a mix call (once per input per call).
    pub underrun_events: u64,
    /// Missing input frames zero-filled during mixing.
    pub underrun_frames: u64,
    /// Submitted frames dropped because a bounded queue was full.
    pub overflow_frames: u64,
    /// Submitted or buffered frames discarded while muted.
    pub muted_dropped_frames: u64,
    /// Output samples saturated to the i16 range while summing.
    pub clipped_samples: u64,
}

/// Per-input accounting snapshot. Cumulative counters persist across deactivation
/// and input-slot reuse; `active`, `muted`, and `queued_frames` reflect current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AudioInputStats {
    pub active: bool,
    pub muted: bool,
    pub queued_frames: usize,
    pub underrun_events: u64,
    pub underrun_frames: u64,
    pub overflow_dropped: u64,
    pub muted_discarded: u64,
}

/// Result of submitting PCM frames to one mixer input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PushReport {
    pub accepted: usize,
    pub muted_discarded: usize,
    pub overflow_dropped: usize,
}

/// Report for one bounded mix call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MixReport {
    pub frames: usize,
    pub active_inputs: usize,
    pub muted_inputs: usize,
    pub underrun_events: usize,
    pub underrun_frames: usize,
    pub clipped_samples: usize,
}

#[derive(Debug)]
struct AudioInput {
    active: bool,
    muted: bool,
    queue: [AudioFrame; MAX_QUEUED_FRAMES],
    head: usize,
    len: usize,
    underrun_events: u64,
    underrun_frames: u64,
    overflow_dropped: u64,
    muted_discarded: u64,
}

impl AudioInput {
    fn new() -> Self {
        Self {
            active: false,
            muted: false,
            queue: [AudioFrame::SILENCE; MAX_QUEUED_FRAMES],
            head: 0,
            len: 0,
            underrun_events: 0,
            underrun_frames: 0,
            overflow_dropped: 0,
            muted_discarded: 0,
        }
    }

    fn clear_slot(&mut self) {
        self.active = false;
        self.muted = false;
        self.queue = [AudioFrame::SILENCE; MAX_QUEUED_FRAMES];
        self.head = 0;
        self.len = 0;
    }

    fn pop(&mut self) -> Option<AudioFrame> {
        if self.len == 0 {
            return None;
        }
        let frame = self.queue[self.head];
        self.head = (self.head + 1) % MAX_QUEUED_FRAMES;
        self.len -= 1;
        Some(frame)
    }

    fn clear_queue(&mut self) -> usize {
        let dropped = self.len;
        self.queue = [AudioFrame::SILENCE; MAX_QUEUED_FRAMES];
        self.head = 0;
        self.len = 0;
        dropped
    }
}

/// Bounded deterministic stereo software mixer.
#[derive(Debug)]
pub struct AudioMixer {
    inputs: [AudioInput; MAX_AUDIO_INPUTS],
    stats: AudioStats,
}

impl AudioMixer {
    /// Construct a mixer with all input slots inactive.
    pub fn new() -> Self {
        Self {
            inputs: core::array::from_fn(|_| AudioInput::new()),
            stats: AudioStats::default(),
        }
    }

    fn input_index(id: AudioInputId) -> Result<usize, MediaError> {
        let index = usize::from(id);
        if index >= MAX_AUDIO_INPUTS {
            return Err(MediaError::UnknownAudioInput);
        }
        Ok(index)
    }

    /// Allocate the lowest free input slot and activate it unmuted.
    pub fn activate_input(&mut self) -> Result<AudioInputId, MediaError> {
        for (index, input) in self.inputs.iter_mut().enumerate() {
            if !input.active {
                input.clear_slot();
                input.active = true;
                let id = u8::try_from(index).map_err(|_| MediaError::AudioInputLimit)?;
                return Ok(id);
            }
        }
        Err(MediaError::AudioInputLimit)
    }

    /// Deactivate an input slot and clear queued audio, preserving cumulative counters.
    pub fn deactivate_input(&mut self, id: AudioInputId) -> Result<(), MediaError> {
        let index = Self::input_index(id)?;
        let input = self
            .inputs
            .get_mut(index)
            .ok_or(MediaError::UnknownAudioInput)?;
        if !input.active {
            return Err(MediaError::AudioInputInactive);
        }
        input.clear_slot();
        Ok(())
    }

    /// Internal infallible release used by the media service on revocation or expiry.
    fn release_slot(&mut self, id: AudioInputId) {
        if let Some(input) = self.inputs.get_mut(usize::from(id)) {
            input.clear_slot();
        }
    }

    /// Toggle mute on an active input. Muting immediately clears and drops queued audio.
    pub fn set_muted(&mut self, id: AudioInputId, muted: bool) -> Result<(), MediaError> {
        let index = Self::input_index(id)?;
        let input = self
            .inputs
            .get_mut(index)
            .ok_or(MediaError::UnknownAudioInput)?;
        if !input.active {
            return Err(MediaError::AudioInputInactive);
        }
        if muted && !input.muted {
            let dropped = input.clear_queue();
            input.muted_discarded += dropped as u64;
            self.stats.muted_dropped_frames += dropped as u64;
        }
        input.muted = muted;
        Ok(())
    }

    /// Report whether a slot is active and muted.
    pub fn is_muted(&self, id: AudioInputId) -> Result<bool, MediaError> {
        let index = Self::input_index(id)?;
        let input = self
            .inputs
            .get(index)
            .ok_or(MediaError::UnknownAudioInput)?;
        Ok(input.active && input.muted)
    }

    fn slot_muted(&self, id: AudioInputId) -> bool {
        self.inputs
            .get(usize::from(id))
            .is_some_and(|input| input.active && input.muted)
    }

    /// Submit PCM frames to an active input with bounded queueing and explicit drop counts.
    pub fn push_frames(
        &mut self,
        id: AudioInputId,
        frames: &[AudioFrame],
    ) -> Result<PushReport, MediaError> {
        let index = Self::input_index(id)?;
        let input = self
            .inputs
            .get_mut(index)
            .ok_or(MediaError::UnknownAudioInput)?;
        if !input.active {
            return Err(MediaError::AudioInputInactive);
        }
        if input.muted {
            let discarded = frames.len();
            input.muted_discarded += discarded as u64;
            self.stats.muted_dropped_frames += discarded as u64;
            return Ok(PushReport {
                accepted: 0,
                muted_discarded: discarded,
                overflow_dropped: 0,
            });
        }
        let mut accepted = 0usize;
        let mut overflow_dropped = 0usize;
        for frame in frames {
            if input.len == MAX_QUEUED_FRAMES {
                overflow_dropped += 1;
                continue;
            }
            let tail = (input.head + input.len) % MAX_QUEUED_FRAMES;
            input.queue[tail] = *frame;
            input.len += 1;
            accepted += 1;
        }
        input.overflow_dropped += overflow_dropped as u64;
        self.stats.overflow_frames += overflow_dropped as u64;
        Ok(PushReport {
            accepted,
            muted_discarded: 0,
            overflow_dropped,
        })
    }

    /// Mix up to [`MAX_MIX_FRAMES`] stereo frames.
    ///
    /// Active unmuted inputs are summed with saturating i16 output. Missing input frames
    /// are zero-filled, counted as underrun frames, and counted once per input per call
    /// as an underrun event. Muted inputs contribute silence and never underrun.
    pub fn mix(&mut self, out: &mut [AudioFrame]) -> Result<MixReport, MediaError> {
        if out.is_empty() || out.len() > MAX_MIX_FRAMES {
            return Err(MediaError::InvalidMixLength);
        }
        let frames = out.len();
        let mut report = MixReport {
            frames,
            active_inputs: self.inputs.iter().filter(|input| input.active).count(),
            muted_inputs: self
                .inputs
                .iter()
                .filter(|input| input.active && input.muted)
                .count(),
            ..MixReport::default()
        };
        let mut underrun_seen = [false; MAX_AUDIO_INPUTS];
        for out_frame in out.iter_mut() {
            let mut left = 0i32;
            let mut right = 0i32;
            for (index, input) in self.inputs.iter_mut().enumerate() {
                if !input.active || input.muted {
                    continue;
                }
                if let Some(frame) = input.pop() {
                    left = left.saturating_add(i32::from(frame.left));
                    right = right.saturating_add(i32::from(frame.right));
                } else {
                    input.underrun_frames += 1;
                    report.underrun_frames += 1;
                    if !underrun_seen[index] {
                        underrun_seen[index] = true;
                        input.underrun_events += 1;
                        report.underrun_events += 1;
                    }
                }
            }
            let (mixed_left, clipped_left) = clamp_sample(left);
            let (mixed_right, clipped_right) = clamp_sample(right);
            if clipped_left {
                report.clipped_samples += 1;
            }
            if clipped_right {
                report.clipped_samples += 1;
            }
            *out_frame = AudioFrame::new(mixed_left, mixed_right);
        }
        self.stats.frames_mixed += frames as u64;
        self.stats.underrun_events += report.underrun_events as u64;
        self.stats.underrun_frames += report.underrun_frames as u64;
        self.stats.clipped_samples += report.clipped_samples as u64;
        Ok(report)
    }

    /// Cumulative mixer accounting.
    pub fn stats(&self) -> AudioStats {
        self.stats
    }

    /// Per-input queue and drop accounting.
    pub fn input_stats(&self, id: AudioInputId) -> Result<AudioInputStats, MediaError> {
        let index = Self::input_index(id)?;
        let input = self
            .inputs
            .get(index)
            .ok_or(MediaError::UnknownAudioInput)?;
        Ok(AudioInputStats {
            active: input.active,
            muted: input.muted,
            queued_frames: input.len,
            underrun_events: input.underrun_events,
            underrun_frames: input.underrun_frames,
            overflow_dropped: input.overflow_dropped,
            muted_discarded: input.muted_discarded,
        })
    }
}

impl Default for AudioMixer {
    fn default() -> Self {
        Self::new()
    }
}

fn clamp_sample(value: i32) -> (i16, bool) {
    match i16::try_from(value) {
        Ok(sample) => (sample, false),
        Err(_) if value < 0 => (i16::MIN, true),
        Err(_) => (i16::MAX, true),
    }
}

/// Capture source kind bound to a device and grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureKind {
    Microphone,
    Camera,
    Screen,
}

impl fmt::Display for CaptureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Microphone => "microphone",
            Self::Camera => "camera",
            Self::Screen => "screen",
        };
        f.write_str(name)
    }
}

/// Platform capture backend boundary implemented by native camera/screen drivers.
///
/// The media service authorizes and tracks the request before invoking this trait, and
/// updates sequence/capture/recording accounting only after a successful write.
pub trait CaptureBackend {
    fn capture(
        &mut self,
        device: DeviceId,
        kind: CaptureKind,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<usize, MediaError>;
}

/// Device registry entry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub kind: CaptureKind,
    pub in_use: bool,
}

/// Grant lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantState {
    Active,
    Revoked,
    Expired,
}

/// Scoped grant authorizing one session to capture one device until an absolute tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantInfo {
    pub id: GrantId,
    pub session: SessionId,
    pub device: DeviceId,
    pub kind: CaptureKind,
    pub allow_recording: bool,
    pub issued_at: u64,
    pub expires_at: u64,
    pub state: GrantState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeviceEntry {
    id: DeviceId,
    kind: CaptureKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GrantEntry {
    id: GrantId,
    session: SessionId,
    device: DeviceId,
    kind: CaptureKind,
    allow_recording: bool,
    issued_at: u64,
    expires_at: u64,
    state: GrantState,
}

impl GrantEntry {
    fn info(self) -> GrantInfo {
        GrantInfo {
            id: self.id,
            session: self.session,
            device: self.device,
            kind: self.kind,
            allow_recording: self.allow_recording,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            state: self.state,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveCapture {
    grant_id: GrantId,
    session: SessionId,
    device: DeviceId,
    kind: CaptureKind,
    recording: bool,
    sequence: u32,
    frames: u32,
    bytes: u64,
    recorded_frames: u32,
    recorded_bytes: u64,
    started_at: u64,
    audio_input: Option<AudioInputId>,
}

/// Snapshot of an active capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureInfo {
    pub grant_id: GrantId,
    pub session: SessionId,
    pub device: DeviceId,
    pub kind: CaptureKind,
    pub recording: bool,
    pub started_at: u64,
    pub audio_input: Option<AudioInputId>,
    pub muted: bool,
}

/// Result of an authorized frame capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeta {
    pub grant_id: GrantId,
    pub session: SessionId,
    pub device: DeviceId,
    pub kind: CaptureKind,
    pub sequence: u32,
    pub ticks: u64,
    pub bytes: usize,
    pub checksum: u32,
    pub recording: bool,
}

/// Summary returned when a capture stops, is revoked, or expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureSummary {
    pub grant_id: GrantId,
    pub session: SessionId,
    pub device: DeviceId,
    pub kind: CaptureKind,
    pub recording: bool,
    pub sequence: u32,
    pub frames: u32,
    pub bytes: u64,
    pub recorded_frames: u32,
    pub recorded_bytes: u64,
    pub started_at: u64,
    pub stopped_at: u64,
    pub duration_ticks: u64,
}

/// Report of grant revocation and capture stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RevocationReport {
    pub grants_revoked: u16,
    pub stopped_captures: u16,
    pub released_devices: u16,
    pub stopped_recordings: u16,
}

/// Report of grant expiry driven by the monotonic clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpiryReport {
    pub expired_grants: u16,
    pub stopped_captures: u16,
    pub released_devices: u16,
    pub stopped_recordings: u16,
}

/// Trusted capture indicator derived from active captures, for the compositor surface.
///
/// There is no public setter: only start, stop, revocation, and expiry transitions can
/// change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CaptureIndicator {
    pub visible: bool,
    pub recording: bool,
    pub microphone: bool,
    pub camera: bool,
    pub screen: bool,
    pub active_captures: u8,
    pub recording_captures: u8,
}

/// Media service state machine owning devices, grants, active captures, and the mixer.
#[derive(Debug)]
pub struct MediaService {
    now: u64,
    next_grant_id: GrantId,
    devices: [Option<DeviceEntry>; MAX_DEVICES],
    grants: [Option<GrantEntry>; MAX_GRANTS],
    captures: [Option<ActiveCapture>; MAX_ACTIVE_CAPTURES],
    audio: AudioMixer,
}

impl MediaService {
    /// Construct an empty media service at monotonic tick zero.
    pub fn new() -> Self {
        Self {
            now: 0,
            next_grant_id: 1,
            devices: [None; MAX_DEVICES],
            grants: [None; MAX_GRANTS],
            captures: [None; MAX_ACTIVE_CAPTURES],
            audio: AudioMixer::new(),
        }
    }

    /// Current monotonic service tick.
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Register a device in the bounded registry.
    pub fn register_device(&mut self, id: DeviceId, kind: CaptureKind) -> Result<(), MediaError> {
        if id == 0 {
            return Err(MediaError::InvalidDevice);
        }
        if self.find_device(id).is_some() {
            return Err(MediaError::DuplicateDevice);
        }
        let slot = self
            .devices
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(MediaError::TooManyDevices)?;
        *slot = Some(DeviceEntry { id, kind });
        Ok(())
    }

    /// Snapshot a registered device and whether an active capture owns it.
    pub fn device(&self, id: DeviceId) -> Result<DeviceInfo, MediaError> {
        let entry = self.find_device(id).ok_or(MediaError::UnknownDevice)?;
        Ok(DeviceInfo {
            id: entry.id,
            kind: entry.kind,
            in_use: self.device_in_use(id),
        })
    }

    /// Issue a scoped capture grant for a session, device, recording flag, and expiry tick.
    pub fn issue_grant(
        &mut self,
        session: SessionId,
        device: DeviceId,
        allow_recording: bool,
        expires_at: u64,
    ) -> Result<GrantInfo, MediaError> {
        if session == 0 {
            return Err(MediaError::InvalidSession);
        }
        if device == 0 {
            return Err(MediaError::InvalidDevice);
        }
        let kind = self
            .find_device(device)
            .ok_or(MediaError::UnknownDevice)?
            .kind;
        if expires_at <= self.now {
            return Err(MediaError::InvalidExpiry);
        }
        let id = self.next_grant_id;
        let next_id = id.checked_add(1).ok_or(MediaError::ArithmeticOverflow)?;
        let slot = self
            .grants
            .iter()
            .position(Option::is_none)
            .ok_or(MediaError::TooManyGrants)?;
        let _expired = self.expire_due();
        let entry = GrantEntry {
            id,
            session,
            device,
            kind,
            allow_recording,
            issued_at: self.now,
            expires_at,
            state: GrantState::Active,
        };
        self.next_grant_id = next_id;
        self.grants[slot] = Some(entry);
        Ok(entry.info())
    }

    /// Look up a retained grant record.
    pub fn grant(&self, id: GrantId) -> Result<GrantInfo, MediaError> {
        self.grant_entry(id)
            .map(GrantEntry::info)
            .ok_or(MediaError::UnknownGrant)
    }

    /// Advance the monotonic clock, expiring leases and stopping their active captures.
    pub fn advance_clock(&mut self, now: u64) -> Result<ExpiryReport, MediaError> {
        if now < self.now {
            return Err(MediaError::ClockWentBackwards);
        }
        self.now = now;
        Ok(self.expire_due())
    }

    /// Revoke one grant and stop any capture using it. Repeated revocation is idempotent.
    pub fn revoke_grant(&mut self, grant_id: GrantId) -> Result<RevocationReport, MediaError> {
        let grant_slot = self
            .find_grant_index(grant_id)
            .ok_or(MediaError::UnknownGrant)?;
        let _expired = self.expire_due();
        let mut report = RevocationReport::default();
        if let Some(Some(grant)) = self.grants.get_mut(grant_slot)
            && grant.state == GrantState::Active
        {
            grant.state = GrantState::Revoked;
            report.grants_revoked = 1;
        }
        if let Some(capture_slot) = self.find_capture_index(grant_id)
            && let Some(summary) = self.release_capture_index(capture_slot)
        {
            report.stopped_captures = 1;
            report.released_devices = 1;
            if summary.recording {
                report.stopped_recordings = 1;
            }
        }
        Ok(report)
    }

    /// Revoke every active grant for a session and stop all of its captures.
    pub fn revoke_session(&mut self, session: SessionId) -> Result<RevocationReport, MediaError> {
        if session == 0 {
            return Err(MediaError::InvalidSession);
        }
        let _expired = self.expire_due();
        let mut report = RevocationReport::default();
        for grant in self.grants.iter_mut().flatten() {
            if grant.session == session && grant.state == GrantState::Active {
                grant.state = GrantState::Revoked;
                report.grants_revoked += 1;
            }
        }
        for slot in self.captures.iter_mut() {
            let Some(capture) = *slot else {
                continue;
            };
            if capture.session != session {
                continue;
            }
            *slot = None;
            if let Some(input) = capture.audio_input {
                self.audio.release_slot(input);
            }
            report.stopped_captures += 1;
            report.released_devices += 1;
            if capture.recording {
                report.stopped_recordings += 1;
            }
        }
        Ok(report)
    }

    /// Activate a grant's capture session. Recording requires a record-scoped grant.
    pub fn start_capture(
        &mut self,
        grant_id: GrantId,
        recording: bool,
    ) -> Result<CaptureInfo, MediaError> {
        let _expired = self.expire_due();
        let grant = self.grant_entry(grant_id).ok_or(MediaError::UnknownGrant)?;
        match grant.state {
            GrantState::Active => {}
            GrantState::Revoked => return Err(MediaError::GrantRevoked),
            GrantState::Expired => return Err(MediaError::GrantExpired),
        }
        if recording && !grant.allow_recording {
            return Err(MediaError::RecordingNotGranted);
        }
        if self.find_capture_index(grant_id).is_some() {
            return Err(MediaError::CaptureAlreadyActive);
        }
        if self.device_in_use(grant.device) {
            return Err(MediaError::DeviceBusy);
        }
        let capture_slot = self
            .captures
            .iter()
            .position(Option::is_none)
            .ok_or(MediaError::TooManyCaptures)?;
        let audio_input = if grant.kind == CaptureKind::Microphone {
            Some(self.audio.activate_input()?)
        } else {
            None
        };
        let capture = ActiveCapture {
            grant_id,
            session: grant.session,
            device: grant.device,
            kind: grant.kind,
            recording,
            sequence: 0,
            frames: 0,
            bytes: 0,
            recorded_frames: 0,
            recorded_bytes: 0,
            started_at: self.now,
            audio_input,
        };
        self.captures[capture_slot] = Some(capture);
        Ok(self.capture_info(capture))
    }

    /// Snapshot an active capture.
    pub fn active_capture(&self, grant_id: GrantId) -> Option<CaptureInfo> {
        self.active_capture_entry(grant_id)
            .map(|capture| self.capture_info(capture))
    }

    /// Number of active captures.
    pub fn active_capture_count(&self) -> usize {
        self.captures.iter().flatten().count()
    }

    /// Stop an active capture and release its device and audio input.
    pub fn stop_capture(&mut self, grant_id: GrantId) -> Result<CaptureSummary, MediaError> {
        let _expired = self.expire_due();
        let capture_slot = self
            .find_capture_index(grant_id)
            .ok_or(MediaError::CaptureNotActive)?;
        self.release_capture_index(capture_slot)
            .ok_or(MediaError::CaptureNotActive)
    }

    /// Capture one camera frame through an authorized active camera capture.
    pub fn capture_camera<B: CaptureBackend>(
        &mut self,
        grant_id: GrantId,
        backend: &mut B,
        out: &mut [u8],
    ) -> Result<FrameMeta, MediaError> {
        self.capture_expected(grant_id, CaptureKind::Camera, backend, out)
    }

    /// Capture one screen-sharing frame through an authorized active screen capture.
    pub fn capture_screen<B: CaptureBackend>(
        &mut self,
        grant_id: GrantId,
        backend: &mut B,
        out: &mut [u8],
    ) -> Result<FrameMeta, MediaError> {
        self.capture_expected(grant_id, CaptureKind::Screen, backend, out)
    }

    /// Mute or unmute the microphone capture bound to `grant_id`.
    pub fn set_capture_muted(&mut self, grant_id: GrantId, muted: bool) -> Result<(), MediaError> {
        let _expired = self.expire_due();
        let capture = self
            .active_capture_entry(grant_id)
            .ok_or(MediaError::CaptureNotActive)?;
        let input = capture.audio_input.ok_or(MediaError::MicrophoneRequired)?;
        self.audio.set_muted(input, muted)
    }

    /// Submit microphone PCM frames through an authorized active microphone capture.
    pub fn push_audio(
        &mut self,
        grant_id: GrantId,
        frames: &[AudioFrame],
    ) -> Result<PushReport, MediaError> {
        let _expired = self.expire_due();
        let capture = self
            .active_capture_entry(grant_id)
            .ok_or(MediaError::CaptureNotActive)?;
        let input = capture.audio_input.ok_or(MediaError::MicrophoneRequired)?;
        self.audio.push_frames(input, frames)
    }

    /// Mix all active audio inputs into `out`.
    pub fn mix_audio(&mut self, out: &mut [AudioFrame]) -> Result<MixReport, MediaError> {
        self.audio.mix(out)
    }

    /// Cumulative mixer accounting, including underrun events and frames.
    pub fn audio_stats(&self) -> AudioStats {
        self.audio.stats()
    }

    /// Trusted compositor capture indicator derived from active captures.
    pub fn indicator(&self) -> CaptureIndicator {
        let mut indicator = CaptureIndicator::default();
        for capture in self.captures.iter().flatten() {
            indicator.visible = true;
            indicator.active_captures += 1;
            if capture.recording {
                indicator.recording = true;
                indicator.recording_captures += 1;
            }
            match capture.kind {
                CaptureKind::Microphone => indicator.microphone = true,
                CaptureKind::Camera => indicator.camera = true,
                CaptureKind::Screen => indicator.screen = true,
            }
        }
        indicator
    }

    fn find_device(&self, id: DeviceId) -> Option<DeviceEntry> {
        self.devices
            .iter()
            .flatten()
            .copied()
            .find(|device| device.id == id)
    }

    fn device_in_use(&self, id: DeviceId) -> bool {
        self.captures
            .iter()
            .flatten()
            .any(|capture| capture.device == id)
    }

    fn grant_entry(&self, id: GrantId) -> Option<GrantEntry> {
        self.grants
            .iter()
            .flatten()
            .copied()
            .find(|grant| grant.id == id)
    }

    fn find_grant_index(&self, id: GrantId) -> Option<usize> {
        self.grants
            .iter()
            .position(|slot| slot.is_some_and(|grant| grant.id == id))
    }

    fn active_capture_entry(&self, grant_id: GrantId) -> Option<ActiveCapture> {
        self.captures
            .iter()
            .flatten()
            .copied()
            .find(|capture| capture.grant_id == grant_id)
    }

    fn find_capture_index(&self, grant_id: GrantId) -> Option<usize> {
        self.captures
            .iter()
            .position(|slot| slot.is_some_and(|capture| capture.grant_id == grant_id))
    }

    fn capture_info(&self, capture: ActiveCapture) -> CaptureInfo {
        let muted = capture
            .audio_input
            .is_some_and(|input| self.audio.slot_muted(input));
        CaptureInfo {
            grant_id: capture.grant_id,
            session: capture.session,
            device: capture.device,
            kind: capture.kind,
            recording: capture.recording,
            started_at: capture.started_at,
            audio_input: capture.audio_input,
            muted,
        }
    }

    fn release_capture_index(&mut self, capture_slot: usize) -> Option<CaptureSummary> {
        let slot = self.captures.get_mut(capture_slot)?;
        let capture = slot.take()?;
        if let Some(input) = capture.audio_input {
            self.audio.release_slot(input);
        }
        let stopped_at = self.now;
        Some(CaptureSummary {
            grant_id: capture.grant_id,
            session: capture.session,
            device: capture.device,
            kind: capture.kind,
            recording: capture.recording,
            sequence: capture.sequence,
            frames: capture.frames,
            bytes: capture.bytes,
            recorded_frames: capture.recorded_frames,
            recorded_bytes: capture.recorded_bytes,
            started_at: capture.started_at,
            stopped_at,
            duration_ticks: stopped_at.saturating_sub(capture.started_at),
        })
    }

    fn expire_due(&mut self) -> ExpiryReport {
        let mut report = ExpiryReport::default();
        let now = self.now;
        for grant in self.grants.iter_mut().flatten() {
            if grant.state == GrantState::Active && now >= grant.expires_at {
                grant.state = GrantState::Expired;
                report.expired_grants += 1;
            }
        }
        for slot in self.captures.iter_mut() {
            let Some(capture) = *slot else {
                continue;
            };
            let authorized = self
                .grants
                .iter()
                .flatten()
                .any(|grant| grant.id == capture.grant_id && grant.state == GrantState::Active);
            if authorized {
                continue;
            }
            *slot = None;
            if let Some(input) = capture.audio_input {
                self.audio.release_slot(input);
            }
            report.stopped_captures += 1;
            report.released_devices += 1;
            if capture.recording {
                report.stopped_recordings += 1;
            }
        }
        report
    }

    fn capture_expected<B: CaptureBackend>(
        &mut self,
        grant_id: GrantId,
        expected: CaptureKind,
        backend: &mut B,
        out: &mut [u8],
    ) -> Result<FrameMeta, MediaError> {
        if out.is_empty() || out.len() > MAX_CAPTURE_FRAME_BYTES {
            return Err(MediaError::InvalidCaptureBuffer);
        }
        let _expired = self.expire_due();
        let capture_slot = self
            .find_capture_index(grant_id)
            .ok_or(MediaError::CaptureNotActive)?;
        let capture = self
            .captures
            .get(capture_slot)
            .and_then(|slot| *slot)
            .ok_or(MediaError::CaptureNotActive)?;
        if capture.kind != expected {
            return Err(MediaError::CaptureDenied);
        }
        let sequence = capture
            .sequence
            .checked_add(1)
            .ok_or(MediaError::ArithmeticOverflow)?;
        let frames = capture
            .frames
            .checked_add(1)
            .ok_or(MediaError::ArithmeticOverflow)?;
        let written = backend.capture(capture.device, capture.kind, sequence, out)?;
        if written == 0 || written > out.len() {
            return Err(MediaError::InvalidCaptureOutput);
        }
        let bytes = written as u64;
        let total_bytes = capture
            .bytes
            .checked_add(bytes)
            .ok_or(MediaError::ArithmeticOverflow)?;
        let mut recorded_frames = capture.recorded_frames;
        let mut recorded_bytes = capture.recorded_bytes;
        if capture.recording {
            recorded_frames = recorded_frames
                .checked_add(1)
                .ok_or(MediaError::ArithmeticOverflow)?;
            recorded_bytes = recorded_bytes
                .checked_add(bytes)
                .ok_or(MediaError::ArithmeticOverflow)?;
        }
        let meta = FrameMeta {
            grant_id,
            session: capture.session,
            device: capture.device,
            kind: capture.kind,
            sequence,
            ticks: self.now,
            bytes: written,
            checksum: fnv1a(&out[..written]),
            recording: capture.recording,
        };
        let updated = ActiveCapture {
            sequence,
            frames,
            bytes: total_bytes,
            recorded_frames,
            recorded_bytes,
            ..capture
        };
        self.captures[capture_slot] = Some(updated);
        Ok(meta)
    }
}

impl Default for MediaService {
    fn default() -> Self {
        Self::new()
    }
}

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
