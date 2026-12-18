//! Deterministic software media drill: bounded audio mixing, scoped capture/recording
//! grants, capture denial, trusted recording indicator, revocation/expiry stops, and
//! audio underrun accounting under a simulated inference-load fixture.
//!
//! Physical media devices are blocked in this environment. The printed drill result is
//! explicitly labeled `status=pass_simulated physical_media=blocked`.

use auxos_media_service::{
    AudioFrame, AudioMixer, CaptureBackend, CaptureIndicator, CaptureKind, DeviceId, DeviceInfo,
    ExpiryReport, GrantState, MAX_AUDIO_INPUTS, MAX_CAPTURE_FRAME_BYTES, MAX_GRANTS,
    MAX_MIX_FRAMES, MAX_QUEUED_FRAMES, MediaError, MediaService, MixReport, PushReport,
    RevocationReport,
};

const DRILL_QUANTUM_FRAMES: usize = 16;

fn must_ok<T>(result: Result<T, MediaError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, MediaError>) -> MediaError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(inner) => inner,
        None => unreachable!(),
    }
}

fn checksum(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[derive(Debug)]
struct SimulatedCaptureBackend {
    invocations: u32,
    completed: u32,
    fail_next: bool,
    last_kind: Option<CaptureKind>,
}

impl SimulatedCaptureBackend {
    fn new() -> Self {
        Self {
            invocations: 0,
            completed: 0,
            fail_next: false,
            last_kind: None,
        }
    }
}

impl CaptureBackend for SimulatedCaptureBackend {
    fn capture(
        &mut self,
        device: DeviceId,
        kind: CaptureKind,
        sequence: u32,
        out: &mut [u8],
    ) -> Result<usize, MediaError> {
        self.invocations += 1;
        if self.fail_next {
            self.fail_next = false;
            return Err(MediaError::BackendFault);
        }
        let kind_code = match kind {
            CaptureKind::Microphone => 1u8,
            CaptureKind::Camera => 2u8,
            CaptureKind::Screen => 3u8,
        };
        let device_byte = (device & 0xFF) as u8;
        let sequence_byte = (sequence & 0xFF) as u8;
        for (offset, byte) in out.iter_mut().enumerate() {
            *byte = device_byte
                .wrapping_mul(17)
                .wrapping_add(kind_code.wrapping_mul(29))
                .wrapping_add(sequence_byte.wrapping_mul(7))
                .wrapping_add((offset & 0xFF) as u8);
        }
        self.completed += 1;
        self.last_kind = Some(kind);
        Ok(out.len())
    }
}

#[derive(Debug)]
struct OversizeBackend;

impl CaptureBackend for OversizeBackend {
    fn capture(
        &mut self,
        _device: DeviceId,
        _kind: CaptureKind,
        _sequence: u32,
        out: &mut [u8],
    ) -> Result<usize, MediaError> {
        Ok(out.len() + 1)
    }
}

#[derive(Debug)]
struct ZeroBackend;

impl CaptureBackend for ZeroBackend {
    fn capture(
        &mut self,
        _device: DeviceId,
        _kind: CaptureKind,
        _sequence: u32,
        _out: &mut [u8],
    ) -> Result<usize, MediaError> {
        Ok(0)
    }
}

#[derive(Debug, Clone, Copy)]
struct InferenceLoadFixture {
    total_quantum_ticks: u64,
    load_start_tick: u64,
    load_end_tick: u64,
    quantum_frames: usize,
    loaded_supplied_frames: usize,
}

impl InferenceLoadFixture {
    fn drill() -> Self {
        Self {
            total_quantum_ticks: 32,
            load_start_tick: 8,
            load_end_tick: 24,
            quantum_frames: DRILL_QUANTUM_FRAMES,
            loaded_supplied_frames: 12,
        }
    }

    fn is_loaded(&self, tick: u64) -> bool {
        tick > self.load_start_tick && tick <= self.load_end_tick
    }

    fn producer_frames(&self, tick: u64) -> usize {
        if self.is_loaded(tick) {
            self.loaded_supplied_frames
        } else {
            self.quantum_frames
        }
    }

    fn loaded_ticks(&self) -> u64 {
        self.load_end_tick - self.load_start_tick
    }

    fn starved_frames_per_loaded_tick(&self) -> usize {
        self.quantum_frames - self.loaded_supplied_frames
    }
}

#[test]
fn audio_mixer_bounds_mute_saturation_and_underruns() {
    let mut mixer = AudioMixer::new();
    let mut empty: [AudioFrame; 0] = [];
    assert_eq!(mixer.mix(&mut empty), Err(MediaError::InvalidMixLength));
    let mut too_large = [AudioFrame::SILENCE; MAX_MIX_FRAMES + 1];
    assert_eq!(mixer.mix(&mut too_large), Err(MediaError::InvalidMixLength));
    assert_eq!(mixer.input_stats(99), Err(MediaError::UnknownAudioInput));
    assert_eq!(
        mixer.deactivate_input(99),
        Err(MediaError::UnknownAudioInput)
    );
    assert_eq!(
        mixer.set_muted(99, true),
        Err(MediaError::UnknownAudioInput)
    );
    assert_eq!(
        mixer.push_frames(99, &[]),
        Err(MediaError::UnknownAudioInput)
    );

    let a = must_ok(mixer.activate_input());
    let b = must_ok(mixer.activate_input());
    assert_ne!(a, b);
    assert!(!must_ok(mixer.is_muted(a)));

    let two_a = [AudioFrame::new(1000, -1000), AudioFrame::new(2000, -2000)];
    let four_b = [AudioFrame::new(3000, 3000); 4];
    assert_eq!(must_ok(mixer.push_frames(a, &two_a)).accepted, 2);
    assert_eq!(must_ok(mixer.push_frames(b, &four_b)).accepted, 4);

    let mut out = [AudioFrame::new(9, 9); 4];
    let report = must_ok(mixer.mix(&mut out));
    assert_eq!(
        report,
        MixReport {
            frames: 4,
            active_inputs: 2,
            muted_inputs: 0,
            underrun_events: 1,
            underrun_frames: 2,
            clipped_samples: 0,
        }
    );
    assert_eq!(out[0], AudioFrame::new(4000, 2000));
    assert_eq!(out[1], AudioFrame::new(5000, 1000));
    assert_eq!(out[2], AudioFrame::new(3000, 3000));
    assert_eq!(out[3], AudioFrame::new(3000, 3000));
    let stats = mixer.stats();
    assert_eq!(stats.frames_mixed, 4);
    assert_eq!(stats.underrun_events, 1);
    assert_eq!(stats.underrun_frames, 2);
    let a_stats = must_ok(mixer.input_stats(a));
    assert_eq!(a_stats.underrun_events, 1);
    assert_eq!(a_stats.underrun_frames, 2);
    assert_eq!(a_stats.queued_frames, 0);

    let hot = [AudioFrame::new(i16::MAX, i16::MIN); 2];
    assert_eq!(must_ok(mixer.push_frames(a, &hot)).accepted, 2);
    assert_eq!(must_ok(mixer.push_frames(b, &hot)).accepted, 2);
    let mut clipped = [AudioFrame::SILENCE; 2];
    let report = must_ok(mixer.mix(&mut clipped));
    assert_eq!(report.clipped_samples, 4);
    assert_eq!(clipped[0], AudioFrame::new(i16::MAX, i16::MIN));
    assert_eq!(clipped[1], AudioFrame::new(i16::MAX, i16::MIN));
    assert_eq!(mixer.stats().clipped_samples, 4);

    let burst = [AudioFrame::new(1, -1); MAX_QUEUED_FRAMES + 3];
    let overflow = must_ok(mixer.push_frames(a, &burst));
    assert_eq!(
        overflow,
        PushReport {
            accepted: MAX_QUEUED_FRAMES,
            muted_discarded: 0,
            overflow_dropped: 3,
        }
    );
    let a_stats = must_ok(mixer.input_stats(a));
    assert_eq!(a_stats.queued_frames, MAX_QUEUED_FRAMES);
    assert_eq!(a_stats.overflow_dropped, 3);
    assert_eq!(mixer.stats().overflow_frames, 3);

    must_ok(mixer.set_muted(a, true));
    assert!(must_ok(mixer.is_muted(a)));
    let a_stats = must_ok(mixer.input_stats(a));
    assert_eq!(a_stats.queued_frames, 0);
    assert_eq!(a_stats.muted_discarded, MAX_QUEUED_FRAMES as u64);
    let muted_frames = [AudioFrame::new(7, 7); 5];
    let muted_push = must_ok(mixer.push_frames(a, &muted_frames));
    assert_eq!(
        muted_push,
        PushReport {
            accepted: 0,
            muted_discarded: 5,
            overflow_dropped: 0,
        }
    );
    assert_eq!(
        mixer.stats().muted_dropped_frames,
        (MAX_QUEUED_FRAMES + muted_frames.len()) as u64
    );

    must_ok(mixer.deactivate_input(b));
    assert_eq!(
        mixer.push_frames(b, &muted_frames),
        Err(MediaError::AudioInputInactive)
    );
    assert_eq!(
        mixer.deactivate_input(b),
        Err(MediaError::AudioInputInactive)
    );
    assert_eq!(
        mixer.set_muted(b, true),
        Err(MediaError::AudioInputInactive)
    );

    let mut muted_out = [AudioFrame::new(5, 5); 4];
    let report = must_ok(mixer.mix(&mut muted_out));
    assert_eq!(report.active_inputs, 1);
    assert_eq!(report.muted_inputs, 1);
    assert_eq!(report.underrun_events, 0);
    assert_eq!(report.underrun_frames, 0);
    assert!(muted_out.iter().all(|frame| frame.is_silent()));

    must_ok(mixer.set_muted(a, false));
    let mut after_unmute = [AudioFrame::new(8, 8); 1];
    let report = must_ok(mixer.mix(&mut after_unmute));
    assert_eq!(report.underrun_events, 1);
    assert_eq!(report.underrun_frames, 1);
    assert_eq!(after_unmute[0], AudioFrame::SILENCE);

    let stats = mixer.stats();
    assert_eq!(stats.frames_mixed, 11);
    assert_eq!(stats.underrun_events, 2);
    assert_eq!(stats.underrun_frames, 3);
    assert_eq!(stats.overflow_frames, 3);
    assert_eq!(
        stats.muted_dropped_frames,
        (MAX_QUEUED_FRAMES + muted_frames.len()) as u64
    );

    must_ok(mixer.deactivate_input(a));
    let inactive = must_ok(mixer.input_stats(a));
    assert!(!inactive.active);
    assert!(!inactive.muted);
    assert_eq!(inactive.queued_frames, 0);
    assert_eq!(inactive.underrun_events, 2);
    assert_eq!(inactive.underrun_frames, 3);
    assert_eq!(inactive.overflow_dropped, 3);
    assert_eq!(
        inactive.muted_discarded,
        (MAX_QUEUED_FRAMES + muted_frames.len()) as u64
    );

    let reused = must_ok(mixer.activate_input());
    assert_eq!(reused, a);
    let reused_stats = must_ok(mixer.input_stats(reused));
    assert!(reused_stats.active);
    assert!(!reused_stats.muted);
    assert_eq!(reused_stats.queued_frames, 0);
    assert_eq!(reused_stats.underrun_events, 2);
    assert_eq!(reused_stats.underrun_frames, 3);
    assert_eq!(reused_stats.overflow_dropped, 3);
    assert_eq!(reused_stats.muted_discarded, inactive.muted_discarded);
    let mut after_reuse = [AudioFrame::new(6, 6); 2];
    let report = must_ok(mixer.mix(&mut after_reuse));
    assert_eq!(report.underrun_events, 1);
    assert_eq!(report.underrun_frames, 2);
    assert!(after_reuse.iter().all(|frame| frame.is_silent()));
    let accumulated = must_ok(mixer.input_stats(reused));
    assert_eq!(accumulated.underrun_events, 3);
    assert_eq!(accumulated.underrun_frames, 5);
}

#[test]
fn grant_scope_revocation_expiry_and_indicator_contract() {
    let mut service = MediaService::new();
    assert_eq!(service.now(), 0);
    assert_eq!(
        must_err(service.register_device(0, CaptureKind::Microphone)),
        MediaError::InvalidDevice
    );
    must_ok(service.register_device(1, CaptureKind::Microphone));
    must_ok(service.register_device(2, CaptureKind::Camera));
    must_ok(service.register_device(3, CaptureKind::Screen));
    assert_eq!(
        must_err(service.register_device(2, CaptureKind::Camera)),
        MediaError::DuplicateDevice
    );
    for id in 4..=8 {
        must_ok(service.register_device(id, CaptureKind::Microphone));
    }
    assert_eq!(
        must_err(service.register_device(9, CaptureKind::Microphone)),
        MediaError::TooManyDevices
    );
    assert_eq!(must_err(service.device(99)), MediaError::UnknownDevice);
    assert_eq!(
        must_ok(service.device(2)),
        DeviceInfo {
            id: 2,
            kind: CaptureKind::Camera,
            in_use: false,
        }
    );

    assert_eq!(
        must_err(service.issue_grant(0, 1, false, 100)),
        MediaError::InvalidSession
    );
    assert_eq!(
        must_err(service.issue_grant(1, 0, false, 100)),
        MediaError::InvalidDevice
    );
    assert_eq!(
        must_err(service.issue_grant(1, 99, false, 100)),
        MediaError::UnknownDevice
    );
    assert_eq!(
        must_err(service.issue_grant(1, 1, false, 0)),
        MediaError::InvalidExpiry
    );
    let mic_grant = must_ok(service.issue_grant(1, 1, false, 100));
    let camera_grant = must_ok(service.issue_grant(1, 2, true, 100));
    assert_eq!(mic_grant.id, 1);
    assert_eq!(camera_grant.id, 2);
    assert_eq!(mic_grant.state, GrantState::Active);
    assert_eq!(must_ok(service.grant(mic_grant.id)), mic_grant);
    assert_eq!(must_err(service.grant(999)), MediaError::UnknownGrant);
    assert_eq!(
        must_err(service.revoke_grant(999)),
        MediaError::UnknownGrant
    );
    assert_eq!(must_err(service.revoke_grant(0)), MediaError::UnknownGrant);

    assert_eq!(
        must_err(service.start_capture(mic_grant.id, true)),
        MediaError::RecordingNotGranted
    );
    assert!(!service.indicator().visible);

    let mic_capture = must_ok(service.start_capture(mic_grant.id, false));
    assert_eq!(mic_capture.kind, CaptureKind::Microphone);
    assert!(mic_capture.audio_input.is_some());
    assert_eq!(
        must_err(service.start_capture(mic_grant.id, false)),
        MediaError::CaptureAlreadyActive
    );
    let other_mic_grant = must_ok(service.issue_grant(2, 1, false, 100));
    assert_eq!(
        must_err(service.start_capture(other_mic_grant.id, false)),
        MediaError::DeviceBusy
    );

    let camera_capture = must_ok(service.start_capture(camera_grant.id, true));
    assert!(camera_capture.recording);
    let indicator = service.indicator();
    assert_eq!(
        indicator,
        CaptureIndicator {
            visible: true,
            recording: true,
            microphone: true,
            camera: true,
            screen: false,
            active_captures: 2,
            recording_captures: 1,
        }
    );

    let mut backend = SimulatedCaptureBackend::new();
    let mut frame = [0u8; 32];
    assert_eq!(
        must_err(service.capture_screen(mic_grant.id, &mut backend, &mut frame)),
        MediaError::CaptureDenied
    );
    assert_eq!(
        must_err(service.capture_camera(mic_grant.id, &mut backend, &mut frame)),
        MediaError::CaptureDenied
    );
    assert_eq!(backend.invocations, 0);
    assert_eq!(
        must_err(service.set_capture_muted(camera_grant.id, true)),
        MediaError::MicrophoneRequired
    );
    let silent_frame = [AudioFrame::SILENCE; 1];
    assert_eq!(
        must_err(service.push_audio(camera_grant.id, &silent_frame)),
        MediaError::MicrophoneRequired
    );
    let mut empty_frame: [u8; 0] = [];
    assert_eq!(
        must_err(service.capture_camera(camera_grant.id, &mut backend, &mut empty_frame)),
        MediaError::InvalidCaptureBuffer
    );
    let mut oversized = [0u8; MAX_CAPTURE_FRAME_BYTES + 1];
    assert_eq!(
        must_err(service.capture_camera(camera_grant.id, &mut backend, &mut oversized)),
        MediaError::InvalidCaptureBuffer
    );
    assert_eq!(backend.invocations, 0);

    backend.fail_next = true;
    assert_eq!(
        must_err(service.capture_camera(camera_grant.id, &mut backend, &mut frame)),
        MediaError::BackendFault
    );
    assert_eq!(backend.invocations, 1);
    assert_eq!(backend.completed, 0);
    assert!(service.indicator().recording);
    let meta = must_ok(service.capture_camera(camera_grant.id, &mut backend, &mut frame));
    assert_eq!(meta.sequence, 1);
    assert_eq!(meta.bytes, frame.len());
    assert_eq!(meta.checksum, checksum(&frame));
    assert!(meta.recording);
    assert_eq!(backend.completed, 1);
    assert_eq!(backend.last_kind, Some(CaptureKind::Camera));

    let summary = must_ok(service.stop_capture(camera_grant.id));
    assert_eq!(summary.frames, 1);
    assert_eq!(summary.bytes, 32);
    assert_eq!(summary.recorded_frames, 1);
    assert_eq!(summary.recorded_bytes, 32);
    assert!(summary.recording);
    assert!(!must_ok(service.device(2)).in_use);
    assert_eq!(
        must_err(service.stop_capture(camera_grant.id)),
        MediaError::CaptureNotActive
    );
    let indicator = service.indicator();
    assert!(indicator.visible);
    assert!(indicator.microphone);
    assert!(!indicator.camera);
    assert!(!indicator.recording);

    let screen_grant = must_ok(service.issue_grant(3, 3, true, 50));
    assert_eq!(screen_grant.id, 4);
    let screen_capture = must_ok(service.start_capture(screen_grant.id, true));
    assert!(screen_capture.recording);
    assert!(service.indicator().screen);
    let mut screen_frame = [0u8; 24];
    let screen_meta =
        must_ok(service.capture_screen(screen_grant.id, &mut backend, &mut screen_frame));
    assert_eq!(screen_meta.kind, CaptureKind::Screen);
    assert_eq!(screen_meta.sequence, 1);
    assert_eq!(screen_meta.checksum, checksum(&screen_frame));
    assert!(screen_meta.recording);
    assert_eq!(
        must_err(service.revoke_session(0)),
        MediaError::InvalidSession
    );
    let revoke_screen = must_ok(service.revoke_grant(screen_grant.id));
    assert_eq!(
        revoke_screen,
        RevocationReport {
            grants_revoked: 1,
            stopped_captures: 1,
            released_devices: 1,
            stopped_recordings: 1,
        }
    );
    assert_eq!(
        must_err(service.capture_screen(screen_grant.id, &mut backend, &mut screen_frame)),
        MediaError::CaptureNotActive
    );
    assert_eq!(
        must_err(service.start_capture(screen_grant.id, true)),
        MediaError::GrantRevoked
    );
    assert_eq!(
        must_ok(service.revoke_grant(screen_grant.id)),
        RevocationReport::default()
    );
    assert!(!must_ok(service.device(3)).in_use);
    assert!(!service.indicator().recording);
    assert!(service.indicator().microphone);
    assert!(!service.indicator().screen);

    let revoke_mic = must_ok(service.revoke_grant(mic_grant.id));
    assert_eq!(
        revoke_mic,
        RevocationReport {
            grants_revoked: 1,
            stopped_captures: 1,
            released_devices: 1,
            stopped_recordings: 0,
        }
    );
    assert_eq!(service.indicator(), CaptureIndicator::default());
    assert_eq!(service.active_capture_count(), 0);

    let mut expiry_service = MediaService::new();
    must_ok(expiry_service.register_device(10, CaptureKind::Microphone));
    let expiring = must_ok(expiry_service.issue_grant(9, 10, true, 25));
    let capture = must_ok(expiry_service.start_capture(expiring.id, true));
    assert!(capture.recording);
    assert!(expiry_service.indicator().visible);
    assert!(expiry_service.indicator().recording);
    let _ = must_ok(expiry_service.advance_clock(10));
    assert_eq!(
        must_err(expiry_service.advance_clock(9)),
        MediaError::ClockWentBackwards
    );
    assert_eq!(expiry_service.now(), 10);
    assert!(expiry_service.indicator().visible);
    let report = must_ok(expiry_service.advance_clock(25));
    assert_eq!(
        report,
        ExpiryReport {
            expired_grants: 1,
            stopped_captures: 1,
            released_devices: 1,
            stopped_recordings: 1,
        }
    );
    assert_eq!(expiry_service.indicator(), CaptureIndicator::default());
    assert_eq!(
        must_ok(expiry_service.grant(expiring.id)).state,
        GrantState::Expired
    );
    assert_eq!(
        must_err(expiry_service.start_capture(expiring.id, true)),
        MediaError::GrantExpired
    );
    assert!(!must_ok(expiry_service.device(10)).in_use);
    assert_eq!(
        must_ok(expiry_service.advance_clock(30)),
        ExpiryReport::default()
    );
}

#[test]
fn revoke_session_stops_all_captures_and_clears_mixer_input() {
    let mut service = MediaService::new();
    must_ok(service.register_device(1, CaptureKind::Microphone));
    must_ok(service.register_device(2, CaptureKind::Camera));
    must_ok(service.register_device(3, CaptureKind::Screen));
    let mic_grant = must_ok(service.issue_grant(5, 1, false, 100));
    let camera_grant = must_ok(service.issue_grant(5, 2, true, 100));
    let screen_grant = must_ok(service.issue_grant(5, 3, true, 100));
    let _ = must_ok(service.start_capture(mic_grant.id, false));
    let _ = must_ok(service.start_capture(camera_grant.id, true));
    let _ = must_ok(service.start_capture(screen_grant.id, true));

    let queued = [AudioFrame::new(900, -900); 5];
    assert_eq!(
        must_ok(service.push_audio(mic_grant.id, &queued)).accepted,
        5
    );
    assert_eq!(service.indicator().active_captures, 3);

    let report = must_ok(service.revoke_session(5));
    assert_eq!(
        report,
        RevocationReport {
            grants_revoked: 3,
            stopped_captures: 3,
            released_devices: 3,
            stopped_recordings: 2,
        }
    );
    assert_eq!(service.indicator(), CaptureIndicator::default());
    assert_eq!(service.active_capture_count(), 0);
    for device in 1..=3 {
        assert!(!must_ok(service.device(device)).in_use);
    }
    assert_eq!(
        must_ok(service.revoke_session(5)),
        RevocationReport::default()
    );
    assert_eq!(
        must_err(service.start_capture(mic_grant.id, false)),
        MediaError::GrantRevoked
    );
    assert_eq!(
        must_err(service.push_audio(mic_grant.id, &queued)),
        MediaError::CaptureNotActive
    );
    let mut silent = [AudioFrame::new(4, 4); 4];
    let report = must_ok(service.mix_audio(&mut silent));
    assert_eq!(report.active_inputs, 0);
    assert_eq!(report.underrun_events, 0);
    assert!(silent.iter().all(|frame| frame.is_silent()));

    let fresh_grant = must_ok(service.issue_grant(6, 1, false, 200));
    let fresh_capture = must_ok(service.start_capture(fresh_grant.id, false));
    assert_eq!(fresh_capture.audio_input, Some(0));
    let mut fresh_out = [AudioFrame::new(7, 7); 4];
    let report = must_ok(service.mix_audio(&mut fresh_out));
    assert_eq!(report.active_inputs, 1);
    assert_eq!(report.underrun_events, 1);
    assert_eq!(report.underrun_frames, 4);
    assert!(fresh_out.iter().all(|frame| frame.is_silent()));
}

#[test]
fn bounded_capacities_and_invalid_backend_output_fail_explicitly() {
    let mut grants_full = MediaService::new();
    must_ok(grants_full.register_device(1, CaptureKind::Camera));
    for _ in 0..MAX_GRANTS {
        let _ = must_ok(grants_full.issue_grant(1, 1, false, 100));
    }
    assert_eq!(
        must_err(grants_full.issue_grant(1, 1, false, 100)),
        MediaError::TooManyGrants
    );

    let mut captures_full = MediaService::new();
    for id in 1..=5 {
        must_ok(captures_full.register_device(id, CaptureKind::Microphone));
    }
    let mut grant_ids = [0u32; 5];
    for (index, id) in (1..=5).enumerate() {
        grant_ids[index] = must_ok(captures_full.issue_grant(1, id, false, 100)).id;
    }
    for grant_id in &grant_ids[..4] {
        let _ = must_ok(captures_full.start_capture(*grant_id, false));
    }
    assert_eq!(
        must_err(captures_full.start_capture(grant_ids[4], false)),
        MediaError::TooManyCaptures
    );
    let stopped = must_ok(captures_full.stop_capture(grant_ids[0]));
    assert_eq!(stopped.frames, 0);
    let fifth = must_ok(captures_full.start_capture(grant_ids[4], false));
    assert!(fifth.audio_input.is_some());
    assert_eq!(captures_full.active_capture_count(), 4);

    let mut mixer = AudioMixer::new();
    for _ in 0..MAX_AUDIO_INPUTS {
        let _ = must_ok(mixer.activate_input());
    }
    assert_eq!(
        must_err(mixer.activate_input()),
        MediaError::AudioInputLimit
    );

    let mut service = MediaService::new();
    must_ok(service.register_device(1, CaptureKind::Camera));
    let grant = must_ok(service.issue_grant(1, 1, true, 100));
    let _ = must_ok(service.start_capture(grant.id, true));
    let mut out = [0u8; 8];
    assert_eq!(
        must_err(service.capture_camera(grant.id, &mut OversizeBackend, &mut out)),
        MediaError::InvalidCaptureOutput
    );
    assert_eq!(
        must_err(service.capture_camera(grant.id, &mut ZeroBackend, &mut out)),
        MediaError::InvalidCaptureOutput
    );
    assert!(service.indicator().visible);
    assert!(service.indicator().recording);
    let summary = must_ok(service.stop_capture(grant.id));
    assert_eq!(summary.sequence, 0);
    assert_eq!(summary.frames, 0);
    assert_eq!(summary.bytes, 0);
    assert_eq!(summary.recorded_frames, 0);
    assert_eq!(summary.recorded_bytes, 0);
}

#[test]
fn media_drill_simulated_call_under_inference_load() {
    let mut service = MediaService::new();
    assert_eq!(service.now(), 0);
    must_ok(service.register_device(1, CaptureKind::Microphone));
    must_ok(service.register_device(2, CaptureKind::Camera));
    must_ok(service.register_device(3, CaptureKind::Screen));

    let mic_grant = must_ok(service.issue_grant(7, 1, false, 10_000));
    let camera_grant = must_ok(service.issue_grant(7, 2, true, 10_000));
    let screen_grant = must_ok(service.issue_grant(7, 3, true, 10_000));

    // Scoped recording denial: a live-only microphone grant cannot record.
    assert_eq!(
        must_err(service.start_capture(mic_grant.id, true)),
        MediaError::RecordingNotGranted
    );
    assert!(!service.indicator().visible);

    let mic_capture = must_ok(service.start_capture(mic_grant.id, false));
    let camera_capture = must_ok(service.start_capture(camera_grant.id, true));
    let screen_capture = must_ok(service.start_capture(screen_grant.id, true));
    assert!(!mic_capture.recording);
    assert!(camera_capture.recording);
    assert!(screen_capture.recording);
    assert_eq!(
        service.indicator(),
        CaptureIndicator {
            visible: true,
            recording: true,
            microphone: true,
            camera: true,
            screen: true,
            active_captures: 3,
            recording_captures: 2,
        }
    );

    let mut backend = SimulatedCaptureBackend::new();
    let mut camera_frame = [0u8; 32];

    // Capture denial: wrong capture kind on the active camera grant.
    let calls_before = backend.invocations;
    assert_eq!(
        must_err(service.capture_screen(camera_grant.id, &mut backend, &mut camera_frame)),
        MediaError::CaptureDenied
    );
    assert_eq!(backend.invocations, calls_before);
    assert!(camera_frame.iter().all(|byte| *byte == 0));

    // Capture denial: no active capture exists for an unknown grant.
    assert_eq!(
        must_err(service.capture_camera(999, &mut backend, &mut camera_frame)),
        MediaError::CaptureNotActive
    );
    assert_eq!(backend.invocations, calls_before);
    let capture_denial = 1u8;

    let camera_meta =
        must_ok(service.capture_camera(camera_grant.id, &mut backend, &mut camera_frame));
    assert_eq!(camera_meta.kind, CaptureKind::Camera);
    assert_eq!(camera_meta.sequence, 1);
    assert_eq!(camera_meta.bytes, camera_frame.len());
    assert_eq!(camera_meta.checksum, checksum(&camera_frame));
    assert!(camera_meta.recording);

    let mut screen_frame = [0u8; 48];
    let screen_meta =
        must_ok(service.capture_screen(screen_grant.id, &mut backend, &mut screen_frame));
    assert_eq!(screen_meta.kind, CaptureKind::Screen);
    assert_eq!(screen_meta.sequence, 1);
    assert_eq!(screen_meta.bytes, screen_frame.len());
    assert_eq!(screen_meta.checksum, checksum(&screen_frame));
    assert!(screen_meta.recording);
    let mut camera_captures = 1u32;
    let mut screen_captures = 1u32;
    let mut camera_sequence = 1u32;
    let mut screen_sequence = 1u32;

    // Muted input: submitted frames are discarded and mixing remains silent without
    // underrun accounting; the active recording indicator stays visible.
    must_ok(service.set_capture_muted(mic_grant.id, true));
    assert!(must_some(service.active_capture(mic_grant.id)).muted);
    let call_pcm: [AudioFrame; DRILL_QUANTUM_FRAMES] = core::array::from_fn(|index| {
        let sample = 1000i16 + (index as i16);
        AudioFrame::new(sample, -sample)
    });
    let muted_push = must_ok(service.push_audio(mic_grant.id, &call_pcm));
    assert_eq!(
        muted_push,
        PushReport {
            accepted: 0,
            muted_discarded: DRILL_QUANTUM_FRAMES,
            overflow_dropped: 0,
        }
    );
    let mut muted_out = [AudioFrame::new(9, 9); DRILL_QUANTUM_FRAMES];
    let muted_report = must_ok(service.mix_audio(&mut muted_out));
    assert_eq!(muted_report.frames, DRILL_QUANTUM_FRAMES);
    assert_eq!(muted_report.active_inputs, 1);
    assert_eq!(muted_report.muted_inputs, 1);
    assert_eq!(muted_report.underrun_events, 0);
    assert_eq!(muted_report.underrun_frames, 0);
    assert!(muted_out.iter().all(|frame| frame.is_silent()));
    let muted_indicator = service.indicator();
    assert!(muted_indicator.visible);
    assert!(muted_indicator.recording);
    let muted_input = 1u8;

    // Unmute and confirm live PCM passes through deterministically.
    must_ok(service.set_capture_muted(mic_grant.id, false));
    assert!(!must_some(service.active_capture(mic_grant.id)).muted);
    let live_push = must_ok(service.push_audio(mic_grant.id, &call_pcm));
    assert_eq!(live_push.accepted, DRILL_QUANTUM_FRAMES);
    let mut live_out = [AudioFrame::SILENCE; DRILL_QUANTUM_FRAMES];
    let live_report = must_ok(service.mix_audio(&mut live_out));
    assert_eq!(live_report.underrun_events, 0);
    assert_eq!(live_report.underrun_frames, 0);
    assert_eq!(live_out, call_pcm);

    // Simulated inference load fixture: the audio producer is starved during the load
    // window while mix calls keep their fixed quantum cadence.
    let fixture = InferenceLoadFixture::drill();
    let producer_pcm = [AudioFrame::new(400, -400); DRILL_QUANTUM_FRAMES];
    let mut frames_mixed_in_call = 0usize;
    for tick in 1..=fixture.total_quantum_ticks {
        let _ = must_ok(service.advance_clock(tick));
        let supplied = fixture.producer_frames(tick);
        let pushed = must_ok(service.push_audio(mic_grant.id, &producer_pcm[..supplied]));
        assert_eq!(pushed.accepted, supplied);
        assert_eq!(pushed.overflow_dropped, 0);
        let mut mixed = [AudioFrame::SILENCE; DRILL_QUANTUM_FRAMES];
        let report = must_ok(service.mix_audio(&mut mixed));
        assert_eq!(report.frames, fixture.quantum_frames);
        if fixture.is_loaded(tick) {
            assert_eq!(report.underrun_events, 1);
            assert_eq!(
                report.underrun_frames,
                fixture.starved_frames_per_loaded_tick()
            );
            assert!(
                mixed[..supplied]
                    .iter()
                    .all(|frame| *frame == AudioFrame::new(400, -400))
            );
            assert!(mixed[supplied..].iter().all(|frame| frame.is_silent()));
        } else {
            assert_eq!(report.underrun_events, 0);
            assert_eq!(report.underrun_frames, 0);
            assert!(
                mixed
                    .iter()
                    .all(|frame| *frame == AudioFrame::new(400, -400))
            );
        }
        frames_mixed_in_call += report.frames;
        if tick % 4 == 0 {
            let meta =
                must_ok(service.capture_camera(camera_grant.id, &mut backend, &mut camera_frame));
            camera_sequence += 1;
            assert_eq!(meta.sequence, camera_sequence);
            assert_eq!(meta.checksum, checksum(&camera_frame));
            assert!(meta.recording);
            camera_captures += 1;
        }
        if tick % 8 == 0 {
            let meta =
                must_ok(service.capture_screen(screen_grant.id, &mut backend, &mut screen_frame));
            screen_sequence += 1;
            assert_eq!(meta.sequence, screen_sequence);
            assert_eq!(meta.checksum, checksum(&screen_frame));
            assert!(meta.recording);
            screen_captures += 1;
        }
        assert!(service.indicator().visible);
        assert!(service.indicator().recording);
    }
    assert_eq!(camera_captures, 9);
    assert_eq!(screen_captures, 5);
    assert_eq!(frames_mixed_in_call, 512);

    let loaded_ticks = fixture.loaded_ticks();
    let stats_during_call = service.audio_stats();
    let expected_underrun_events = loaded_ticks;
    let expected_underrun_frames = loaded_ticks * fixture.starved_frames_per_loaded_tick() as u64;
    assert_eq!(stats_during_call.underrun_events, expected_underrun_events);
    assert_eq!(stats_during_call.underrun_frames, expected_underrun_frames);
    assert_eq!(
        stats_during_call.muted_dropped_frames,
        DRILL_QUANTUM_FRAMES as u64
    );
    assert_eq!(stats_during_call.overflow_frames, 0);
    assert_eq!(stats_during_call.clipped_samples, 0);
    assert_eq!(
        stats_during_call.frames_mixed,
        (DRILL_QUANTUM_FRAMES * 2 + frames_mixed_in_call) as u64
    );

    // Revoking the screen-share grant stops only that capture and its recording state.
    let screen_revoke = must_ok(service.revoke_grant(screen_grant.id));
    assert_eq!(
        screen_revoke,
        RevocationReport {
            grants_revoked: 1,
            stopped_captures: 1,
            released_devices: 1,
            stopped_recordings: 1,
        }
    );
    let after_screen_revoke = service.indicator();
    assert!(after_screen_revoke.visible);
    assert!(after_screen_revoke.recording);
    assert!(after_screen_revoke.microphone);
    assert!(after_screen_revoke.camera);
    assert!(!after_screen_revoke.screen);
    assert_eq!(after_screen_revoke.active_captures, 2);
    assert_eq!(after_screen_revoke.recording_captures, 1);
    assert!(!must_ok(service.device(3)).in_use);
    assert_eq!(
        must_err(service.capture_screen(screen_grant.id, &mut backend, &mut screen_frame)),
        MediaError::CaptureNotActive
    );
    assert_eq!(
        must_err(service.start_capture(screen_grant.id, true)),
        MediaError::GrantRevoked
    );
    assert_eq!(
        must_ok(service.revoke_grant(screen_grant.id)),
        RevocationReport::default()
    );

    // Session revocation stops the recording call immediately and clears indicators.
    let session_revoke = must_ok(service.revoke_session(7));
    assert_eq!(
        session_revoke,
        RevocationReport {
            grants_revoked: 2,
            stopped_captures: 2,
            released_devices: 2,
            stopped_recordings: 1,
        }
    );
    assert_eq!(service.indicator(), CaptureIndicator::default());
    assert_eq!(service.active_capture_count(), 0);
    for device in 1..=3 {
        assert!(!must_ok(service.device(device)).in_use);
    }
    assert_eq!(
        must_err(service.capture_camera(camera_grant.id, &mut backend, &mut camera_frame)),
        MediaError::CaptureNotActive
    );
    assert_eq!(
        must_err(service.push_audio(mic_grant.id, &call_pcm)),
        MediaError::CaptureNotActive
    );
    assert_eq!(
        must_err(service.start_capture(camera_grant.id, true)),
        MediaError::GrantRevoked
    );
    let mut post_revoke_mix = [AudioFrame::new(3, 3); DRILL_QUANTUM_FRAMES];
    let post_revoke_report = must_ok(service.mix_audio(&mut post_revoke_mix));
    assert_eq!(post_revoke_report.active_inputs, 0);
    assert_eq!(post_revoke_report.underrun_events, 0);
    assert_eq!(post_revoke_report.underrun_frames, 0);
    assert!(post_revoke_mix.iter().all(|frame| frame.is_silent()));
    assert_eq!(
        service.audio_stats().underrun_events,
        expected_underrun_events
    );
    assert_eq!(
        service.audio_stats().underrun_frames,
        expected_underrun_frames
    );
    let stop_on_revocation = 1u8;

    // Lease expiry is the second fail-closed stop path.
    let expiry_now = service.now();
    let expiring = must_ok(service.issue_grant(8, 1, true, expiry_now + 10));
    let _ = must_ok(service.start_capture(expiring.id, true));
    assert!(service.indicator().visible);
    assert!(service.indicator().recording);
    let expiry = must_ok(service.advance_clock(expiry_now + 10));
    assert_eq!(
        expiry,
        ExpiryReport {
            expired_grants: 1,
            stopped_captures: 1,
            released_devices: 1,
            stopped_recordings: 1,
        }
    );
    assert_eq!(service.indicator(), CaptureIndicator::default());
    assert_eq!(
        must_ok(service.grant(expiring.id)).state,
        GrantState::Expired
    );
    assert_eq!(
        must_err(service.start_capture(expiring.id, true)),
        MediaError::GrantExpired
    );

    let visible_recording_state = 1u8;
    let audio_underrun_events = stats_during_call.underrun_events;
    let audio_underrun_frames = stats_during_call.underrun_frames;
    let audio_frames_mixed = stats_during_call.frames_mixed;
    println!(
        "MEDIA_DRILL status=pass_simulated physical_media=blocked muted_input={muted_input} capture_denial={capture_denial} visible_recording_state={visible_recording_state} stop_on_revocation={stop_on_revocation} audio_underrun_events={audio_underrun_events} audio_underrun_frames={audio_underrun_frames} audio_frames_mixed={audio_frames_mixed} inference_load_ticks={loaded_ticks} camera_frames={camera_captures} screen_frames={screen_captures}"
    );
}
