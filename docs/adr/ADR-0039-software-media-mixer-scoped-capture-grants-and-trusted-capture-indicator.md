# ADR-0039: Software Media Core — Bounded Audio Mixer, Scoped Capture Grants, and Trusted Capture Indicator

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `MEDIA` (Release 3)
- **Owners**: Media & Capture Services

## Problem

MEDIA requires low-latency bounded audio mixing with underrun/overflow accounting and mute
semantics, camera/screen capture under scoped grants with expiry and revocation, recording
permission enforcement, and a trusted capture indicator derived from authoritative state
with no application-writable path. Physical audio/camera/screen hardware and
callbacks/DMA/compositor integration are absent, so the deterministic state machine and
mixer must be verified in software while labeling physical media blocked.

## Decision

1. **Bounded audio mixer (`services/media`)**:
   - 48 kHz interleaved stereo PCM frames enter bounded per-input rings
     (`MAX_AUDIO_INPUTS = 4`, `MAX_QUEUED_FRAMES = 64`) and mix in fixed quanta
     (`MAX_MIX_FRAMES = 64`) with i32 summing, i16 clamping, clipping counts, and no
     allocations/clocks/platform calls.
   - Muting clears and drops queued audio, counts `muted_dropped_frames`, contributes
     silence, does not count as underrun, and unmuting never replays stale frames. Mix
     reports active/muted inputs, underrun events/frames, and clipping; cumulative stats
     persist across stop/revoke/slot reuse. Queue overflow drops newest frames and reports
     `overflow_dropped`.
2. **Scoped grants, capture backend, and revocation/expiry**:
   - Grants bind session, one registered device (microphone/camera/screen), optional
     recording scope, and future absolute monotonic expiry; ids are monotonic and
     revoked/expired records are retained for audit within fixed bounds
     (`MAX_DEVICES = 8`, `MAX_GRANTS = 16`, `MAX_ACTIVE_CAPTURES = 4`). Recording without a
     record-scoped grant fails `RecordingNotGranted`; zero ids or non-future expiry reject.
   - `CaptureBackend` is the production driver boundary. `capture_camera`/`capture_screen`
     verify an active capture for the grant and matching requested kind before invoking the
     backend; denials return before any backend call or caller-buffer change. Only a
     successful nonzero bounded write advances sequences/counters, computes deterministic
     FNV-1a checksum, and updates recording counts; backend failures leave state unchanged.
   - `revoke_grant` stops its capture idempotently; `revoke_session` revokes all session
     grants and stops captures. `advance_clock` rejects regressions, expires due leases,
     stops affected captures, and reports expiries. Every stop releases the device, clears
     the mixer input queue, and prevents stale audio leaking into reused slots.
3. **Trusted capture indicator**:
   - `CaptureIndicator` has no public setter and is computed directly from the active-capture
     table on every read: visible while any capture is active, `recording` when any
     recording capture is active, tracking microphone/camera/screen presence and counts,
     remaining visible across muted microphone input, updating immediately on stop/revoke/
     expiry, and unaffected by denied/failed operations.
4. **Software scope and physical blockers**:
   - Tests use a test-local `CaptureBackend` pattern source, deterministic synthetic PCM,
     and an `InferenceLoadFixture` in `tests/media_drill.rs`; production library contains no
     mocks, test hooks, or fault injection.
   - **Physical blockers**: no physical microphone/audio device, real-time callback, DMA
     ring, or inference load; no physical camera/display capture hardware or permission
     stack; no compositor/input path rendering the trusted indicator on hardware; no
     real-time scheduling priority/budget enforcement under `BUDGET` or hardware capture
     grants from `IO`/`COMP`. Reports label `status=pass_simulated physical_media=blocked`;
     physical media acceptance is unverified.

## Rejected Alternatives

- **Allowing recording with a live-only grant or invoking backend before grant checks**:
  Rejected; recording requires an explicit record-scoped live grant and kind/active checks
  precede any backend call.
- **Replaying queued audio after mute/unmute or across slot reuse**: Rejected; mute clears
  queues, stops clear input queues, and device release prevents stale leakage.
- **Application-settable indicator state**: Rejected; indicator is a pure projection of
  active captures with no public setter and updates immediately on stop/revoke/expiry.
- **Skipping underrun/overflow accounting or counting muted silence as underrun**: Rejected;
  mix reports explicit underrun/clipping and muted inputs produce no samples/underruns.
- **Claiming physical media behavior from fixture tests**: Rejected; software drill is
  labeled simulated/blocked and real devices/callbacks remain integration work.

## Invariant

- Rejected transitions leave device ownership, grants, active captures, indicator, and audio
  queues unchanged; every active capture has a live future-expiring grant; at most one
  active capture owns a device, with microphone captures holding exactly one mixer slot.
- Muted/inactive inputs produce no output or underrun accounting; stop/revoke/expiry release
  devices and clear queued audio; indicator has no writable path.
- Fixed capacities and bounds hold with no allocation, `unsafe`, or production panic paths.

## Verification Method

- `cargo +stable fmt -p auxos-media-service --check`,
  `cargo +stable clippy -p auxos-media-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-media-service --offline --locked -- --nocapture` exercise
  mixer bounds/clipping/overflow, mute semantics, grant denial/expiry/revocation, capture
  kind/unknown-grant denials without backend invocation, indicator visibility, and slot
  reuse privacy, printing
  `MEDIA_DRILL status=pass_simulated physical_media=blocked muted_input=1 capture_denial=1 visible_recording_state=1 stop_on_revocation=1 audio_underrun_events=16 audio_underrun_frames=64 audio_frames_mixed=544 inference_load_ticks=16 camera_frames=9 screen_frames=5`.
- `./build/verify.py verify-media --out-dir target/verify-out/MEDIA` runs the pin-gated
  MEDIA verification suite (integration wiring in the root verifier).
- Physical media/capture acceptance remains blocked and unverified.

## Migration Trigger

When IO/COMP/BUDGET bring-up provides real device surfaces: bind `MediaService` to
supervised native audio/camera/screen drivers behind `CaptureBackend`, schedule mix quanta
under BUDGET deadlines, feed real hardware capture grants/permissions from IO/COMP, and
publish `CaptureIndicator` through the trusted compositor surface while retaining grant,
revocation, indicator, and audio-accounting contracts. Replace simulated load/producers in
release evidence only after running acceptance on physical devices under real inference
load and recording hardware underrun/capture counters.
