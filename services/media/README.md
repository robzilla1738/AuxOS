# AuxOS Release 3 — Software Media Core (`services/media`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, allocation-free media
service implementing task **MEDIA**: bounded low-latency stereo audio mixing with underrun
accounting, camera capture, screen sharing, scoped recording grants with lease expiry and
revocation, and a trusted capture indicator derived from authoritative state.

## Behavior

- **Low-latency audio mixing**: 48 kHz interleaved stereo PCM (`AudioFrame`) is submitted
  to bounded per-input ring queues (`MAX_AUDIO_INPUTS=4`, `MAX_QUEUED_FRAMES=64`; worst
  case queueing latency 1.33 ms) and mixed in fixed bounded quanta (`MAX_MIX_FRAMES=64`).
  Active unmuted inputs are summed in i32 and clamped to i16 with explicit clipping
  counts. No allocations, clocks, or platform audio calls occur in the mixer.
- **Mute semantics**: muting an input immediately clears and drops its queued audio,
  counts discarded frames (`muted_dropped_frames`), rejects newly submitted frames with
  zero acceptance, contributes silence, and does not count as an underrun. Unmuting never
  replays stale buffered audio.
- **Underrun and overflow accounting**: each mix call reports active/muted inputs,
  underrun events (once per short input per call), zero-filled underrun frames, and
  clipped output samples. Cumulative `AudioStats` and per-input `AudioInputStats` persist
  across stop/revoke and input-slot reuse. Submission beyond queue capacity drops the
  excess newest frames and reports `overflow_dropped`.
- **Scoped grants**: grants bind a session, one registered device (microphone, camera, or
  screen), an optional `allow_recording` scope, and an absolute monotonic expiry tick. The
  service assigns monotonic grant IDs, retains revoked/expired records for audit, and
  enforces bounded tables (`MAX_DEVICES=8`, `MAX_GRANTS=16`, `MAX_ACTIVE_CAPTURES=4`).
  Recording requires an explicit record-scoped grant; a live-only grant returns
  `RecordingNotGranted`. Zero session/device IDs and non-future expiries are rejected.
- **Capture and screen sharing**: `CaptureBackend` is the intended production boundary for future
  native camera/screen drivers. Before invoking the backend the service verifies an
  active capture exists for the grant and that the requested kind (camera or screen
  sharing) matches the grant scope; denials return an error without invoking the backend
  or touching caller buffers. Only a successful nonzero bounded frame write advances the
  sequence and frame/byte counters, computes the deterministic FNV-1a frame checksum, and
  updates recorded-frame counters when recording. Backend failures leave state unchanged.
- **Revocation and expiry**: `revoke_grant` stops its active capture and returns an
  idempotent report; `revoke_session` revokes all grants and stops all captures for the
  session. `advance_clock` rejects regressions, expires due leases, stops affected
  captures, and returns an `ExpiryReport`. Every stop releases the device and clears the
  mixer input queue, and stale audio can never leak into a reused input slot.
- **Trusted capture indicator**: `CaptureIndicator` is computed directly from the
  active-capture table on every read (no public setter). It is visible while any capture
  is active, flags `recording` while any recording capture is active, tracks microphone/
  camera/screen presence and counts, stays visible across muted microphone input, updates
  immediately on stop/revoke/expiry, and is unchanged by denied or failed operations.

## API

| Item | Behavior |
| --- | --- |
| `AudioMixer` | `activate_input`, `deactivate_input`, `set_muted`, `is_muted`, `push_frames`, `mix`, `stats`, `input_stats`. |
| `MediaService` | `register_device`, `device`, `issue_grant`, `grant`, `advance_clock`, `revoke_grant`, `revoke_session`, `start_capture`, `stop_capture`, `active_capture`, `active_capture_count`, `capture_camera`, `capture_screen`, `set_capture_muted`, `push_audio`, `mix_audio`, `audio_stats`, `indicator`. |
| `CaptureBackend` | `capture(device, kind, sequence, out) -> Result<usize, MediaError>` driver boundary. |
| Reports | `PushReport`, `MixReport`, `AudioStats`, `AudioInputStats`, `CaptureInfo`, `FrameMeta`, `CaptureSummary`, `RevocationReport`, `ExpiryReport`, `CaptureIndicator`, `GrantInfo`. |
| Errors | `MediaError` (`Display` with snake_case names), explicit for every bounded capacity, denial, expiry, buffer, and mixer failure. |

## Invariants

- Every rejected transition (`Err`) leaves device ownership, grants, active captures,
  indicator state, and audio queues unchanged.
- A capture can be active only under a live (`Active`) grant whose expiry is in the
  future; expiry or revocation transitions stop it before returning.
- At most one active capture owns a device; microphone captures hold exactly one mixer
  input slot, released with its queued audio on stop/revoke/expiry.
- Muted and inactive inputs never produce output samples or underrun accounting.
- The capture indicator has no application-writable path; it is a pure function of active
  captures.
- Queue and frame capacities are fixed constants; there is no heap allocation, no
  `unsafe`, and no production `unwrap`/`expect`/`panic`.

## Verification

```sh
cargo +stable clippy -p auxos-media-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-media-service --offline --locked -- --nocapture
```

Tests print:

```
MEDIA_DRILL status=pass_simulated physical_media=blocked muted_input=1 capture_denial=1 visible_recording_state=1 stop_on_revocation=1 audio_underrun_events=16 audio_underrun_frames=64 audio_frames_mixed=544 inference_load_ticks=16 camera_frames=9 screen_frames=5
```

The deterministic software drill registers microphone/camera/screen devices, issues
scoped live and recording grants, verifies recording-scope denial, starts a live call
with camera and screen recording, verifies capture-kind and unknown-grant denial without
backend invocation, mutes the microphone and confirms silent output plus discarded-frame
accounting, runs a 32-quantum call while a simulated inference-load fixture starves the
audio producer for 16 ticks (reporting 16 underrun events / 64 underrun frames), captures
camera and screen frames with checksums, revokes the screen grant then the session
(stop-on-revocation and indicator clearing), and finally drives lease expiry. Additional
tests cover mixer bounds, saturation clipping, queue overflow, input-slot reuse privacy,
backend failure and invalid output, and table capacity errors.

## Software Scope and Physical Blockers

This crate delivers the real deterministic software state machine and mixer, but the
physical-media acceptance run is **blocked** in this environment:

- No physical microphone/audio device, real-time callback, DMA ring, or inference load
  exists here; the drill uses a deterministic producer-load fixture and synthetic PCM on
  the host, so `physical_media=blocked` and `status=pass_simulated` (never a physical pass).
- No physical camera or display capture hardware/permission stack is attached; tests use
  a test-local `CaptureBackend` pattern source. Native driver integration behind
  `CaptureBackend` is not claimed.
- No compositor/input path is present to render the trusted indicator on real hardware;
  only the authoritative `CaptureIndicator` state machine is implemented and tested.
- Real-time scheduling priority/budget enforcement under `BUDGET` and hardware capture
  grants from `IO`/`COMP` remain integration work.

## Temporary Scaffolding / Removal Plan

The bounded table caps, fixed quantum constants, `SimulatedCaptureBackend`, and
`InferenceLoadFixture` (both in `tests/media_drill.rs`) are Release 3 software
scaffolding; the production library contains no mocks, test hooks, or fault injection.
On `IO`/`COMP`/`BUDGET` bring-up, keep the grant/revocation/indicator/audio-accounting
contracts while binding `MediaService` to supervised native audio/camera/screen drivers
behind `CaptureBackend`, scheduling mix quanta under `BUDGET` deadlines, and publishing
`CaptureIndicator` through the trusted compositor surface. Replace the simulated load
fixture in release evidence only after executing the acceptance call on physical devices
under real inference load; record audio underruns from the hardware callback path using
the same `AudioStats` counters.
