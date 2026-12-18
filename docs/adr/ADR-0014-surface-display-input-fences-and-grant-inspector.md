# ADR-0014: Display Handoff and Completion Fences, Scoped Input, and Native Rune Grant Inspector

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `SURFACE` (Release 0)
- **Owners**: UI Platform & Input/Display Services

## Problem

SURFACE must provide display and input services, buffer handoff and completion fences, and a
native Rune grant inspector running in an unprivileged AuxOS task. Keyboard input must change
the native view; revoking the inspector's document handle must produce a denied read while an
unrelated process continues; and the native semantic tree and keyboard script must match the
pinned `ui/host` semantic fixture.

## Decision

1. **Double-buffered display handoff + completion fences (`ui/platform/src/display.rs`)**:
   - `DisplayService` owns a `640x400` BGRA8 double-buffer contract (`FRAME_BYTES = 1,024,000`).
   - `acquire_back_buffer(producer)` requires a nonzero producer and a free back buffer, checks
     sequence overflow, assigns a fresh generation, and returns a `FrameLease` plus a signaled
     `CompletionFence` (the acquire fence that must complete before the producer writes).
   - `prepare_present(lease)` validates the lease generation/producer/acquire sequence and
     returns a pending `PresentLease` release fence. `PresentLease::signal_release()` marks it
     complete. `scanout(present, back, front)` validates buffer sizes, lease/state/generation,
     and the signaled release fence before copying back to front, advancing frame/generation
     counters and freeing the back slot. Unsigned/early release fences, stale leases, busy
     buffers, wrong sizes, and invalid producers fail closed with explicit `DisplayError`s.
   - The native inspector acquires/checks acquire fences, paints into the leased back buffer via
     Rune CPU, signals the release fence, and scans out to the front buffer for 10 frames; every
     step changes the front-buffer SHA-256 (9/9 keyboard/supervisor transitions).
2. **Scoped input endpoint and provenance (`ui/platform/src/input.rs`)**:
   - `InputService::attach_consumer` issues one attenuated `InputEndpoint`; `post`/`poll`
     validate endpoint ownership and enforce a bounded 32-event queue. Events carry key
     (`Tab`/`Enter`) or supervisor revocation kind plus `HardwareTrusted`/`SyntheticScripted`
     provenance and counters. Synthetic revocation is rejected; the host fixture's 9-step
     script (4 Tab, 4 Enter, 1 hardware-trusted supervisor revoke) is replayed verbatim.
3. **Grant inspector state and protected layout (`ui/platform/src/inspector.rs`)**:
   - `InspectorState` reproduces host fixture state: declared actions
     (`read_document`, `increment_counter`), focus cycle, `GRANTED`/`REVOKED` badge,
     `Idle`/`DocumentReadOk`/`AccessDenied`/`CounterIncremented` outcomes, counters/reads,
     synthetic-approval rejection, undeclared-action rejection, and hardware-trusted revoke.
     After revocation read returns `AccessDenied` while the counter stays responsive.
   - Semantic elements/canonical projection (`semantic.rs`) mirror the 18-node host fixture:
     same keys, paths, roles, labels, accessible names, text, focusable/focused state,
     bound actions, rects, declared actions, and protected region
     `[0,320,640,80]`. `validate_layout` enforces node/paint bounds, unique root/protected
     keys, protected direct-child placement/rect, non-focusable banner children, and zero
     untrusted overlap.
4. **Native Rune grant inspector + unrelated peer (`runtime/auxos/src/surface_inspector.rs`,
   `boot/kernel` feature `surface-runtime`)**:
   - `build_port.py --bin auxos-surface-inspector` copies `ui/platform` into the isolated
     staged Rune workspace and builds the static `x86_64-auxos-user` ELF with bundled Inter
     `TextSystem`, Windfoil masks, and `CpuPainter` into heap-backed back/front buffers.
   - The inspector allocates two `FRAME_BYTES` buffers, runs the 9-step input script through
     `InputService`, renders every step through a `DisplayService` lease/fence/scanout cycle,
     validates `validate_layout`, enforces no untrusted instance overlaps the protected band,
     emits snapshot/step canonical SHA-256 projections, and exercises negative policy paths.
   - Kernel `surface-runtime` embeds the ELF via `AUXOS_SURFACE_USER_ELF`, runs it as an
     unprivileged Ring-3 task (`SURFACE_KIND`, no spawn right, 512-page stack, heap mappings),
     and concurrently runs an unrelated Ring-3 peer blob (`SURFACE_PEER_KIND`) that logs
     progress across the inspector's revocation and exits cleanly. The kernel verifies timer
     preemption between the tasks, both zero exits/state, no reclaim errors, zero frame leak,
     and zeroed frame reuse, emitting `AUXOS_SURFACE_KERNEL status=pass ... preemptions=observed
     frame_leak=0`.
5. **Host semantic comparison**:
   - `boot/qemu/run_surface_test.py` compares native canonical snapshot/step SHA-256
     projections against live-exported `ui/host` `semantic_tree.json`/`keyboard_script.json`
     hashes (all 5 snapshots and 9 steps), plus header projection and frame-transition evidence.
     Backend-specific Rune accessibility JSON and paint-instance counts are excluded from the
     semantic hash, while native paint-instance bounds and glyph presence are checked directly.

## Rejected Alternatives

- **In-place single buffer without fences**: Rejected; producer write and display scanout
  would race/tear. Explicit acquire/release fences and stale-lease checks model the contract.
- **Raw framebuffer/input device access in the UI process**: Rejected; display/input are
  service endpoints, the inspector owns only heap buffers, and the kernel exposes no raw
  device mapping.
- **Synthetic input approval/revocation**: Rejected; synthetic approval and synthetic
  revocation fail closed, while hardware-trusted supervisor revoke changes only the document
  grant.
- **Same-process counter as the only "unrelated" work**: Rejected; the kernel runs a separate
  unprivileged peer task and requires peer progress lines after step 5 revocation plus
  preemption evidence.
- **Pixel-identical host comparison only**: Rejected; host Rune facade layout/runtime is not
  linked into the AuxOS ELF. Semantic fixture comparison covers keys/roles/labels/text/focus/
  actions/protected geometry, while native rendering validates Rune CPU text/paint and frame
  changes across keyboard-script steps.

## Invariant

- A frame is scanned out only while a valid lease holds the matching generation and the
  release completion fence is signaled; buffers cannot be concurrently written.
- Every input event is posted/polled only through the attached endpoint with explicit
  provenance; synthetic approval/revocation never grant release or revoke a grant.
- The protected approval region remains non-focusable, direct-child system-owned, fixed at
  `[0,320,640,80]`, and never overlapped by untrusted instances/semantic nodes.
- Revoked document reads always return `AccessDenied`; the counter remains responsive and the
  unrelated peer continues across the revocation until clean exit.
- Native snapshot and script projections match the pinned host fixture for all 5 checkpoints
  and 9 steps; the static native ELF has no undefined/forbidden host symbols.

## Verification Method

- `./build/verify.py verify-surface --out-dir target/verify-out/SURFACE`:
  - `ui/platform` fmt/clippy/tests printing `SURFACE_DRILL status=pass ...`,
  - live `ui/host` fixture export via the pinned Rune cache/vendor environment,
  - `boot/qemu/run_surface_test.py` builds the surface ELF/kernel, audits symbols, runs two
    cold QEMU boots, validates all semantic snapshot/step hashes, 10 frame/lease/fence records,
    input/display/policy/revoke summaries, peer lines after revoke, and deterministic records,
  - kernel (`--features surface-runtime`) and staged runtime clippy with `-D warnings`.
- Existing `verify-port`, `verify-vm`, `verify-ipc`, `verify-caps`, and BOOT harness checks
  continue with default features unchanged.

## Migration Trigger

Revisit this ADR when:
- `IO`/`COMP` provide real display scanout, keyboard/pointer devices, and protected compositor
  surfaces: replace heap buffers/scripted events with mapped buffer grants and owned IPC
  display/input endpoints while preserving fence, provenance, protected-region, and revocation
  semantics.
- `SURFACE` follow-up adds interactive native Rune event loop or multi-process shared buffers:
  add kernel shared-surface mapping/fence objects and update handoff tests.
- Rune host/AuxOS render backends converge enough for pixel-level golden comparison: add
  optional pixel fixture comparison while retaining semantic projection verification.
