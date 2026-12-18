# ADR-0036: Rune Presentation Backend — Fences, Device Loss, CPU Fallback, Protected Surface, and Render Tolerance

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `RENDER` (Release 3)
- **Owners**: Graphics & Presentation

## Problem

RENDER requires explicit acquire/render-complete/release fences, staged device-loss
handling with CPU fallback and renderer restart preserving the protected surface and user
edits, plus semantic/text/image tolerance comparison against CPU rendering. Physical GPU
acceleration and scanout are not qualified in this environment, so the presentation protocol
and fallback/recovery state machine must be verified on a software-simulated accelerated
fixture while clearly reporting physical acceleration as blocked.

## Decision

1. **Deterministic Rune frame and protected surface (`ui/graphics`)**:
   - The fixed `640x400` BGRA8 frame is built from `auxos-surface-platform`'s
     `InspectorState` snapshot plus durable `EditStore` fields (`InspectorNote`,
     `DocumentSnippet`, bounded to 64 bytes). Semantic output includes the canonical platform
     snapshot projection.
   - `ProtectedSurface` is immutable, system-owned at the canonical `[0, 320, 640, 80]`
     approval band; untrusted paint is clipped away from the band, the canonical protected
     surface paints last, `RuneFrame::validate` rejects untrusted overlap or tampered
     protected nodes, and `RunePresenter` verifies every presented frame's protected bytes
     against the canonical reference (`ProtectedSurfaceDamaged` on mismatch).
   - `Renderer` compares/presents through a strict fence-ordered transaction
     (`Acquire` seq 1 -> `RenderComplete` seq 2 -> `Release` seq 3) per epoch. Submitting
     before acquire, preparing before render-complete, or commit/scanout before release fail
     `FenceNotSignaled`; `reset()` increments the epoch and stales old fences/transactions.
2. **Staged device loss, CPU fallback, and restart**:
   - `SimulatedAcceleratedBackend` is the software-simulated accelerated fixture; it supports
     deferred fences, epoch reset, and injectable device loss at acquire, render-complete,
     release, or scanout-commit points. Loss discards staged work and returns `DeviceLost`
     without copying a partial frame to the front buffer.
   - `Renderer` latches `CpuFallback` on `DeviceLost`, records loss reason/counts, and renders
     the same frame through the deterministic `CpuFallbackBackend` with ordered fences; it
     does not silently return to the accelerated path. `restart()` restarts in a fresh device
     epoch.
   - `RunePresenter::restart_renderer()` resets only the accelerated device (new epoch, clean
     queue), clears fallback, and leaves front buffer, protected band, inspector state, and
     durable user edits untouched; subsequent frames resume on the simulated accelerated
     backend while retaining edits and canonical protected pixels.
3. **Tolerance comparison**:
   - `compare_rendering` requires exact semantic output (including platform projection) and
     exact canonical protected band, plus text-run label/origin/coverage matching within
     policy and bounded text/image channel deltas and mismatch permille/coverage deltas.
     Defaults allow text channel delta 2, mismatch 10 permille, coverage delta 20 permille,
     image channel delta 4, mismatch 20 permille; boundary tests accept permitted
     perturbations and reject channel/coverage/semantic/protected/frame corruption.
4. **Explicit physical acceleration blocker**:
   - No qualified physical GPU hardware, native GPU driver, DMA/IOMMU display path, or
     scanout device exists; `GPU` is not qualified. `PHYSICAL_ACCELERATION_STATUS = "blocked"`
     and every backend reports `physical_acceleration() == false`. Reusing the software
     rasterizer inside the simulated accelerated fixture validates protocol/state-
     machine/recovery/tolerance contracts only, not hardware acceleration, performance,
     power, or GPU driver behavior. Reports label
     `status=pass_software_fallback ... physical_acceleration=blocked
     blocker=no_qualified_gpu_driver_or_hardware`; physical RENDER qualification remains
     blocked.

## Rejected Alternatives

- **Implicit synchronization or reordered fences**: Rejected; strict per-epoch monotonic
  fence sequence and transaction ticket binding reject use before fence signaling and stale
  epochs.
- **Copying partial frames on device loss or silently continuing on the accelerated path**:
  Rejected; staged work is discarded, `DeviceLost` is surfaced, CPU fallback is latched, and
  fallback/restart never corrupts the front buffer or protected band.
- **Re-rendering the protected band from untrusted content**: Rejected; untrusted paint is
  clipped, the canonical protected surface is painted last, and every frame is byte-verified.
- **Losing user edits or protected pixels on recovery/restart**: Rejected; edits live in the
  session store outside renderer backends and survive loss/fallback/restart.
- **Claiming hardware acceleration or GPU qualification from the software fixture**:
  Rejected; acceleration is always reported blocked/false until a qualified native driver
  and physical evidence exist.

## Invariant

- Every frame issues acquire, render-complete, and release fences in monotonic order within
  the current epoch; fence/transaction misuse and stale epochs fail before side effects.
- Device loss at any stage leaves no partial frame in the front buffer; CPU fallback renders
  the same frame with ordered fences and latches until explicit restart; restart preserves
  front buffer, protected band, inspector state, and edits.
- Presented protected bytes equal the canonical reference; user edits stay bounded and
  preserved; CPU/simulated accelerated comparisons require exact semantic/protected output
  and enforce declared channel/coverage/mismatch tolerances.

## Verification Method

- `cargo +stable fmt -p auxos-graphics --check`,
  `cargo +stable clippy -p auxos-graphics --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-graphics --offline --locked -- --nocapture` exercise
  fence ordering/stale epoch, all four device-loss points, CPU fallback/restart preservation,
  protected overlap/tamper rejection, edit bounds, and tolerance boundaries, printing
  `RENDER_DRILL status=pass_software_fallback backend=software_simulated_accelerated_fixture fences=ordered/3 device_loss=fallback_ok loss_points=4 cpu_recovery=used renderer_restart=preserved protected_surface=canonical protected_checks=exact user_edits=preserved semantic_parity=1 text_tolerance=pass image_tolerance=pass physical_acceleration=blocked blocker=no_qualified_gpu_driver_or_hardware`.
- `./build/verify.py verify-render --out-dir target/verify-out/RENDER` runs the pin-gated
  RENDER verification suite (integration wiring in the root verifier).
- Physical acceleration/RENDER qualification remains blocked and unverified.

## Migration Trigger

When a qualified native GPU driver provides bounded command queues, real
acquire/render/release fences, reset/device-loss reporting, and transfer/queue accounting
(`GPU`), and display buffers map through DMA/IOMMU grants and real scanout handoff: implement
a native `PresentationBackend` over those queues/fences, replace `SimulatedAcceleratedBackend`,
and remove its software-simulation raster reuse/fault injection while retaining the
`PresentationBackend` trait, fence state machine, fallback/restart tests, protected-surface
verification, edit persistence, and tolerance comparator. Only then run physical RENDER
qualification on named GPU hardware and remove the blocked status.
