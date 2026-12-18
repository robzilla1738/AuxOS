# AuxOS Release 3 — Rune Presentation Backend, Fences and CPU Recovery (`ui/graphics`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` deterministic Rune presentation
pipeline implementing task **RENDER**: explicit acquire/render-complete/release fences, staged
device-loss handling, CPU fallback/recovery, protected-surface preservation, durable user edits,
and semantic/text/image tolerance comparison against CPU rendering.

## Software Scope and Physical Acceleration Blocker

**Physical accelerated GPU qualification is BLOCKED.** This workspace has no qualified physical
GPU hardware, native GPU driver, DMA/IOMMU display path or scanout device (`GPU` is not
qualified), so `PHYSICAL_ACCELERATION_STATUS = "blocked"` and every backend honestly reports
`physical_acceleration() == false`.

The accelerated path is a **software-simulated accelerated device fixture**
(`software_simulated_accelerated_fixture`). It is a real deterministic backend trait/state
machine over the bounded Rune frame: asynchronous acquire/render-complete/release fences staged
through an epoch-scoped queue, explicit waiting/advancing, staged scanout, reset and injectable
device loss at fence or commit points. It reuses the deterministic software rasterizer for pixel
production because no hardware GPU exists; this validates protocol, state-machine, recovery and
tolerance contracts only. It is **not** a hardware acceleration, performance, power or GPU driver
proof, and a simulator is insufficient for task `GPU` or physical `RENDER` qualification.

`cpu_reference_renderer` is the deterministic CPU rasterizer used as both the recovery path and
the reference for semantic, text and image tolerance comparison.

## API and Modules

- `src/lib.rs` — viewport constants matching the `640x400` BGRA8 Rune display surface, honest
  `PHYSICAL_ACCELERATION_STATUS`/blocker metadata, public re-exports.
- `src/error.rs` — `DeviceLossReason` (`QueueReset`, `FenceTimeout`, `DeviceHang`,
  `HardwareRemoved`, `SimulationInjected`) and `GraphicsError`.
- `src/scene.rs` — bounded `RuneFrame` built from `auxos-surface-platform`'s `InspectorState`
  semantic snapshot plus durable `EditStore` (`InspectorNote`, `DocumentSnippet`); semantic
  output includes the canonical platform snapshot projection.
- `src/protected.rs` — immutable system-owned `ProtectedSurface` at the canonical
  `[0, 320, 640, 80]` approval band, with semantic validation and canonical title/detail banner.
- `src/raster.rs` — deterministic BGRA8 `FrameBuffer`/`RenderArtifact`, compact 3x5 text font,
  image badge pattern, text/image layer masks, `TextRun` metadata and protected-band clipping.
- `src/backend.rs` — `PresentationBackend` trait and explicit fence transactions
  (`acquire` -> `render_complete` -> `release`), `SimulatedAcceleratedBackend` (deferred fences,
  epoch reset, fault injection) and `CpuFallbackBackend` (synchronous fences).
- `src/renderer.rs` — `Renderer` state machine driving a strict fence-ordered transaction,
  latching `CpuFallback` on `DeviceLost`, presenting the same frame via CPU recovery, and
  explicit `restart()` in a fresh device epoch. `present_frame_with_backend` exposes the strict
  driver loop.
- `src/presenter.rs` — `RunePresenter` session owning durable inspector state, `EditStore`, the
  canonical `ProtectedSurface`, front scanout buffer and renderer. Every presented frame verifies
  the protected band byte-for-byte before success.
- `src/compare.rs` — `TolerancePolicy` and `compare_rendering` reporting exact semantic and
  protected-surface checks plus text/image channel, coverage and mismatch-permille tolerances.
- `tests/render_contract.rs` — fence ordering/stale-epoch rejection, all four device-loss points,
  CPU fallback/restart preservation, untrusted overlap clipping, edit bounds and tolerance
  boundary tests.

## Invariants

- **Explicit fence ordering**: every frame issues `Acquire` (seq 1), `RenderComplete` (seq 2),
  `Release` (seq 3) fences in monotonic sequence within the current epoch. Submit before acquire
  is signaled, prepare before render completion is signaled, and commit/scanout before release is
  signaled all fail with `FenceNotSignaled`. `reset()` increments the epoch and stales old fences
  (`StaleFence`) and transactions (`StaleFrameTarget`). Transactions are ticket-bound to one frame.
- **Staged device loss**: `SimulatedAcceleratedBackend` can lose the device at acquire,
  render-complete, release or scanout-commit. Loss discards staged work and returns
  `DeviceLost`; no partial frame is copied to the front buffer. `Renderer` latches CPU fallback,
  renders the same frame through the CPU reference backend with ordered fences, records loss
  counts/reason, and does not silently return to the accelerated path.
- **Renderer restart preservation**: `RunePresenter::restart_renderer()` resets only the
  accelerated device (new epoch, clean queue), clears fallback mode, and leaves the front buffer,
  protected band, inspector state and user edits untouched; subsequent frames use the simulated
  accelerated backend again while retaining rendered edits and canonical protected pixels.
- **Protected surface never damaged**: untrusted paint operations are clipped away from the
  system protected band and the canonical protected surface is painted last. `RuneFrame::validate`
  rejects untrusted semantic nodes overlapping the band (including non-finite or non-positive
  rectangles) and tampered, duplicated, out-of-band, or missing protected region/title/detail
  nodes.
  `RunePresenter` verifies every presented frame's protected bytes against the canonical reference
  rendering (`ProtectedSurfaceDamaged` on mismatch).
- **Durable user edits**: `EditField::InspectorNote` and `EditField::DocumentSnippet` live in the
  session `EditStore` outside the renderer backend, are bounded to 64 bytes, render as semantic
  nodes and text runs, and survive device loss, CPU fallback and renderer restart.
- **CPU parity and tolerances**: CPU and simulated accelerated artifacts must have compatible
  frames with every pixel outside the declared text/image layers and protected band matching
  exactly, exact semantic output (including the platform snapshot projection), exact canonical
  protected band, text runs matching labels/origins/coverage within policy, and bounded text/image
  channel deltas and mismatch fractions. The default policy permits text channel delta 2 and
  mismatch 10 permille / coverage delta 20 permille / origin delta 1 px, image channel delta 4 and
  mismatch 20 permille; boundary tests verify accepted perturbations and reject channel, coverage,
  semantic, protected, uncovered-pixel and frame-identity corruption.
- **No unsafe, no external crates, no production panic paths**: only `core`/`alloc` and the
  internal `auxos-surface-platform` contract crate are used; production code has no
  `unwrap`/`expect`/`panic` and all public types implement `Debug`.

## Verification

`ui/graphics` is added as a workspace member by repository integration; this task commit contains
only files under `ui/graphics/`. While the workspace membership is present:

```sh
cargo +stable clippy -p auxos-graphics --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-graphics --offline --locked -- --nocapture
```

Prints:

```
RENDER_DRILL status=pass_software_fallback backend=software_simulated_accelerated_fixture fences=ordered/3 device_loss=fallback_ok loss_points=4 cpu_recovery=used renderer_restart=preserved protected_surface=canonical protected_checks=exact user_edits=preserved semantic_parity=1 text_tolerance=pass image_tolerance=pass physical_acceleration=blocked blocker=no_qualified_gpu_driver_or_hardware
```

## Temporary Scaffolding / Removal Plan

The simulated accelerated backend, its fault-injection points, the duplicate software raster path
inside it and the `software_simulated_accelerated_fixture` label are temporary scaffolding until
physical acceleration is qualified. Removal requires:

1. A qualified native GPU driver with bounded command queues, real acquire/render/release fences,
   reset/device-loss reporting, transfer/queue charging and exclusive-device marking (`GPU`).
2. Mapped display buffers through DMA/IOMMU grants and real scanout handoff in place of the
   heap-backed `FrameBuffer` copy.
3. A native `PresentationBackend` implementation over those driver queues and fences, replacing
   `SimulatedAcceleratedBackend`; delete its software-simulation raster reuse and fixture fault
   injection, retaining the `PresentationBackend` trait, fence state machine, fallback/restart
   tests, protected-surface verification, edit persistence and tolerance comparator.
4. Physical hardware qualification evidence on named GPU hardware for `RENDER` acceptance
   (semantic output, text/image tolerances against CPU rendering, renderer restart preserving the
   protected surface and user edits). Until then `PHYSICAL_ACCELERATION_STATUS` must remain
   `"blocked"` and physical GPU qualification must not be recorded as passed from these fixtures.
