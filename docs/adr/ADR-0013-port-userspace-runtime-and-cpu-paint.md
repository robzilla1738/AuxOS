# ADR-0013: PORT Userspace Runtime, Allocator, Clock, Text, and Rune CPU Paint Path

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `PORT` (Release 0)
- **Owners**: Runtime & UI Architecture

## Problem

AuxOS must execute a native Rune text scene inside an unprivileged Ring-3 process from a cold
boot without a host operating system, host libc, host filesystem, system font service, GPU, or
host drawing service. The process needs a userspace Rust target with `core` + `alloc`, a
heap backed by kernel VM page mappings, synchronization suitable for the single-threaded Release 0
UI, a monotonic kernel clock, bundled read-only font bytes, and Rune's 128-byte
`rune_paint::Instance` / `rune_cpu_boot::CpuPainter` path writing premultiplied BGRA8 pixels into
a caller-owned buffer while rejecting any `NeedsGpu` modifier.

The root AuxOS workspace is pinned to zero external crates (`external_crates_allowed = 0`), so
Rune cannot simply be added as a root dependency. Upstream `rune-runtime`/`rune` also link
unconditional host/GPU/windowing edges (`rune-render -> rune-gpu -> {rune-objc, raw-window-handle}`)
and host clock/filesystem/thread POSIX call sites that are invalid on AuxOS.

## Decision

1. **Isolated staged lower-layer composition (`runtime/auxos/tools/build_port.py`)**:
   - The root workspace remains dependency-free. `build_port.py` copies a pinned subset of Rune
     crates from rev `4c14c01bdb1f54414f6956e2702d1a62677fbc49` plus pinned `bytemuck` 1.25.2 into
     an isolated `/tmp`-style staged workspace, checks per-tree SHA-256 digests before copying,
     and builds offline with nightly `-Z build-std=core,alloc`.
   - Source resolution checks an explicit `--rune-source`, then `AUXOS_VENDOR_DIR` (direct checkout,
     `rune/`, `rune/<rev>`, or `rune-<rev>` layouts), then the pinned offline cargo git cache; the
     selected Rune tree digest is fixed to
     `4217aaaa410bca2d776e1353005f956b71b27c7e216f16dc7430a67ff436a0cb`. `bytemuck` is resolved
     from `AUXOS_VENDOR_DIR` or the offline registry cache with its own fixed tree digest.
   - The runtime composes lower CPU/text crates directly: `rune-text` (`text-full`,
     `embedded-sans`), `rune-text-fonts`/`rune-text-raster`/`rune-text-types`, `rune-paint`,
     `rune-cpu-boot`, `rune-image` (`runtime`), `rune-core`, `rune-shape`, `rune-font`,
     `rune-unicode`, `rune-justify`, `rune-deflate`, `rune-motion`, `rune-sha`, `rune-json`,
     `rune-vector`, and a vendored pin of Rune's deterministic `rune-libm`. It does **not** depend
     on `rune`, `rune-runtime`, `rune-render`, `rune-gpu`, `rune-window`, `rune-staging`,
     `rune-objc`, `rune-transfer`, or host `procwatch`.

2. **Userspace target and `std`-shaped ABI (`runtime/auxos/std-shim`, `x86_64-auxos-user`)**:
   - `x86_64-auxos-user` is an `x86_64-unknown-none`-based static hard-float ELF64 target with
     SSE2 enabled, no host OS, no red zone, abort panics, and a linker script (`user.ld`) placing
     `PT_LOAD` segments page-aligned at `0x4000_0000` (`R-X` text, `R--` rodata, `RW-` data/BSS).
   - `auxos-user-std` (`[lib] name = "std"`) supplies only the `std` surface the selected Rune
     crates call, routed through `int 0x80` syscalls and single-threaded primitives. No host libc
     or dynamic loader is linked; the final ELF has zero undefined symbols and no
     `PT_INTERP`/`PT_DYNAMIC` segments. Unwanted host capabilities are explicit inert surfaces:
     `std::fs` returns `NotFound`/`Unsupported`, `std::net` cannot bind/connect, `std::env` is
     empty, `std::process::Command` cannot spawn, and `std::thread::spawn` runs inline or
     fails cleanly (no worker threads are created by `CpuPainter::new(1)`).
   - Upstream lower crates are patched in staging to `#![no_std]`, inject the shim `std`,
     import prelude/float traits, use a `no_std` target-none platform stub for system-font
     discovery, and run deterministic float math through `rune-libm`.

3. **Allocator backed by kernel VM mappings (`std::alloc::System`, `SYS_MAP_ANON = 7`)**:
   - The kernel adds `SYS_MAP_ANON` for the dedicated PORT task kind, mapping zeroed writable
     4 KiB user pages from a bounded per-process heap window (`0x5000_0000..`) and returning
     negative errors for zero/oversized requests or frame exhaustion.
   - `runtime/auxos/std-shim/src/heap.rs` implements a first-fit free-list global allocator over
     mapped chunks with 16-byte headers, alignment handling, OOM null return, and stats counters;
     no host `mmap`/`malloc` is reachable. The QEMU scene exercises allocation/free, a rejected
     zero-page mapping, and fresh mapped-page recovery before building Rune's fonts/atlas.

4. **Single-threaded synchronization (`port.sync_and_futex` Release 0 scope)**:
   - `std::sync` provides atomic spin-based `Mutex`, `RwLock`, `Once`, `OnceLock`, `LazyLock`,
     `Condvar`, `Arc`/`Weak`, mpsc channels, and atomics with poison tracking and reentrant
     try-lock failure. `procwatch` is replaced by an inert AuxOS task-accounting bridge
     (`runtime/auxos/procwatch`) that reports gauges disabled and owns no POSIX telemetry.
   - Release 0 `CpuPainter::new(1)` and text shaping run synchronously on the single UI thread, so
     no worker threads or futex waits are required. The scene's sync self-test covers mutex
     value/guard release, failed reentrant `try_lock`, poisoned-path recovery API, `OnceLock`
     first-wins/second-set rejection, `RwLock`, and atomics.

5. **Monotonic clock (`SYS_CLOCK_NS = 6`)**:
   - The kernel derives monotonic nanoseconds from the periodic LAPIC timer
     (`ticks * 1_000_000`). `std::time::Instant` reads `SYS_CLOCK_NS`; `SystemTime` exposes the
     monotonic epoch only as a compile-time compatibility surface and is not consulted by layout,
     focus, or paint. The runtime records frame `dt = 16 ms` deterministically and never logs raw
     wall-clock values. Host `clock_gettime` and wall-clock symbols are absent from the ELF.

6. **Bundled Inter text and Windfoil rasterization (`port.text_and_fonts`)**:
   - The runtime builds an isolated `TextSystem::with_config(FontConfig::new()
     .families("Inter", "Inter").bundled_fonts(true).system_fonts(false))`, sets
     `FontSmoothing::Windfoil`, calls `rune_cpu_boot::attach_text(&mut text.atlas)`, lays out
     title/body text with `rune_core::tok::TextStyle`, emits glyph quads with
     `glyphs_for_layout`, and fills queued Windfoil masks with `CpuPainter::fill_masks` before
     painting. Font bytes come only from the compiled-in DEFLATE payloads in
     `rune-text-fonts`; no system font discovery or file I/O occurs on `target_os = "none"`.

7. **Rune CPU paint path and fail-closed GPU rejection (`port.cpu_paint_path`)**:
   - The runtime emits a bounded instance stream (`<= 1024`; actual 60 instances/58 glyph quads
     for the pinned scene) into `rune_cpu_boot::Scene` (`.lcd(false).srgb_blend(true)
     .font_smoothing(Windfoil)`) and paints a `640x400`, scale `1.0`, premultiplied BGRA8 target
     with `CpuPainter::new(1)` and `Target::new`. The scene's untrusted content stays above the
     reserved protected approval region `[0, 320, 640, 80]`, which the harness verifies remains
     clear (`protected_region_clear=1`, exactly 204,800 changed pixels).
   - The frame is hashed with `rune_sha::sha256` and emitted as deterministic serial evidence.
     A second scene carrying a blurred layer (`LayerSpec { blur: 4.0 }`) must fail both
     `Scene::needs_gpu()` and `CpuPainter::paint()` with `LayerBlur`; the runtime then reproduces
     the valid frame byte-for-byte to prove recovery. No host drawing service, window system, or
     GPU backend is linked.

8. **Kernel PORT ELF loader and execution (`boot/kernel/src/port_user.rs`, `features = ["port-runtime"]`)**:
   - The runtime ELF is embedded into an opt-in kernel build via
     `include_bytes!(env!("AUXOS_PORT_USER_ELF"))`. The loader validates ELF64 x86-64 `ET_EXEC`
     headers and `PT_LOAD` ranges, rejects writable+executable segments, requires page-aligned
     in-range segments, rejects overlapping mappings, copies file bytes into freshly allocated
     zeroed frames, maps `R-X`/`R--`/`RW-` with `USER_READ`/`USER_EXECUTE`/`USER_DATA`, and
     requires the entry point to fall inside an executable segment.
   - A new unprivileged task kind (`PORT_KIND`) receives a 2 MiB (`512` page) stack at
     `0x7F00_0000..0x7F20_0000`, no spawn right, and an anonymous heap window. It runs after the
     existing VM supervisor/reclaim sequence, logs `AUXOS_PORT_*` records through `SYS_LOG`, and
     exits with status 0. The kernel then verifies task reclamation, zero reclaim errors, no
     frame leak relative to the post-VM baseline, and zeroed frame reuse, emitting
     `AUXOS_PORT_KERNEL status=pass ... frame_leak=0`. Default kernel builds do not include the
     feature, embedded ELF, or task; existing BOOT/VM behavior and serial records stay unchanged.

## Rejected Alternatives

- **Link the `rune` / `rune-runtime` facade or patch `rune-render`/`rune-gpu` behind features**:
  Rejected for Release 0 because it drags unconditional host/GPU/windowing/transfer edges and
  needs upstream patch maintenance; direct lower-layer composition over the CPU/text crates is
  smaller, auditable, and contains no host drawing service.
- **Build a full `std` sysroot for AuxOS**: Rejected because the pinned nightly has no AuxOS host
  target support in `library/std`; a focused `std`-shaped shim over real AuxOS syscalls lets the
  lower Rune crates compile unchanged apart from mechanical `no_std` imports and explicit
  unsupported-capability failures.
- **Use host system fonts, filesystem assets, or environment discovery**: Rejected; all font
  bytes are bundled in the userspace ELF and system-font discovery is disabled both by
  `FontConfig::system_fonts(false)` and by a target-none platform stub.
- **Rely on host libc `mmap`, `clock_gettime`, `pthread_*`, or `procwatch`**: Rejected. The
  allocator uses `SYS_MAP_ANON`, clocks use `SYS_CLOCK_NS`, synchronization is single-threaded
  ownership-safe primitives, and process accounting is an inert bridge; the resulting ELF has no
  undefined symbols and no dynamic dependencies.
- **Spawn multiple paint workers**: Rejected for Release 0; `CpuPainter::new(1)` meets the fixture
  contract (`cpu_painter_threads = 1`) and avoids mandatory threads. Multi-threaded painting can
  migrate to kernel futex/notification waits later.
- **Run the PORT process as a privileged kernel thread or before VM reclamation**: Rejected; it
  executes in Ring 3 in its own address space after the VM supervisor passes and its frames are
  independently reclaimed/leak-checked.

## Invariant

- The root workspace and `boot` workspace stay zero-external-crate with unchanged lockfiles; Rune
  and `bytemuck` staging is isolated, offline, and pinned by source-tree SHA-256 plus git revision.
- The PORT ELF is a static `ET_EXEC` at `0x40000000`, contains no `PT_INTERP`/`PT_DYNAMIC`, has
  zero undefined symbols, no writable+executable segment, and no forbidden host drawing-service
  symbols (`rune_gpu`, `rune_render`, `rune_runtime`, `rune_window`, `rune_objc`, `CFRunLoop`,
  `CTFont`, `objc_msgSend`, `pthread`, `clock_gettime`, `proc_pidinfo`, etc.).
- The PORT process runs unprivileged with no spawn authority; its allocator only maps zeroed
  pages through `SYS_MAP_ANON`; its monotonic clock only reads `SYS_CLOCK_NS`; its text system uses
  only bundled Inter bytes with `system_fonts(false)` and `Windfoil`; its paint path only uses
  the 128-byte `rune_paint::Instance` ABI and `CpuPainter` writing premultiplied BGRA8.
- Any `NeedsGpu` modifier fails closed with an error and does not publish a frame; the protected
  approval region `[0, 320, 640, 80]` remains untouched by the untrusted scene.
- Frame output is byte-deterministic across cold boots; frame accounting returns to the baseline
  with zero leaks and zero reclaim errors; existing `AUXOS_VM_*` records are unchanged.

## Verification Method

- `./build/verify.py verify-port --out-dir target/verify-out/PORT` runs the pin gate, `cargo fmt`
  checks for boot/kernel-memory/runtime sources, `auxos-kernel-memory` clippy/tests, boot kernel
  clippy (default and `port-runtime` features), runtime clippy (`--no-deps -D warnings` on
  `auxos-port-runtime`, `auxos-user-std`, `procwatch`), and the QEMU PORT harness.
- `python3 -B -O boot/qemu/run_port_test.py --target-dir /tmp/auxos-port-target --report ...`:
  builds the pinned Rune ELF via `runtime/auxos/tools/build_port.py`, audits the ELF symbol table
  (defined symbol list grouped by linked crate, zero undefined, zero forbidden host symbols),
  builds the production UEFI loader and `--features port-runtime` kernel offline `--locked`, then
  runs two cold QEMU UEFI boots. Evidence includes `AUXOS_PORT_ALLOC`, `AUXOS_PORT_SYNC`,
  `AUXOS_PORT_JSON`, `AUXOS_PORT_TEXT`, `AUXOS_PORT_CLOCK`, `AUXOS_PORT_FRAME`
  (`sha256=59131889...`, `protected_region_clear=1`), `AUXOS_PORT_GPU_REJECT` (LayerBlur +
  recovery), `AUXOS_PORT_RUNTIME status=pass ... host_drawing_service=0`, and
  `AUXOS_PORT_KERNEL status=pass ... frame_leak=0`; both boots must produce identical `AUXOS_*`
  output and the existing ten `AUXOS_VM_*` records.
- Default regression suites `boot/qemu/run_vm_test.py`, `build/verify.py verify-vm`, and the BOOT
  harness continue to pass with `port-runtime` disabled.

## Migration Trigger

Revisit this ADR when:
- `IPC`/`CAPS` provide bounded endpoints and notification/futex waits: replace spin-based
  single-threaded sync with futex/notification-backed primitives and add the PORT IPC event loop
  (keyboard, supervisor revocation, presentation completion fences) from `SURFACE`.
- `SURFACE` owns the display buffer/fences and input provenance: move the `CpuPainter` target
  from local heap bytes to the separately mapped double-buffered BGRA8 surface while preserving
  the protected approval region and `NeedsGpu` fail-closed check.
- `BLOCK`/`STORE`/`SERV` provide capability-scoped mapped font/asset access: replace embedded
  font payloads and the inert `std::fs` surface with read-only mapped or bundled service handles.
- Multi-threaded `CpuPainter` becomes necessary: add a kernel thread/futex API and worker pool
  accounting while keeping `CpuPainter::new(1)` deterministic as the Release 0 fallback.
- A self-hosted Rust `std`/sysroot or upstream Rune minimal CPU distribution exists: reassess
  whether the shim/staging patch set can be replaced by upstream-supported `no_std` features.
