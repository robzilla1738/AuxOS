# AuxOS Release 0 — Rune Target Dependency & Platform Binding Audit

This document audits the reachable dependency graph and linked host symbols of the pinned upstream Rune host fixture (`ui/host`) and enumerates every binding and decoupling requirement for downstream **PORT** (`runtime/auxos`) and **SURFACE** (`ui/platform`).

## 1. Pinned Upstream Rune Revision

| Field | Value |
| --- | --- |
| Upstream repository | `https://github.com/anomalyco/rune` |
| Pinned commit (`rev`) | `4c14c01bdb1f54414f6956e2702d1a62677fbc49` |
| Rust toolchain | `1.99.1` |
| Enabled `rune` features | `a11y-tree`, `cpu-boot`, `embedded-fonts`, `full-runtime`, `headless`, `json`, `png` |
| Disabled host/GPU/shell features | `desktop-shell`, `dbus`, `media`, `metal-backend`, `macos-media`, `macos-standard-menus`, `spellcheck`, `svg`, `x11`, `wayland-csd-frame`, `devtools`, `hot`, `uber-shaders`, `wgsl-compiler` |
| Pin status file | [`PIN_STATUS.json`](PIN_STATUS.json) |
| Machine-readable audit | [`platform_bindings.json`](platform_bindings.json) |

## 2. Empirical Dependency Graph & Symbol Audit

Measured on `aarch64-apple-darwin` via:
- `cargo tree --offline --locked --manifest-path ui/host/Cargo.toml --edges normal`
- `cargo tree --offline --locked --manifest-path ui/host/Cargo.toml -i rune-objc --edges normal`
- `cargo tree --offline --locked --manifest-path ui/host/Cargo.toml -i rune-render --edges normal`
- `nm -u /tmp/auxos-rune-target/debug/export_fixture` (**416 undefined host symbols**)

### External crates.io Dependencies (3 reachable on host)

| External crate | Version | Host role | AuxOS `PORT`/`SURFACE` action |
| --- | --- | --- | --- |
| `bytemuck` | `1.25.2` | Pure `no_std` POD casts for 128-byte `rune_paint::Instance` records | Keep unchanged |
| `libc` | `0.2.191` | POSIX clock, memory, thread, filesystem, and process-telemetry FFI in `rune-core`, `procwatch`, `rune-text`, `rune-transfer`, `rune` | Replace with AuxOS userspace syscalls in `runtime/auxos` (`PORT`) |
| `raw-window-handle` | `0.6.2` | `alloc`-only handle trait pulled by `rune-window` and `rune-gpu` | Remove from AuxOS build by decoupling `rune-window` and `rune-gpu` |

### Critical Transitive Edges Currently Compiled & Linked in `ui/host`

Even with `default-features = false` and pure CPU rasterization at runtime (`CpuPainter::new(1)`), all 7 host/GPU crates ARE currently compiled and linked into the host `export_fixture` binary due to these measured upstream edges in rev `4c14c01b`:

1. **`rune-runtime -> rune-render -> rune-gpu -> {rune-objc, raw-window-handle}`** (plus `rune-staging`): `rune-runtime` unconditionally depends on `rune-render`, which unconditionally pulls in `rune-gpu` and host graphics bindings. `rune-runtime` therefore **cannot** be dropped directly onto AuxOS unmodified without either bypassing it or feature-gating `rune-render`/`rune-gpu`.
2. **`rune-el` / `rune-runtime -> rune-transfer -> rune-objc`**: unconditional clipboard/drag transport edge.
3. **`rune-image` / `rune-text` / `rune-text-fonts` / `rune-text-types -> rune-objc`**: `cfg(target_os = "macos")` CoreText/CoreGraphics/ImageIO bridges. These drop automatically on non-macOS AuxOS targets when paired with `FontConfig::system_fonts(false)` and `FontSmoothing::Windfoil`.
4. **`rune -> rune-window -> {rune-objc, raw-window-handle}`**: host OS windowing event loop in the top-level facade crate.

### Audited Upstream Host-OS Call Sites & Undefined Host Symbols

Inspecting the compiled `export_fixture` binary (`nm -u`, 416 undefined symbols) and upstream crate sources identifies every host OS call site that `PORT` must replace or exclude:

| Source crate / symbol class | Observed call sites / symbols | Required `PORT` action |
| --- | --- | --- |
| Apple AppKit / CF / CG / CT / CV / ObjC (`rune-objc`, `rune-window`, `rune-gpu`, `rune-text`) | `_objc_msgSend`, `_CFRunLoop*`, `_CGDisplay*`, `_CGEventTapCreate`, `_CGSMainConnectionID`, `_CTFont*`, `_CVDisplayLink*` | Exclude on AuxOS: non-macOS target drops `cfg(target_os = "macos")`, and decouple `rune-window`/`rune-render`/`rune-gpu`/`rune-transfer`. |
| `rune-core` filesystem I/O | `std::fs` in `prefs.rs`, `fs.rs`, `handoff.rs`, `time/local.rs` (`_open`, `_stat`, `_readdir`, `_copyfile_*`) | Exclude from Release 0 UI runtime; route durable state through capability-scoped `BLOCK`/`STORE` IPC. |
| `rune-core` & `rune-runtime` threading | `std::thread::spawn` in `rune-core/src/task.rs` and `rune-runtime/src/runtime/commit/layout_diagnostics.rs` (`_pthread_*`) | Omit background worker/diagnostic threads in Release 0 (`CpuPainter::new(1)` runs single-threaded); provide kernel notification/futex sync for `Mutex`/`OnceLock`. |
| `rune-core` clocks | `Instant::now`, `SystemTime::now` in `rune-core/src/time.rs` (`_clock_gettime`) | Feed explicit monotonic kernel nanosecond clock syscall into frame stepping; forbid wall-clock reads in UI layout/paint. |
| `procwatch` process telemetry | `libc` RSS/CPU gauges (`_proc_pidinfo`) | Replace with AuxOS task-accounting counters or inert Release 0 stub. |
| Dynamic loading, env, sockets, mmap | `_dlopen`, `_getenv`, `_socket`, `_mmap` | Replace `_mmap` with `VM` page-mapping allocator; exclude `_dlopen`, `_socket`, and host `_getenv` from Release 0 UI process. |

### First-Party Rune Crates by Porting Layer

1. **Pure portable core (zero OS assumptions — directly reusable in `PORT`)**:
   - `rune-alloc`, `rune-codecs`, `rune-deflate`, `rune-font`, `rune-json`, `rune-justify`, `rune-layout`, `rune-motion`, `rune-paint`, `rune-sha`, `rune-shape`, `rune-svg`, `rune-unicode`, `rune-vector`.
2. **Portable with explicit AuxOS runtime shims (`PORT` supplies target bindings)**:
   - `rune-a11y`, `rune-core`, `rune-cpu-boot`, `rune-image`, `rune-present`, `rune-text`, `rune-text-fonts`, `rune-text-raster`, `rune-text-types`.
3. **Requires upstream decoupling before AuxOS `PORT` compilation**:
   - `rune`, `rune-el`, `rune-runtime`, `rune-runtime-a11y` (due to unconditional `rune-render`/`rune-gpu`/`rune-transfer` edges in rev `4c14c01b`).
4. **Host-only crates (currently linked on host; MUST be excluded from AuxOS Release 0 images)**:
   - `procwatch`, `rune-gpu`, `rune-objc`, `rune-render`, `rune-staging`, `rune-transfer`, `rune-window`.

### Concrete `PORT` Decoupling Strategy (Roadmap §19)

- **Option A (Preferred for Release 0 `PORT` — direct lower-layer composition)**: Build `runtime/auxos` directly over the pure/CPU Rune stack (`rune-layout`, `rune-motion`, `rune-paint`, `rune-font`, `rune-unicode`, `rune-justify`, `rune-text-raster`, `rune-cpu-boot`, `rune-json`, `rune-sha`) with an AuxOS-native single-threaded IPC commit/event loop, avoiding `rune-runtime`, `rune-render`, `rune-gpu`, and `rune-window` altogether.
- **Option B (Feature-gated `rune-runtime` patch)**: Maintain a minimal, §19-documented patch over pinned rev `4c14c01b` gating `rune-render`/`rune-gpu`/`rune-transfer` behind a `gpu` feature on `rune-runtime` and gating host `std::fs`/`std::thread`/`SystemTime` behind host features on `rune-core`, verified against the `ui/host` golden semantic/raster fixtures.

### Source-Level Hygiene Boundary (`ui/host/src/`)

The fixture library (`ui/host/src/{lib,inspector,raster,harness}.rs`) is audited by `tests/contract.rs` to contain **zero** `unsafe` blocks, **zero** `std::fs` calls, **zero** `std::net` calls, **zero** `SystemTime::now()` / `Instant::now()` wall-clock calls, and **zero** host window-loop invocations (`rune::run`). File export lives strictly at the outer CLI boundary (`ui/host/src/bin/export_fixture.rs`).

## 3. Required Bindings for `PORT` (`runtime/auxos`)

No host drawing service is required on AuxOS. `PORT` must supply:

1. **Userspace Rust Target & Allocator (`port.rust_target_and_alloc`)**: x86-64 AuxOS userspace Rust target with `core` + `alloc` and a `#[global_allocator]` backed by kernel `VM` page-mapping syscalls.
2. **Synchronization & Threading (`port.sync_and_futex`)**: Kernel notification/futex-backed `Mutex` and `OnceLock`. Release 0 runs `CpuPainter::new(1)` synchronously on the UI thread, so worker threads are not required for First Light.
3. **Monotonic Clock (`port.monotonic_clock`)**: Kernel monotonic nanosecond clock syscall converted into bounded `dt` steps. No wall-clock (`SystemTime::now`) is consulted during layout, focus, or paint.
4. **IPC Event Loop (`port.event_loop`)**: Single-threaded loop waiting on owned `IPC` endpoints and notifications for keyboard events, supervisor grant-revocation events, and presentation-completion fences.
5. **Bundled/Mapped Text & Font Access (`port.text_and_fonts`)**: Read-only mapped or static-slice bundled Inter font bytes passed into `FontConfig::new().families("Inter", "Inter").bundled_fonts(true).system_fonts(false)` with pure-Rust `FontSmoothing::Windfoil` glyph masks via `attach_text` + `CpuPainter::fill_masks`.
6. **CPU Paint Path (`port.cpu_paint_path`)**: Bounded 128-byte `rune_paint::Instance` stream (`<= 1024` instances, `<= 128` tree nodes) painted by `rune_cpu_boot::CpuPainter` into a BGRA8 target buffer; any `NeedsGpu` modifier fails closed.

## 4. Required Bindings for `SURFACE` (`ui/platform`)

1. **Display Surface Buffer Handoff (`surface.display_buffer_handoff`)**: Separately mapped double-buffered BGRA8 surface owned by the display service (`640 × 400`, stride `width * 4`, top-down row 0) with explicit capability ownership transfer per frame and zero raw framebuffer/MMIO mapping into the unprivileged Grant Inspector process.
2. **Completion Fences (`surface.completion_fences`)**: Explicit acquire fence before CPU rasterization writes a back buffer and release/present fence before display scanout reads it.
3. **Input Service & Provenance (`surface.input_service_and_provenance`)**: Owned IPC keyboard input endpoint translating physical key events (`Tab`, `Return`, modifiers) into `rune::KeyEvent` tagged with `InputProvenance` (`HardwareTrusted` vs `SyntheticScripted`).
4. **Protected Approval Region Contract (`surface.protected_approval_region`)**: Reserved display region `protected-approval-region` at `[0.0, 320.0, 640.0, 80.0]` owned exclusively by the system approval/compositor layer. `validate_layout_boundaries` enforces unique top-level root/protected keys, exact system banner children (no nested focusable/interactive/spoofed nodes), exact bounds, and zero overlap from any untrusted node. Protected approval actions (`ActionId::ApproveRelease`) reject `InputProvenance::SyntheticScripted`.
5. **Declared Action Binding & Grant Revocation (`surface.declared_action_binding`)**: Interactive controls bind strictly to declared task `ActionId`s (`read_document`, `increment_counter`); undeclared action IDs fail with `ActionError::UndeclaredAction`. Revoking the document grant causes `read_document` to return `AccessDenied` while `increment_counter` stays responsive via keyboard navigation.

## 5. Host Scaffolding Removal Plan

Per Roadmap §03 and §19:

- `ui/host/` is a development host fixture and golden semantic/raster comparator; it is **never** linked into AuxOS kernel or userspace release images.
- Gate G0 requires native presentation via `runtime/auxos` (`PORT`) and `ui/platform` (`SURFACE`) compared against the frozen `semantic_tree.json` and `keyboard_script.json` contracts exported by `ui/host/src/bin/export_fixture.rs`.
