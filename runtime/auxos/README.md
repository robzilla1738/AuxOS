# AuxOS PORT — Native Userspace Runtime and Rune CPU Text Scene

`runtime/auxos` implements the Release 0 **PORT** work unit: a freestanding `x86_64-auxos-user`
Rust target, VM-backed allocator, single-threaded synchronization, monotonic clock access,
bundled Inter text/vendor-free font access, and the Rune CPU paint path (`rune-paint` 128-byte
`Instance` ABI + `rune-cpu-boot::CpuPainter`) running as an unprivileged Ring-3 task from a cold
AuxOS QEMU boot. No host drawing service, windowing system, GPU backend, host font service, libc,
or filesystem is required. See
[`docs/adr/ADR-0013-port-userspace-runtime-and-cpu-paint.md`](../../docs/adr/ADR-0013-port-userspace-runtime-and-cpu-paint.md).

## Layout

| Path | Role |
| --- | --- |
| `src/main.rs` | Native PORT runtime entry (`_start` / `auxos_port_main`): allocator/sync/JSON/clock/text/paint/recovery self-tests and deterministic 640x400 BGRA8 scene. |
| `src/surface_inspector.rs` | Native SURFACE grant inspector entry (`_start` / `auxos_surface_main`): display buffer handoff/fences, scoped input script, Rune CPU grant inspector frames, protected-region validation, and host-semantic projection hashes. |
| `x86_64-auxos-user.json` | Custom static hard-float x86-64 target specification (`os = "none"`, SSE2, abort panics). |
| `user.ld` | Userspace ELF64 linker layout at `0x4000_0000` with page-aligned `R-X` text, `R--` rodata, and `RW-` data/BSS. |
| `std-shim/` (`auxos-user-std`, lib name `std`) | Minimal `no_std` `std` compatibility surface backed by AuxOS `int 0x80` syscalls; heap, `Arc`/`Mutex`/`OnceLock`, monotonic clock, inert fs/net/process/host APIs. |
| `procwatch/` | Inert task-accounting bridge replacing host POSIX `procwatch` RSS/CPU gauges. |
| `vendor/rune-libm/` | Pinned MIT copy of Rune's deterministic `no_std` IEEE-754 math library (source identical to pinned Rune rev; includes LICENSE). |
| `tools/build_port.py` | Stages pinned Rune lower-layer crates + `bytemuck` into an isolated workspace, verifies source-tree SHA-256 pins, patches `no_std` imports, and builds the userspace ELF offline. |

## Build and Verification

The root AuxOS workspace stays zero-external-crate. The staged workspace is built only by the
PORT tooling:

```sh
# Build the unprivileged PORT userspace ELF (offline, pinned Rune rev 4c14c01b...).
python3 -B runtime/auxos/tools/build_port.py \
  --output /tmp/auxos-port-target/auxos-port-runtime \
  --work-dir /tmp/auxos-port-target/stage \
  --target-dir /tmp/auxos-port-target/stage-target \
  --report /tmp/auxos-port-target/port-build-report.json

# Build the interactive VM preview desktop ELF (unprivileged Ring-3 Rune UI).
python3 -B runtime/auxos/tools/build_port.py \
  --bin auxos-vm-desktop \
  --output /tmp/auxos-port-target/auxos-vm-desktop \
  --work-dir /tmp/auxos-port-target/stage \
  --target-dir /tmp/auxos-port-target/stage-target \
  --report /tmp/auxos-port-target/vm-desktop-build-report.json

# Full cold-QEMU PORT verification (builds ELF + port-enabled kernel, audits symbols, 2 cold boots).
python3 -B -O boot/qemu/run_port_test.py \
  --target-dir /tmp/auxos-port-target \
  --report /tmp/auxos-port-target/port-report.json

# Pin-gated single entry point (also runs fmt/clippy/tests for boot, kernel/memory, and runtime).
./build/verify.py verify-port --out-dir target/verify-out/PORT
```

Then inspect `port-report.json` for the complete linked runtime symbol list
(`symbol_audit.linked_runtime_symbols`), per-crate symbol counts, static-binary flags, zero
undefined symbols, forbidden-symbol scan, both cold-boot `AUXOS_PORT_*` record sets, deterministic
frame SHA-256, and the preserved `AUXOS_VM_*` lines.

### Offline provenance and `AUXOS_VENDOR_DIR`

`build_port.py` verifies the pinned Rune revision
`4c14c01bdb1f54414f6956e2702d1a62677fbc49` with a deterministic source-tree SHA-256
(`4217aaaa410bca2d776e1353005f956b71b27c7e216f16dc7430a67ff436a0cb`) and pinned `bytemuck`
1.25.2 tree SHA-256 before copying anything. It resolves Rune from `--rune-source`, then
`AUXOS_VENDOR_DIR` (containing a Rune checkout/archive at the directory itself, `rune/`,
`rune/<rev>`, or `rune-<rev>`), then the offline cargo git cache pinned by `CARGO_HOME`/`~/.cargo`.
`bytemuck` is resolved from `--bytemuck-source`, `AUXOS_VENDOR_DIR`, or the offline cargo registry
cache. If a tree is missing or its digest differs, the build fails closed with no network access.

The staging script mechanically patches the selected pinned Rune crates (and only those copies)
to compile against the AuxOS shim: `#![no_std]`, `extern crate alloc/std` with macros,
prelude/float imports including inline modules, a target-none system-font platform stub, and the
`f32::sqrt` ambiguity fix in `rune-text-raster`. Root and boot lockfiles are untouched.

## Syscalls and Kernel Integration

The runtime issues four AuxOS `int 0x80` syscalls: `SYS_LOG(1)` for bounded lines,
`SYS_EXIT(4)` for status, `SYS_CLOCK_NS(6)` for monotonic nanoseconds derived from the timer, and
`SYS_MAP_ANON(7)` for zeroed anonymous user pages (only for the dedicated PORT task).

With boot feature `port-runtime` and `AUXOS_PORT_USER_ELF` pointing at the built ELF, the kernel:

1. validates ELF64 x86-64 `ET_EXEC` headers and page-aligned `PT_LOAD` segments, rejecting
   `W+X`, out-of-range, overlapping, or non-executable-entry images;
2. copies each segment into fresh zeroed frames and maps `R-X` text, `R--` rodata, and `RW-`
   data/BSS (`USER_READ`/`USER_EXECUTE`/`USER_DATA`);
3. runs the image as a new unprivileged task (`pid=4`, no spawn right) with a 512-page stack and
   an anonymous heap window after the existing VM supervisor finalization;
4. streams `AUXOS_PORT_*` records over COM1, then checks task exit status 0, zero reclaim errors,
   zero frame leak relative to the post-VM baseline, and zeroed frame reuse, emitting
   `AUXOS_PORT_KERNEL status=pass ... frame_leak=0`.

Default kernel builds omit the feature, embedded ELF, and task so existing BOOT/VM behavior and
serial output remain byte-for-byte compatible.

## Native Scene Evidence

The runtime logs deterministic `AUXOS_PORT_*` records covering:

- **Allocator**: heap allocation/free touch test, `SYS_MAP_ANON(0)` rejection, fresh zero-page
  mapping and writable recovery, plus exact mapped/alloc/free counters.
- **Synchronization**: mutex increment/guard release, failed reentrant `try_lock`, recovery
  relock, `OnceLock` first-wins/duplicate rejection/wait, `RwLock`, and atomics.
- **JSON**: `rune-json` parse/serialize round trip and malformed-input rejection.
- **Text**: isolated Inter `TextSystem`, `system_fonts=0`, `FontSmoothing::Windfoil`,
  `attach_text`, 58 glyph quads, 48 filled masks, and layout bounds.
- **Clock**: `SYS_CLOCK_NS` monotonic frame stepping (`frame_dt_ms=16`), with no wall clock.
- **Frame**: `640x400`, scale `1`, 60 instances, deterministic SHA-256
  `59131889d5d892a5423bdb962ded18b0b20dd55d83e0878bd06471f0215d7bea`, premultiplied BGRA8,
  `changed_pixels=204800`, and `protected_region_clear=1` for `[0,320,640,80]`.
- **GPU rejection + recovery**: a blurred `LayerSpec` fails `needs_gpu()`/`paint()` with
  `LayerBlur`, then a clean repaint reproduces the frame bytes.
- **Runtime**: `status=pass unprivileged=1 host_drawing_service=0`.
