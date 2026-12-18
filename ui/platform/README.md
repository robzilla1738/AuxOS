# AuxOS Release 0 — Display, Input, Fences, and Native Grant Inspector (`ui/platform`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` platform service model and native
Rune Grant Inspector semantic contract implementing task **SURFACE** (Release 0).

## Contents

- `src/display.rs` — double-buffered `DisplayService` for the `640x400` BGRA8 surface with
  explicit `FrameLease` handoff, `CompletionFence` acquire/release sequences, `PresentLease`
  signaling, scanout copy, stale-lease rejection, and buffer-size/generation checks.
- `src/input.rs` — bounded `InputService` with an attenuated `InputEndpoint`, keyboard/supervisor
  event queue, and `HardwareTrusted`/`SyntheticScripted` provenance accounting.
- `src/inspector.rs` — grant-inspector state machine (focus navigation, declared actions,
  synthetic approval rejection, document grant revocation, read denial, counter responsiveness)
  and linked `protected-approval-region` layout validation.
- `src/semantic.rs` — 18-node semantic snapshot matching the pinned `ui/host` fixture
  (keys, paths, roles, labels, accessible names, text, focus, bound actions, rects, protected
  region) and canonical projection strings for host-comparison hashes.
- `src/fixture.rs` — canonical 9-step keyboard/supervisor script matching the host fixture.
- `tests/surface_contract.rs` — display/fence, input, script, semantic/layout, and negative tests
  printing `SURFACE_DRILL status=pass ...`.

The native userspace grant inspector (`runtime/auxos/src/surface_inspector.rs`) runs on the
AuxOS `x86_64-auxos-user` target with Rune's bundled-Inter `TextSystem` and
`rune_cpu_boot::CpuPainter`. It acquires/releases completion fences through `DisplayService`
for 10 frames (initial + 9 script steps), validates every semantic layout, emits canonical
snapshot/step projection hashes, and writes only system-owned pixels into the protected approval
band. The opt-in `surface-runtime` kernel feature embeds the ELF and runs it alongside an
unrelated peer process; the peer continues producing progress records after the inspector's
document grant is revoked.

## Verification

```sh
./build/verify.py verify-surface --out-dir target/verify-out/SURFACE
cargo +stable clippy -p auxos-surface-platform --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-surface-platform --offline --locked -- --nocapture
```

`verify-surface` also exports the pinned `ui/host` semantic/keyboard fixture, runs the
`boot/qemu/run_surface_test.py` cold-QEMU harness twice, checks every native snapshot/step
projection hash against the host fixture, verifies all 10 frame hashes change on keyboard /
supervisor steps, checks the unrelated peer lines after revocation, and runs kernel/runtime
clippy for the surface build.

## Temporary Scaffolding / Removal Plan

This Release 0 surface model uses deterministic scripted input and a heap-backed display
buffer handoff to prove the native Rune view, fence semantics, revocation, and host semantic
parity without physical display hardware. When `IO`/`COMP`/`SURFACE` follow-ups provide real
display scanout and keyboard input devices, replace the deterministic script source and heap
buffers with owned IPC display/input endpoints and mapped surface grants while keeping the
same semantic contract, protected-region validator, and projection comparison tests.
