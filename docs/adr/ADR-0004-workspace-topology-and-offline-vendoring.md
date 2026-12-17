# ADR-0004: Workspace Topology and Offline Rune Dependency Pinning

- **Status**: Accepted (Option B activated by empirical vendoring probe)
- **Date**: 2026-12-17
- **Task**: Release 0 Integration (`BASE`, `BOARD`, `BOOT`, `SPEC`, `TASK`, `RUNE`)
- **Owners**: Build & Integration Engineering

## Problem

Integrating all six Release 0 tasks onto `main` combines three distinct Rust build profiles inside one repository:

1. **Host / `no_std`-with-host-tests zero-dependency crates** (`build/fixture`, `boot/handoff`, `spec/authority`, `spec/tasks`) that compile on the pinned stable host toolchain (`aarch64-apple-darwin`) under `--offline --locked` with zero third-party crates.
2. **Bare-metal and UEFI cross-target crates** (`boot/kernel` targeting `x86_64-unknown-none` on `+nightly` with `-Z build-std=core,compiler_builtins`, and `boot/uefi-loader` targeting `x86_64-unknown-uefi` with PE/COFF `/Brepro` link flags) that cannot build under a host `cargo +stable test --workspace`.
3. **External-dependency host UI fixture** (`ui/host`, `auxos-rune-host`), which pins upstream Rune (`https://github.com/anomalyco/rune`, commit `4c14c01bdb1f54414f6956e2702d1a62677fbc49`) plus transitive crates. Relying on a pre-warmed `~/.cargo/git` and `~/.cargo/registry` (`CARGO_HOME`) violates the clean-machine offline reproducibility invariant in `ADR-0001` and Roadmap §10/§19.

Additionally, Cargo forbids a crate from belonging to two workspaces and resolves upward to the nearest ancestor `[workspace]`.

## Decision

### 1. Unified Root Cargo Workspace (Host Zero-Dependency Crates)

Root `Cargo.toml` owns all host-buildable, zero-external-crate Rust packages:

- `build/fixture` (`auxos-base-fixture`)
- `boot/handoff` (`auxos-boot-handoff`, sets `workspace = "../.."` and `edition = "2024"`)
- `spec/authority` (`auxos-authority-spec`, keeps `fault-injection` opt-in and `#![forbid(unsafe_code)]`)
- `spec/tasks` (`auxos-tasks`, keeps `#![forbid(unsafe_code)]`)

All four members inherit `[lints] workspace = true` (denying `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic`) and share a single root `Cargo.lock` with `external_crates_allowed = 0` pinned by SHA-256 in `build/pins.lock.json`.

### 2. Nested Target-Specific and Isolated Workspaces (Excluded from Root)

Root `Cargo.toml` explicitly sets `exclude = ["boot", "boot/kernel", "boot/uefi-loader", "ui/host"]`:

- **`boot/Cargo.toml`**: Nested target workspace with `members = ["kernel", "uefi-loader"]` and `exclude = ["handoff"]`. Both crates depend on `auxos-boot-handoff = { path = "../handoff" }` and retain identical `[workspace.lints]` and `boot/Cargo.lock` so `boot/qemu/run_boot_test.py` builds `--offline --locked` without polluting host workspace targets.
- **`ui/host/Cargo.toml`**: Isolated workspace for upstream Rune and its external lockfile (`ui/host/Cargo.lock`), keeping the root workspace strictly zero-dependency.

Every excluded workspace runs through the single documented verification entry point (`./build/verify.py verify-<task>` and `./build/verify.py verify-r0`) behind the pre-compile `build/pins.lock.json` gate.

### 3. Clean-Machine Offline Rune Pinning — Empirical Probe Activating Option B (`AUXOS_VENDOR_DIR`)

We evaluated two clean-machine offline mechanisms that eliminate reliance on an unpinned warm `CARGO_HOME`:

| Criterion | Option A: In-repo `ui/host/vendor/` + `pins.lock.json` tree SHA-256 | Option B: External content-addressed vendor bundle (`AUXOS_VENDOR_DIR`) + Cargo `--config` |
| --- | --- | --- |
| Clean-machine `git clone` → offline build | Works immediately with empty `CARGO_HOME`; zero external artifacts | Unpack verified bundle into `AUXOS_VENDOR_DIR`, then build with empty `CARGO_HOME` |
| Repository footprint | Exceeds 50 MiB ceiling (measured **155.02 MiB** raw / **177 MiB** on APFS) | Keeps primary git repo small; 37 MiB `.tar.gz` artifact stored out-of-band |
| Provenance & tamper detection | Git object hashes + `.cargo-checksum.json` + tree SHA-256 | Archive SHA-256 + `.cargo-checksum.json` + fail-closed `AUXOS_VENDOR_DIR` check |
| Blast radius on kernel/spec crates | Zero (`ui/host` excluded from root workspace) | Zero (`ui/host` excluded from root workspace) |

**Empirical vendoring probe (measured on `ui/host/Cargo.toml` at Rune `4c14c01b…`)**:
- `cargo vendor --offline --locked --manifest-path ui/host/Cargo.toml` emitted **64 crates**, **10,443 files**, **155.02 MiB raw (`162,552,017` bytes)**, **177 MiB on APFS** (`37 MiB` `.tar.gz`).
- Largest vendored crates: `rune` (`70M`, including precompiled `.metallib`/DXBC shaders and assets), `web-sys` (`15M`, lockfile cross-target crate), `rune-runtime` (`13M`), `rune-gpu` (`8.5M`), `rune-text` (`7.4M`), `rune-render` (`7.0M`), `libc` (`5.7M`), `rune-el` (`5.2M`), `rune-text-fonts` (`4.6M`), `rune-image` (`4.1M`).
- **Empty-`CARGO_HOME` verification**: Running `CARGO_HOME=/tmp/auxos-empty-cargo-home cargo test --offline --locked --manifest-path ui/host/Cargo.toml --config <vendor-config.toml>` passed (`10/10`) with zero `~/.cargo` access.

**Active decision (Option B — `AUXOS_VENDOR_DIR`)**:
Because the measured vendored tree (`155.02 MiB` raw) exceeds the `50 MiB` in-repo ceiling by >3×, Option A is rejected for `ui/host/vendor/` and **Option B (`AUXOS_VENDOR_DIR`) is active**:
1. Clean-machine / air-gapped CI builders unpack the content-addressed vendor bundle into `AUXOS_VENDOR_DIR` (containing `config.toml` or `.cargo/config.toml` mapping `crates-io` and `git+https://github.com/anomalyco/rune?rev=4c14c01bdb1f54414f6956e2702d1a62677fbc49` to the vendored tree).
2. When `AUXOS_VENDOR_DIR` is set, `build/verify.py verify-rune` fails closed if the directory or Cargo vendor config is missing, isolates `CARGO_HOME` to a fresh empty temporary directory, passes `--config <vendor_config>` to Cargo, and records `"dependency_isolation": "vendored_external"` in `report.json`.
3. When `AUXOS_VENDOR_DIR` is unset (and no in-repo `ui/host/vendor/` + `.cargo/config.toml` exists), `build/verify.py verify-rune` explicitly records `"dependency_isolation": "host_cargo_home_cache_transitional"` so reports never overstate clean-machine isolation.

## Rejected Alternatives

- **Rely permanently on pre-warmed `~/.cargo/git` and `~/.cargo/registry` (`CARGO_HOME`)**: Rejected. `CARGO_HOME` is mutable, unpinned host state and fails on clean machines.
- **Check `155.02 MiB` (`10,443` files) of `ui/host/vendor/` directly into git (Option A)**: Rejected after the empirical probe exceeded the `50 MiB` repository-bloat ceiling by >3×.
- **Single flat root workspace including `boot/kernel`, `boot/uefi-loader`, and `ui/host`**: Rejected because mixing `x86_64-unknown-none` (`+nightly -Z build-std`), `x86_64-unknown-uefi`, and 64 external UI crates breaks host `cargo +stable test --workspace` and voids root `external_crates_allowed = 0`.
- **Git submodule for upstream Rune**: Rejected because submodules require separate network fetches and do not resolve transitive crates.io crates.

## Invariant

- Root `Cargo.toml` contains only host-buildable, zero-external-crate AuxOS packages (`external_crates_allowed = 0` on root `Cargo.lock`).
- Every Rust crate in root and excluded workspaces enforces the repository lint baseline (`unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic` denied; test-only exceptions explicitly scoped).
- `build/verify.py verify-rune` never reports `"vendored"` or `"vendored_external"` without isolating `CARGO_HOME` to a fresh empty temporary directory before invoking Cargo, and fails closed if `AUXOS_VENDOR_DIR` is invalid.
- All Release 0 tasks verify through `./build/verify.py verify-<task>` and `./build/verify.py verify-r0` behind the pre-compile pin gate.

## Verification Method

- `./build/verify.py verify-base` verifies root `Cargo.lock` SHA-256, `external_crates_allowed = 0`, unified workspace `cargo test`/`clippy`/`fmt`, and two-directory byte-identical unsigned `auxos-base-fixture` builds.
- `./build/verify.py verify-r0` runs all six Release 0 suites (`BASE`, `BOARD`, `BOOT`, `SPEC`, `TASK`, `RUNE`) into isolated `target/verify-out/R0/` outputs.
- `build/tests/test_verify.py` verifies `AUXOS_VENDOR_DIR` valid isolation (`"vendored_external"` + empty `CARGO_HOME` + `--config`) and fail-closed rejection of invalid `AUXOS_VENDOR_DIR`.

## Migration Trigger

Revisit this ADR when:
- Upstream Rune strips precompiled shaders/test assets from its crates or separates a minimal `rune-cpu-boot` distribution small enough to fall well below `50 MiB` (re-enabling Option A if desired).
- `PORT` (Release 0) introduces `runtime/auxos` as an excluded target workspace or `WASM` (Release 2) introduces a second external vendor bundle that should share the `AUXOS_VENDOR_DIR` content-addressed manifest format.
- `HOST`/`COMPILER` (Release 4) replaces the macOS host toolchain with the self-hosted AuxOS toolchain.
