# ADR-0004: Workspace Topology and Offline Rune Dependency Pinning

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: Release 0 Integration (`BASE` → `BOARD`, `BOOT`, `SPEC`, `TASK`, `RUNE`)
- **Owners**: Build & Integration Engineering

## Problem

As Release 0 tasks pass independent verification and integrate onto `main`, the repository transitions from a single host fixture (`build/fixture`) to six heterogeneous crates and verification suites:

1. **Pure host / `no_std`-with-host-tests zero-dependency crates** (`build/fixture`, `spec/authority`, `spec/tasks`, `boot/handoff`) that compile on the pinned stable host toolchain (`aarch64-apple-darwin`) with `--offline --locked` and zero third-party crates.
2. **Bare-metal and UEFI cross-target crates** (`boot/kernel` targeting `x86_64-unknown-none` on `+nightly` with `-Z build-std=core,compiler_builtins`, and `boot/uefi-loader` targeting `x86_64-unknown-uefi` with PE/COFF `/Brepro` link flags) that cannot build under a plain host `cargo +stable test --workspace`.
3. **External-dependency host UI fixture** (`ui/host`, `auxos-rune-host`), which pins upstream Rune (`https://github.com/anomalyco/rune`, commit `4c14c01bdb1f54414f6956e2702d1a62677fbc49`, 32 Rune workspace crates + 3 crates.io crates: `bytemuck`, `libc`, `raw-window-handle`). Currently `ui/host` succeeds offline only because `~/.cargo/git/db/rune-c9b805e9ed8a3730` and `~/.cargo/registry` are pre-warmed on the development host. On a clean machine with an empty `CARGO_HOME`, `cargo --offline --locked` fails — violating the reproducible offline build guarantee in `ADR-0001` and Roadmap §10/§19.

Additionally, Cargo's workspace discovery rules prohibit a single crate from belonging to two workspaces and resolve upward to the nearest ancestor `[workspace]`.

## Decision

### 1. Root Cargo Workspace (Host Zero-Dependency Crates)

The root `Cargo.toml` workspace owns host-buildable, zero-external-crate Rust packages that share `[workspace.lints]` and `[profile.release]`:

- `build/fixture` (`auxos-base-fixture`, registered in `BASE`)
- `spec/authority` (`auxos-authority-spec`, joined upon `SPEC` integration; keeps `fault-injection` strictly opt-in and excluded from default features)
- `spec/tasks` (`auxos-tasks`, joined upon `TASK` integration)
- `boot/handoff` (`auxos-boot-handoff`, joined upon `BOOT` integration)

All root workspace members inherit `[workspace.lints]` (denying `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic`) and preserve `external_crates_allowed = 0` in `build/pins.lock.json` for root `Cargo.lock`.

During integration of `BOOT`, because `boot/handoff` sits beneath `boot/`, the intermediate `boot/Cargo.toml` wrapper workspace must be split so `boot/kernel` and `boot/uefi-loader` each carry their own target-specific `[workspace]` table (or `boot/handoff/Cargo.toml` sets `workspace = "../.."` with `boot/Cargo.toml` listing only `kernel` and `uefi-loader` — preferring separate `[workspace]` tables in `boot/kernel` and `boot/uefi-loader` to eliminate ancestor ambiguity). Both target crates continue to reference `auxos-boot-handoff = { path = "../handoff" }`.

### 2. Nested Target-Specific Workspaces (Explicitly Excluded from Root)

The root `Cargo.toml` explicitly excludes non-host target workspaces via `[workspace] exclude`:

- `boot/kernel` (`x86_64-unknown-none`, `+nightly`, `-Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem`, custom `linker.ld`)
- `boot/uefi-loader` (`x86_64-unknown-uefi`, `no_std`/`no_main`, PE/COFF linker args)
- `ui/host` (isolated external-dependency graph for upstream Rune)

Each excluded workspace remains driven through the single documented verification entry point (`build/verify.py verify-<task>` and `build/verify.py verify-r0`), running behind the same pre-compile `build/pins.lock.json` gate.

### 3. Making `ui/host`'s Upstream Rune Dependencies Offline, Pinned, and Clean-Machine Reproducible

We evaluated two clean-machine offline mechanisms that do **not** rely on an unpinned warm `CARGO_HOME`:

| Criterion | Option A: In-repo `ui/host/vendor/` + `pins.lock.json` tree SHA-256 | Option B: External pinned mirror / vendor archive + `pins.lock.json` SHA-256 |
| --- | --- | --- |
| Clean-machine `git clone` → offline build | Works immediately with empty `CARGO_HOME`; zero external infra | Requires external mirror/tarball fetch step before offline build |
| Provenance & tamper detection | Git object hashes + `.cargo-checksum.json` + deterministic tree SHA-256 in `build/pins.lock.json` | Archive SHA-256 in `build/pins.lock.json` + unpack verification |
| Repository footprint | Adds ~35 vendored crates (including bundled `Inter` font data in `rune-text`) | Keeps primary git repo smaller |
| Blast radius on kernel/spec crates | Zero (`ui/host` is excluded from root workspace; root stays 0 external crates) | Zero |
| Upgrade hygiene | Explicit reviewable diff/manifest refresh per upstream Rune rev bump | Requires republishing mirror tarball alongside repo commit |

**Chosen path for Release 0 (`RUNE` integration)**: **Option A — Scoped vendoring under `ui/host/vendor/`** paired with:
1. A scoped `ui/host/.cargo/config.toml` redirecting `crates-io` and `git+https://github.com/anomalyco/rune?rev=4c14c01bdb1f54414f6956e2702d1a62677fbc49` to `[source.vendored-sources] directory = "vendor"`.
2. Pinning `ui/host/Cargo.lock` SHA-256, upstream Rune commit `4c14c01bdb1f54414f6956e2702d1a62677fbc49`, and a deterministic SHA-256 digest of the canonical sorted `(relative_path, file_sha256)` manifest of `ui/host/vendor/` inside `build/pins.lock.json`, checked pre-compile by `build/verify.py`.
3. Verifying `verify-rune` with a fresh empty temporary `CARGO_HOME` so Cargo is empirically proven never to consult `~/.cargo`.

**Transitional labeling rule**: Until `RUNE` passes verification and its `ui/host/vendor/` snapshot is integrated on `main`, `build/verify.py verify-rune` explicitly records `"dependency_isolation": "host_cargo_home_cache_transitional"` in its `report.json` so no report can falsely claim clean-machine vendored isolation before the vendor tree lands.

## Rejected Alternatives

- **Rely on pre-warmed `~/.cargo/git` and `~/.cargo/registry` (`CARGO_HOME`)**: Rejected. `CARGO_HOME` is mutable, unpinned host state; clean-machine builds fail offline and cache drift cannot be detected by `pins.lock.json`.
- **Single flat root workspace including `boot/kernel`, `boot/uefi-loader`, and `ui/host`**: Rejected. Mixing `x86_64-unknown-none` (`+nightly -Z build-std`), `x86_64-unknown-uefi`, and 35 external UI crates into root `Cargo.toml` breaks host `cargo +stable test --workspace`, pulls third-party crates into root `Cargo.lock`, and defeats the zero-external-crate guarantee for kernel/spec crates.
- **Git submodule for upstream Rune**: Rejected. Submodules still require a separate network fetch on clean clones, do not vendor the 3 crates.io transitive dependencies (`bytemuck`, `libc`, `raw-window-handle`), and complicate offline deterministic tarballs.

## Invariant

- Root `Cargo.toml` contains only host-buildable, zero-external-crate AuxOS packages (`external_crates_allowed = 0` in `build/pins.lock.json`).
- Every Rust crate in both root and excluded nested workspaces enforces the repository lint baseline (`unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic` denied; test-only exceptions scoped with explicit reasons).
- Once integrated, `ui/host` builds and passes all `RUNE` checks offline with an empty temporary `CARGO_HOME` and a verified `ui/host/vendor/` manifest digest in `build/pins.lock.json`.
- All Release 0 tasks execute through `build/verify.py verify-<task>` / `verify-r0` behind the pre-compile pin gate with isolated outputs under `target/verify-out/<TASK>/`.

## Verification Method

- `./build/verify.py verify-base` enforces root `Cargo.lock` `external_crates_allowed = 0` and clean host workspace builds.
- `./build/verify.py verify-board`, `verify-boot`, `verify-spec`, `verify-task`, `verify-rune`, and `verify-r0` run each task's pin-gated verification suite into isolated output directories.
- Upon `RUNE` vendoring integration, `build/tests/test_verify.py` adds a clean-`CARGO_HOME` offline test for `verify-rune` and a pre-compile spy-`cargo` failure test for tampered `ui/host/vendor/` digests.

## Migration Trigger

Revisit this ADR when:
- Vendored third-party crates (e.g., adding Wasmtime in `WASM` / Release 2 or additional Rune features in `SHELL` / Release 1) exceed 50 MiB in git, triggering migration from Option A (in-repo `vendor/`) to Option B (content-addressed external vendor archive verified by SHA-256 in `build/pins.lock.json` and unpacked into an isolated `AUXOS_VENDOR_DIR`).
- `PORT` (Release 0) introduces the `runtime/auxos` native target crate, which joins as a dedicated target workspace excluded from host root `Cargo.toml`.
- `HOST`/`COMPILER` (Release 4) replaces the macOS host toolchain with the self-hosted AuxOS toolchain.
