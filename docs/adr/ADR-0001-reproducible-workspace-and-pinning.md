# ADR-0001: Reproducible Workspace and Pre-Compile Pinning

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `BASE` (Release 0)
- **Owners**: Build & Release Engineering

## Problem

AuxOS requires offline, reproducible builds across multiple targets (host verification tools on `aarch64-apple-darwin`, UEFI bootloader on `x86_64-unknown-uefi`, and freestanding kernel on `x86_64-unknown-none`) without relying on network access or mutable host state. Two concrete hazards exist on the development host:

1. **Toolchain channel vs. exact version drift**: On the local `aarch64-apple-darwin` host, the `stable` channel (`rustc 1.99.1`, commit `58cf8f9c35b355199727627d07ae34a4e2846d67`) has `x86_64-unknown-uefi` and `rust-src` installed, whereas the numeric `1.99.1` rustup toolchain directory lacks those cross-targets and components. Relying on `rust-toolchain.toml` alone either fails offline or silently accepts an unverified compiler revision if `stable` moves.
2. **Mach-O non-determinism on macOS**: Empirical testing on Apple Silicon (`aarch64-apple-darwin`) confirmed that default Darwin linking embeds both a path/timestamp-sensitive `LC_UUID` and an ad-hoc `LC_CODE_SIGNATURE`, causing two clean builds in different directories to diverge in SHA-256. However, placing `-Wl,-no_uuid` or `-Wl,-no_adhoc_codesign` in root `.cargo/config.toml` breaks `cargo test` execution under macOS `dyld` (which aborts with `missing LC_UUID load command`) and AMFI (which kills unsigned arm64 executables) and would leak host linker flags into bare-metal/UEFI cross-targets.

## Decision

1. **Two-layer pinning**:
   - `rust-toolchain.toml` selects `channel = "stable"` so offline rustup resolution picks the locally equipped toolchain without network lookups.
   - `build/pins.lock.json` pins exact immutable metadata for both `rust_host` (`stable`) and `rust_kernel_nightly` (`nightly` for `-Z build-std` freestanding kernel builds): release string, 40-char git commit hash, commit date, host triple, LLVM version, required targets, and required components; plus Darwin system linker inputs (`cc --version`, `ld -v` `PROJECT:ld-...`, macOS SDK version and build version from `xcrun`), Python major.minor, QEMU binary/version, EDK2 firmware SHA-256 digests, `Cargo.lock` SHA-256, `external_crates_allowed = 0`, `SOURCE_DATE_EPOCH`, and `planning/` handoff digests.
2. **Pre-compile pin gate**:
   - `build/verify.py` validates every pin in `build/pins.lock.json` (schema completeness, file digests, lockfile offline audit, runtime/toolchain/QEMU metadata) **before** invoking `cargo` for compilation or testing.
3. **Portable `.cargo/config.toml` + explicit reproducible linker invocation**:
   - Root `.cargo/config.toml` sets only target-agnostic offline/determinism defaults (`[net] offline = true`, `[build] incremental = false`, `SOURCE_DATE_EPOCH`, `ZERO_AR_DATE = "1"`).
   - `build/verify.py repro-build` builds the unsigned deterministic fixture (`auxos-base-fixture`) twice in two independent clean temporary source and target directories of different path lengths, passing per-build `--remap-path-prefix` mappings (both logical and resolved paths for source, target, `CARGO_HOME`, rustc sysroot, and `HOME`) plus Darwin `-C link-arg=-Wl,-no_uuid -C link-arg=-Wl,-no_adhoc_codesign` via `CARGO_ENCODED_RUSTFLAGS`.
4. **Zero third-party crates for BASE**:
   - `build/fixture` uses pure Rust `std`, and `build/verify.py` uses Python 3.10+ stdlib only, guaranteeing 100% offline execution under `--offline --locked`.

## Rejected Alternatives

- **Pin numeric `channel = "1.99.1"` in `rust-toolchain.toml`**: Rejected because the local offline `1.99.1-aarch64-apple-darwin` toolchain lacks `x86_64-unknown-uefi` and `rust-src`, triggering network download failures in offline environments.
- **Put `-Wl,-no_uuid` and `-Wl,-no_adhoc_codesign` in `.cargo/config.toml`**: Rejected because macOS `dyld` aborts binaries missing `LC_UUID` and Apple Silicon kills unsigned binaries on execution, breaking `cargo test` across all host crates.
- **Compare binaries only after stripping/post-processing instead of deterministic linking**: Rejected because deterministic linker invocation (`-Wl,-no_uuid -Wl,-no_adhoc_codesign`) eliminates non-deterministic load commands directly at link time and is verifiable via `otool -l`.
- **Use Cargo vendored third-party crates for BASE**: Rejected because BASE needs zero external dependencies; adding crates expands supply-chain surface before Release 0 brings up the kernel.

## Invariant

- Any missing, empty, malformed, or mismatched pin in `build/pins.lock.json` aborts verification with a non-zero exit code **before** `cargo` is invoked.
- Two clean builds of `auxos-base-fixture` from distinct source and target directory paths produce byte-for-byte identical unsigned binaries with zero host path leakage and an embedded `AUXOS_BASE_FIXTURE` metadata marker.
- `Cargo.lock` matches its pinned SHA-256 and contains zero unpinned external crates.

## Verification Method

- Positive & negative pin gate, lockfile audit, and two-directory reproducibility tests:
  - `./build/verify.py verify-base`
  - `python3 -B -m unittest discover -s build/tests -v`
- Spy-`cargo` tests in `build/tests/test_verify.py` assert that a sentinel `cargo` executable on `PATH` is never invoked when a pin is missing, empty, or mismatched.

## Migration Trigger

Revisit this ADR when:
- Moving to a self-hosted AuxOS toolchain (`HOST`/`COMPILER`, Release 4) or adding a second build host architecture (e.g. `x86_64-unknown-linux-gnu`), which requires per-host pin sections in `build/pins.lock.json`.
- Introducing vendored third-party crates (e.g. Rune or Wasmtime in later tasks), at which point `external_crates_allowed` transitions to a verified vendor directory hash manifest while keeping `offline = true`.
- Rust stabilizes native `trim-paths` on stable toolchains and removes the need for manual `--remap-path-prefix` assembly.
