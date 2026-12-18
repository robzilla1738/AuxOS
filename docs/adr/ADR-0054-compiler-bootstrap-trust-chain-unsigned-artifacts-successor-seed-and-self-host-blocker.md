# ADR-0054: COMPILER Bootstrap Trust Chain, Unsigned Artifact Comparison, Successor Seed, and Self-Host Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `COMPILER` (Release 4)
- **Owners**: Toolchain & Self-Hosting Engineering

## Problem

COMPILER requires a native AuxOS-hosted toolchain, reproducible builds, and a successor
compiler that can rebuild AuxOS without a guest or host service. No AuxOS-native host
toolchain, Rust standard-library sysroot for AuxOS, successor target backend, or
self-hosted build environment exists, so only the executable bootstrap-trust-chain and
unsigned-artifact portions can be completed honestly over the pinned host toolchain,
with a minimal successor compiler seed and explicit self-host blockers.

## Decision

1. **Host trust chain and bootstrap drill (`toolchain/bootstrap/`)**:
   - Python stdlib-only tooling (`trust_chain.py`, `artifacts.py`, `successor.py`,
     `drill.py`, `tests/`) with committed `bootstrap_policy.json` and owner-reviewed
     `trusted_host.json` pinning exact host executable paths, SHA-256 digests, sizes,
     versions, and identities for the pinned macOS `aarch64-apple-darwin` development
     host (`rustc`/`cargo` stable+nightly, `cc`, `ld`/SDK, `lldb`, `git`, Python).
   - `record`/`verify` re-probe live host binaries and fail closed on any drift in host
     binaries, policy, pins, lockfile, or hashed build inputs. The existing pinned
     `build/verify.py check-pins` gate runs first (toolchain/targets/components, linker/
     SDK, QEMU, lockfile, zero external crates, offline Cargo). A canonical
     `trust-chain.json` manifest includes build environment, rustflags remap template,
     dependency-cache audit (`CARGO_HOME`/`RUSTUP_HOME`), canonical native build
     commands, and deterministic `chain_digest` (excluding the digest field).
   - The drill performs two independent clean minimal-workspace builds of the pinned
     `build/fixture` with fixed environment (`SOURCE_DATE_EPOCH=1760313600`,
     `ZERO_AR_DATE=1`, `CARGO_INCREMENTAL=0`, `CARGO_TERM_COLOR=never`,
     `CARGO_NET_OFFLINE=true`, `LANG/LC_ALL=C`, `TZ=UTC`, remap rustflags, pinned linker
     flags `-Wl,-no_uuid -Wl,-no_adhoc_codesign`), compares unsigned artifacts
     byte-for-byte, and verifies Mach-O `LC_CODE_SIGNATURE`/`LC_UUID` absence (also PE
     Authenticode-empty and ELF/raw classification). It compares two independent seed
     compiler builds and run results, and writes isolated `trust-chain.json`,
     `report.json`, pin-gate logs, artifacts, and VM/build logs under `--out-dir`.
2. **Successor compiler seed**:
   - `successor.py` is a freestanding deterministic integer-language compiler/VM
     (`.succ`): functions with i64 args/returns, recursion, `let`/assignment, `if`/`else`,
     `while`, `return`, arithmetic `+ - * / %` with checked divide-by-zero and i64
     wraparound, comparisons, short-circuit `&& || !`, unary minus, comments, lexical
     scopes.
   - Compiles to a canonical `AUXSUCC\0` v1 bytecode container with source SHA-256,
     function table, and jump-fixed instruction stream; a bounded stack VM enforces
     step limits, runtime checks, stack/frame/jump bounds, unknown opcodes, truncation,
     trailing bytes, and step exhaustion. Identical source compiles byte-identically
     independent of paths; example program returns `6055` in 198 steps.
   - The seed has no AuxOS target backend, linker/object emitter, Rust/Cargo support, or
     host compiler dependency and is not used to rebuild AuxOS.
3. **Honest partial status and explicit blockers**:
   - Drill prints `COMPILER_DRILL status=partial pinned_host_tools=9
     trust_chain=pass dependency_cache=pass native_build_commands=pass
     host_repro_build=pass artifact_compare=pass unsigned_artifacts=pass
     successor_compiler_seed=pass successor_self_host=blocked
     auxos_rebuild_by_successor=blocked missing=native_host_toolchain,native_rust_std_sysroot,successor_auxos_backend,guest_free_auxos_builder,successor_rebuild_auxos`.
   - **Blocked (explicit)**: `native_host_toolchain` (no AuxOS-hosted toolchain),
     `native_rust_std_sysroot` (no AuxOS Rust std/core sysroot),
     `successor_auxos_backend` (seed emits only its own VM bytecode, no AuxOS ELF/PE/
     UEFI backend), `guest_free_auxos_builder` (no builder runs without a guest/host
     service), and `successor_rebuild_auxos` (AuxOS has not been rebuilt by the
     successor).
   - **Software/scope limits**: host-side isolation only (no kernel-enforced filesystem/
     network/process sandbox); artifact comparison covers **unsigned** artifacts and
     does not sign/authenticate/attest; `trusted_host.json` is machine-specific
     scaffolding for the pinned macOS host and must be regenerated only through
     owner-reviewed `pin-host`; no self-host or production deployment claim.

## Rejected Alternatives

- **Claiming COMPILER complete from host fixture builds or the seed compiler**: Rejected;
  status is `partial`, self-host/AuxOS-rebuild fields are `blocked`, and all five
  missing pieces are published in `report.json`/`BLOCKERS.md`.
- **Treating unsigned byte comparison as signature verification or attestation**:
  Rejected; scope verifies byte identity and embedded signature absence only.
- **Using network caches, external crates, or non-pinned host tools**: Rejected;
  builds run offline/locked with `--offline --locked`, zero external crates, pinned
  toolchain/flags, and fail-closed host/policy/input digest checks.
- **Letting a seed compiler or guest-dependent builder masquerade as an AuxOS successor
  backend**: Rejected; seed scope is published and `successor_auxos_backend`/
  `guest_free_auxos_builder` remain explicit blockers.
- **Auto-regenerating host trust pins during routine verification**: Rejected;
  `pin-host` is an owner-reviewed bootstrap change, and verification fails on drift.

## Invariant

- Verification passes only if the pinned `check-pins` gate passes, live host tool
  identities match `trusted_host.json`, hashed build inputs match
  `bootstrap_policy.json`, both clean host fixture builds produce byte-identical
  unsigned artifacts with no embedded signatures/UUIDs/host-path leaks, both successor
  compiles/VM runs are byte-identical and return the expected result, and the trust-chain
  digest is deterministic.
- Self-host and AuxOS-rebuild claims can never be emitted while the five missing pieces
  remain; artifacts are unsigned and no deployment/signing trust is implied.

## Verification Method

- From the repository root:
  - `python3 -B build/verify.py check-pins --out-dir target/verify-out/COMPILER/pins`
  - `python3 -B toolchain/bootstrap/drill.py record --out-dir target/verify-out/COMPILER`
  - `python3 -B toolchain/bootstrap/drill.py verify --out-dir target/verify-out/COMPILER`
  - `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s toolchain/bootstrap/tests -v`
  - Manual seed checks: `python3 -B toolchain/bootstrap/successor.py build --source toolchain/bootstrap/examples/successor_program.succ --output /tmp/successor_program.succbc`
    and `python3 -B toolchain/bootstrap/successor.py run --input /tmp/successor_program.succbc`
    (`SUCCESSOR_RUN status=ok entry=main result=6055 steps=198 functions=3`), plus
    `drill.py compare` on the alpha/beta artifact directories.
- Unit tests cover trust-chain/manifest drift and deterministic digests, artifact
  classification/comparison and signature/symlink hazards, successor language/compiler/
  VM/bounds, and drill contracts without network or guest.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-compiler`.
- **Blocked**: self-host native toolchain/sysroot/backend/builder and successor AuxOS
  rebuild are not established.

## Migration Trigger

When a native AuxOS-hosted toolchain/build supervisor can run pinned compilers,
linkers, debugger/SVCS/dependency-cache commands inside AuxOS and a real successor
compiler can rebuild AuxOS targets without a guest/host service: move trust-chain
validation into the native builder root of trust, replace host-specific
`trusted_host.json` anchors with native tool hashes/policies, implement the successor
AuxOS backend and reproducible AuxOS rebuild, and independently verify self-host on a
clean revision. Then retire `successor.py`/example/tests once superseded, delete
`toolchain/bootstrap/` scaffolding (policy/pins/tests/docs) and update repository
verification entry points to the native builder; keep fail-closed pin/drift and unsigned
artifact checks in the replacement. Only then may self-host/missing blockers clear and
any planning ledger entry be recorded.
