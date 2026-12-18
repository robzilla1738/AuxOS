# AuxOS Release 4 — Compiler Bootstrap Trust Chain and Unsigned Artifact Drill (`toolchain/bootstrap`)

This directory implements the executable part of task **COMPILER** that can be completed honestly
without a guest, host service, or native AuxOS-hosted toolchain: deterministic host bootstrap
trust-chain capture/validation, two independent clean-build unsigned artifact comparisons using the
pinned toolchain and existing pin gate, and a minimal successor compiler seed with a bounded VM.
Native self-hosting and rebuilding AuxOS with the successor compiler remain blocked and are
reported explicitly in [BLOCKERS.md](BLOCKERS.md).

The drill prints:

```
COMPILER_DRILL status=partial pinned_host_tools=9 trust_chain=pass dependency_cache=pass native_build_commands=pass host_repro_build=pass artifact_compare=pass unsigned_artifacts=pass successor_compiler_seed=pass successor_self_host=blocked auxos_rebuild_by_successor=blocked missing=native_host_toolchain,native_rust_std_sysroot,successor_auxos_backend,guest_free_auxos_builder,successor_rebuild_auxos
```

## Contents

- [bootstrap_policy.json](bootstrap_policy.json) — committed trust policy: required tool roles,
  pinned repository inputs, fixed build environment keys, and reproducibility remap/flag template.
- [trusted_host.json](trusted_host.json) — committed owner-reviewed pin of the current pinned macOS
  host bootstrap tool binaries (`path`, SHA-256, size, version, identity) and policy digest.
- [trust_chain.py](trust_chain.py) — host tool probing, manifest capture, schema/pin validation,
  deterministic `chain_digest`, dependency-cache audit, and canonical native build commands.
- [artifacts.py](artifacts.py) — deterministic artifact directory manifests, SHA-256 byte
  comparison, Mach-O `LC_CODE_SIGNATURE`/`LC_UUID` detection, PE Authenticode detection, ELF/raw
  classification, and fail-closed contract enforcement.
- [successor.py](successor.py) — successor compiler seed (`.succ` integer language) to canonical
  bytecode and bounded stack VM; CLI supports `build` and `run`.
- [examples/successor_program.succ](examples/successor_program.succ) — deterministic example
  computing `gcd(48, 18) * 1000 + sum_to(10) = 6055`.
- [drill.py](drill.py) — executable harness: `record`, `verify`, `pin-host`, and `compare`
  subcommands. `verify` runs the existing pinned `build/verify.py check-pins` gate, validates the
  trust chain, performs two clean host fixture builds and two seed compiles, compares unsigned
  artifacts, and writes an isolated report.
- [BLOCKERS.md](BLOCKERS.md) — exact missing pieces, capability report, not-claimed list, and
  unblock conditions.
- [tests/](tests) — deterministic unit tests for manifest/trust-chain/artifact comparison,
  successor compiler/VM, and drill contracts. No network or guest is used.

## Bootstrap Assumptions

1. **Pinned host platform and toolchains.** The host is the pinned macOS `aarch64-apple-darwin`
   development machine. Stable rustc/cargo (`rust_host`) and nightly rustc/cargo
   (`rust_kernel_nightly`) releases, commit hashes/dates, host triple, LLVM versions, and installed
   target/components are validated by `build/verify.py check-pins` against
   [build/pins.lock.json](../../build/pins.lock.json). The Darwin linker/driver (`cc`), `ld`,
   SDK version/build, lldb, git, and Python 3.14 major/minor are also pinned there and additionally
   hashed in [trusted_host.json](trusted_host.json).
2. **Trust root and drift detection.** `trusted_host.json` is a committed pin of the actual host
   executable paths, SHA-256 digests, sizes, version strings, and identities. `bootstrap_policy.json`
   pins repository build inputs (toolchain config, Cargo config, root manifest, lockfile, build pin
   manifest, verifier, fixture sources, and this harness). Any host binary, policy, pins, lockfile,
   or build-input drift fails validation closed. Regenerating `trusted_host.json` with
   `drill.py pin-host` is an owner-reviewed bootstrap change, not a routine build step.
3. **Offline, locked, zero external crates.** Builds run with `--offline --locked`,
   `.cargo/config.toml` `[net] offline = true`, `Cargo.lock` pinned by `build/pins.lock.json`, and
   zero external crates allowed. The dependency-cache record reports `CARGO_HOME`/`RUSTUP_HOME`,
   registry/git cache presence, and lockfile package/external counts; the pinned build requires no
   network or downloaded crate cache. Manifest validation cross-checks recorded tool identities
   against the current pins manifest, requires invoked shims and live resolved binaries to exist
   and match their hashes, and rejects malformed/boolean counts, unknown policy roles, unsafe
   repository paths, and NUL environment values.
4. **Deterministic native fixture build.** The two independent builds copy the pinned
   `build/fixture` source into separate clean minimal workspaces with different directory-name
   lengths, reusing the root `[workspace.package]`, `[workspace.lints*]`, and `[profile.release]`
   sections and a minimal matching lockfile. Both builds use the fixed environment
   (`SOURCE_DATE_EPOCH=1760313600`, `ZERO_AR_DATE=1`, `CARGO_INCREMENTAL=0`, `CARGO_TERM_COLOR=never`,
   `CARGO_NET_OFFLINE=true`, `LANG/LC_ALL=C`, `TZ=UTC`, host linker variable), the pinned
   `CARGO_ENCODED_RUSTFLAGS` remap prefixes, `-C linker=/usr/bin/cc`, `-Wl,-no_uuid`, and
   `-Wl,-no_adhoc_codesign`. The existing `build/verify.py check-pins` command is the pre-build pin
   gate; no shared verifier files are modified.
5. **Host-side isolation only.** Field verification `HOST` established a clean environment, sandbox
   root/home/tmp, timeout control, and secret-blocking fixture surface on the host. It does not
   provide kernel-enforced filesystem/network/process isolation or native AuxOS process contracts;
   the trust chain records the host tool facts and build environment, not kernel-enforced sandboxing.
6. **Unsigned artifact scope.** Artifact comparison verifies byte identity and embedded signature
   absence: Mach-O load commands must omit `LC_CODE_SIGNATURE` and `LC_UUID` and satisfy
   `sizeofcmds`; PE/UEFI images must have an empty Authenticode security directory; ELF has no
   standard embedded signature convention and is recorded unsigned; arbitrary data (seed bytecode)
   is `not_applicable`. Manifests reject boolean-as-count schema values and comparisons with no
   artifact files fail closed. This compares unsigned artifacts; it does not sign, authenticate, or
   attest them. The successor seed has no AuxOS target backend and cannot rebuild AuxOS.
7. **Python standard library only.** All harness, seed compiler/VM, and tests use Python 3.10+
   standard library only and run with `python3 -B`/`PYTHONDONTWRITEBYTECODE=1` to avoid tracked
   bytecode pollution.

## Collection and Verification Procedure

Run from the repository root (isolated outputs go under `target/verify-out/COMPILER/`):

```sh
# 1. Existing pinned verification gate (validates pins, rustup targets/components, linker/SDK, QEMU, lockfile)
python3 -B build/verify.py check-pins --out-dir target/verify-out/COMPILER/pins

# 2. Record the host bootstrap trust chain manifest and validate it against trusted_host.json
python3 -B toolchain/bootstrap/drill.py record --out-dir target/verify-out/COMPILER

# 3. Full partial drill: pin gate + trust chain + two clean unsigned fixture builds +
#    two successor seed compiles/VM runs + artifact comparison + report.json
python3 -B toolchain/bootstrap/drill.py verify --out-dir target/verify-out/COMPILER

# 4. Deterministic unit tests (synthetic manifests/binaries, no host toolchain or network needed)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s toolchain/bootstrap/tests -v

# 5. Manual successor seed and artifact comparison commands
python3 -B toolchain/bootstrap/successor.py build \
  --source toolchain/bootstrap/examples/successor_program.succ \
  --output /tmp/successor_program.succbc
python3 -B toolchain/bootstrap/successor.py run --input /tmp/successor_program.succbc
# Expected run line: SUCCESSOR_RUN status=ok entry=main result=6055 steps=198 functions=3
python3 -B toolchain/bootstrap/drill.py compare \
  --left target/verify-out/COMPILER/artifacts/successor-alpha \
  --right target/verify-out/COMPILER/artifacts/successor-beta
```

Outputs under `--out-dir`:

- `trust-chain.json` — deterministic manifest (`chain_digest`) containing pinned tool binaries,
  versions/identities, build environment, rustflags template, dependency-cache state, native build
  commands, and hashed repository inputs.
- `report.json` — `status: "partial"`, `acceptance_complete: false`, `checks`, `pinned_gate`,
  `trust_chain`, `host_rebuild`, `successor_seed` (with full manifests/comparison), and
  `self_host` blocked details/missing pieces.
- `pins/check-pins.json` and logs — raw pin gate output and per-build/VM logs with SHA-256 digests.
- `artifacts/host-fixture-alpha/`, `artifacts/host-fixture-beta/` — copied unsigned fixture binaries
  (byte-identical; 300152 bytes on the pinned host; no `LC_CODE_SIGNATURE`/`LC_UUID`, no host path
  leaks) and their artifact manifests in `report.json`.
- `artifacts/successor-alpha/`, `artifacts/successor-beta/` — byte-identical seed bytecode artifacts.

To record new host pins after an owner-reviewed host change:

```sh
python3 -B toolchain/bootstrap/drill.py pin-host --output toolchain/bootstrap/trusted_host.json
```

## Trust Chain Model

```
bootstrap_policy.json + build/pins.lock.json + Cargo.lock/.cargo/config/root inputs
    -> trusted_host.json pinned executable identities (rustc/cargo stable+nightly, cc, ld+SDK, lldb, git, python)
    -> live binary SHA-256/size/version/identity re-probe and fail-closed comparison
    -> fixed build environment + rustflags remap template + offline locked dependency policy
    -> native build commands:
         two clean cargo +stable build --release --offline --locked -p auxos-base-fixture builds
         with independent source/target paths and unsigned no-UUID/no-adhoc-codesign link args
    -> deterministic unsigned artifact manifests + byte comparison (host fixture)
    -> two independent successor seed builds + VM result + byte comparison (seed bytecode)
    -> report.json + drill marker (status=partial; self-host blockers listed)
```

`chain_digest` is the SHA-256 of canonical sorted-key compact JSON of the manifest excluding the
digest field; repeated `record`/`verify` runs produce byte-identical manifests when host tools and
inputs are unchanged.

## Successor Compiler Seed

`successor.py` is a genuine, deterministic, freestanding seed compiler with no host compiler,
linker, shared library, network, or timestamp dependency:

- **Language:** integer-only `.succ` source with `fn name(a: i64, ...) -> i64` functions, recursion,
  `let` bindings, assignment, `if`/`else`, `while`, `return`, arithmetic `+ - * / %` (signed i64
  wraparound; division/modulo truncate toward zero and reject zero), comparisons `== != < <= > >=`,
  logical `&& || !` with short-circuiting, unary `-`, `//` comments, ASCII identifiers/digits,
  including the exact i64 minimum literal, and lexical scopes.
- **Compiler:** lexer, recursive-descent parser, compile-time function/arity/scope checks, stack-slot
  local allocation, absolute jump fixups, and canonical bytecode container (`AUXSUCC\0`, version 1,
  source SHA-256, function table with arity/local count/entry PC, instruction stream).
- **VM:** bounded stack VM (`--max-steps`, default 1,000,000; total stack value bound 1,000,000;
  call-depth bound 10,000), call frames with locals/arguments, i64 semantics, runtime checks for
  division/modulo by zero, operand stack/call depth/jump bounds, unknown opcodes, truncation,
  trailing bytes, and step-limit exhaustion.
- **Artifact determinism:** identical source bytes compile to byte-identical bytecode regardless of
  source path or directory length; the example returns `6055` in 198 steps.

This is a seed only. It is not a Rust/Cargo compiler, has no object/linker backend or AuxOS
ELF/Mach-O/UEFI target, and is not used to rebuild AuxOS. Ships with honest partial reporting until
the blockers are resolved.

## Blockers

See [BLOCKERS.md](BLOCKERS.md) for the exact missing pieces (`native_host_toolchain`,
`native_rust_std_sysroot`, `successor_auxos_backend`, `guest_free_auxos_builder`,
`successor_rebuild_auxos`), capability report, not-claimed list, and unblock conditions. The drill
marker always prints `status=partial`, `successor_self_host=blocked`,
`auxos_rebuild_by_successor=blocked`, and `missing=...`; it never reports complete acceptance.

## Temporary Scaffolding and Removal Plan

This directory is bootstrap scaffolding owned by task COMPILER and is not part of any Rust
production crate or image. Removal plan:

1. **Trigger:** once a native AuxOS-hosted toolchain and build supervisor can run pinned compilers,
   linkers, debugger/source-control/dependency-cache commands inside AuxOS, and a successor compiler
   can rebuild AuxOS targets without a guest or host service, verified independently on a clean
   revision.
2. **Replace trust anchors:** move trust-chain validation into the native AuxOS builder's root of
   trust; retire `trusted_host.json` host executable pins (they are machine-specific scaffolding) and
   record native AuxOS-hosted tool hashes/policies instead. Preserve the fail-closed policy/pin/drift
   semantics and update `bootstrap_policy.json` only through the replacement builder.
3. **Retire seed artifacts:** remove `successor.py` and `examples/successor_program.succ` (and their
   tests) once the real successor compiler is self-hosted or the seed is no longer referenced; do
   not leave dead seed code or test fixtures behind.
4. **Delete scaffolding:** remove `toolchain/bootstrap/` entirely (including `trust_chain.py`,
   `artifacts.py`, `drill.py`, policy/trusted-host JSON, tests, and docs) and update repository
   documentation/verification entry points to reference the native builder's trust-chain and
   unsigned artifact comparison commands. Confirm no build scripts or workspace manifests import
   files from this directory.
5. **Final gate:** rerun the replacement native builder on a clean revision, confirm it preserves
   pinned host/bootstrap assumptions, offline dependency provenance, unsigned artifact comparison,
   and explicit blocked/partial reporting until all self-host requirements are met.
