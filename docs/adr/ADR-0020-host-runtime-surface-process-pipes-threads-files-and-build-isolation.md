# ADR-0020: Host Runtime Surface for Process, Pipes, Threads, Files, Anonymous Pages, and Build Isolation

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `HOST` (Release 4)
- **Owners**: Host Runtime & Toolchain

## Problem

HOST asks for the Rust host standard library surface (process control, pipes, threading, file
APIs, virtual memory, build-script isolation) and a clean-checkout native multi-process build
fixture, with platform gaps reported honestly.

## Decision

1. **Zero-external-crate host crate (`toolchain/host`)**:
   - Implements `ProcessApi`/`ChildProcess` over real OS child processes with piped stdio,
     stdin writing, stdout/stderr reader threads, timeout kill and exit capture.
   - Implements bounded `run_parallel` threads with cooperative cancellation and deterministic
     index ordering.
   - Implements `SandboxFs` canonical-root confinement (path component validation, symlink
     escape checks, bounded temp dirs, file read/write/list/remove).
   - Implements `AnonymousRegion` zeroed page-bounded memory with bounds/stats accounting.
   - Implements `BuildIsolation` (`env_clear`, fixed PATH, sandbox HOME/TMPDIR, fixed
     SOURCE_DATE_EPOCH/LANG/LC_ALL, explicit env allowlist, timeout) and
     `compile_rust_fixture` using the pinned rustc.
2. **Clean-checkout multi-process build fixture (`fixtures/build_fixture.rs`)**:
   - Standalone Rust fixture copied into a fresh sandbox checkout, compiled via
     `compile_rust_fixture` under isolation, and executed with `ProcessApi`.
   - Coordinator spawns two worker subprocesses over stdin/stdout pipes using threads, sends
     distinct jobs, verifies worker output and per-worker artifact files under `artifacts/`,
     creates `workers/pids.txt`, merges `dist/build.txt`, rejects leaked host secrets, and emits
     deterministic digest/output. A second clean checkout produces identical stdout/digest.
   - Build-script mode confirms environment isolation (secret not visible, epoch fixed) and
     timeout kill for long-running scripts.
3. **Honest platform gaps**:
   - `PLATFORM_GAPS.md` enumerates missing native AuxOS components (kernel process/pipe/thread
     syscalls, OS-level sandbox enforcement, mmap/guard pages, network/rlimit confinement,
     self-hosted Rust std sysroot on AuxOS) and ties each to future `IO`/`NET`/`SMP`/`COMPILER`
     work. The implementation claims host-side runtime surface verification, not a completed
     AuxOS-native std port.

## Rejected Alternatives

- **Mock process/thread/file APIs**: Rejected; tests spawn real child processes, pipes, threads,
  rustc compilation, and real files under a fresh sandbox root.
- **Inheriting host environment into builds**: Rejected; `env_clear` + explicit allowlist blocks
  host secret leakage and makes fixture output deterministic.
- **Unconfined path joins**: Rejected; absolute paths, `..`, and symlink escapes fail closed.
- **Unbounded child waits/threads**: Rejected; timeout kill and 1..=64 parallel bounds enforced.
- **Reporting HOST as a finished native AuxOS std port**: Rejected; platform gaps are published
  explicitly.

## Invariant

- Clean-checkout fixture compilation/execution succeeds twice with identical deterministic
  output/digest and real distinct worker child processes; each sandbox path escape attempt fails;
  host env secrets and timeout overruns never leak/persist into fixture results.
- Parallel jobs are bounded/deterministic/cancellable; anonymous memory is zeroed/page-bounded
  with out-of-bounds errors; build scripts run in isolated env/cwd/home/tmp with timeout kill.

## Verification Method

- `./build/verify.py verify-host --out-dir target/verify-out/HOST`: fmt, clippy -D warnings,
  `cargo test -p auxos-host --offline --locked -- --nocapture`, marker `HOST_DRILL status=pass
  process_pipes=1 threads=1 file_sandbox=1 vm_pages=1 build_isolation=1
  clean_checkout_multiprocess_fixture=1 env_secret_blocked=1 timeout_kill=1
  deterministic_fixture=1`.
- Also checks `PLATFORM_GAPS.md` exists and reports missing native pieces.

## Migration Trigger

Revisit when native AuxOS process/thread/fs/pipe/VM syscalls and self-hosted Rust std are
available: replace host OS implementations behind the same `ProcessApi`/`SandboxFs`/
`AnonymousRegion` interfaces, enforce capability-scoped isolation at the kernel/IO boundary,
rerun the clean-checkout fixture and negatives on AuxOS, and remove corresponding
`PLATFORM_GAPS.md` entries.
