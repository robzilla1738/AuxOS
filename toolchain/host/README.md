# AuxOS Release 4 — Host Runtime Surface and Build Isolation (`toolchain/host`)

`#![forbid(unsafe_code)]`, std-only zero-external-crate crate implementing task **HOST**'s
host-side runtime surface: process control, pipes, bounded threading, sandboxed file APIs,
anonymous page-region accounting, build-script isolation, and a deterministic clean-checkout
multi-process native build fixture.

## API Highlights

- `SandboxFs`: canonical root-confined `create_dir`/`write_file`/`read_file`/`list_dir`/
  `remove_tree`/`create_temp_dir`; rejects absolute paths, `..`/parent components, symlink
  targets escaping root, and non-filesystem roots (`PathEscape`/`InvalidArgument`).
- `BuildIsolation`: prepares root/home/tmp, sanitized `Command` with `env_clear`, fixed PATH,
  `HOME`/`TMPDIR` inside sandbox, `SOURCE_DATE_EPOCH=1760313600`, `LANG/LC_ALL=C`, explicit
  allowlist (`allow_env`) and environment snapshot; timeout control for build scripts.
- `ProcessApi`/`ChildProcess`: spawn with piped stdin/stdout/stderr, write stdin/close,
  read stdout, timeout-aware wait that kills timed-out children, stderr/stdout capture and
  process exit reporting; `run_build_script` uses isolation timeout.
- `run_parallel`: bounded 1..=64 scoped threads with cooperative cancellation (`AtomicBool`)
  and deterministic index-ordered results.
- `AnonymousRegion`: zeroed page-bounded region with read/write bounds checking and stats; host
  heap-backed implementation (native page-table mapping listed as a platform gap).
- `compile_rust_fixture` + `fixtures/build_fixture.rs`: compiles a standalone Rust multi-process
  fixture with `rustc` under clean build isolation; fixture coordinator spawns two worker
  subprocesses over stdin/stdout pipes with threads, writes per-worker artifacts under the
  sandbox, verifies and merges `dist/build.txt`, records worker PIDs, and emits deterministic
  `HOST_FIXTURE status=pass workers=2 artifacts=2 env_leak=0 epoch=1760313600 ... digest=...`.
  Build-script mode (`script <delay_ms>`) confirms env-secret blocking and timeout termination.

## Platform Gaps

See [PLATFORM_GAPS.md](PLATFORM_GAPS.md) for the honest gap list versus a complete native AuxOS
Rust host std port.

## Verification

```sh
./build/verify.py verify-host --out-dir target/verify-out/HOST
cargo +stable clippy -p auxos-host --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-host --offline --locked -- --nocapture
```

Prints:

```
HOST_DRILL status=pass process_pipes=1 threads=1 file_sandbox=1 vm_pages=1 build_isolation=1 clean_checkout_multiprocess_fixture=1 env_secret_blocked=1 timeout_kill=1 deterministic_fixture=1
```

## Temporary Scaffolding / Removal Plan

The host crate currently binds to macOS host OS process/thread/file APIs with clean environment
and path-confined sandboxing; no network namespace, OS-level filesystem jail, or AuxOS native
`mmap`/process syscalls are enforced yet. Once native AuxOS `std`/sysroot and the supervised
IO/process services exist, replace `ProcessApi`, `SandboxFs`, and `AnonymousRegion` internals
behind the same interfaces, rerun the clean-checkout multi-process fixture and isolation tests,
and close the listed platform gaps.
