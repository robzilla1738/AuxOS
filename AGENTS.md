# AuxOS Engineering Rules (`AGENTS.md`)

AuxOS is a capability-based Rust microkernel operating system with isolated services, a Rune desktop, and bounded agent execution. Read `planning/START-HERE.md`, `planning/AuxOS-Roadmap.md`, and `planning/auxos.graph.json` before making architectural or task-level changes.

## 1. Trust Boundaries

- **Kernel (`boot/`, `kernel/`)**: `no_std` Rust with reviewed assembly boundaries. Owns address spaces, page frames, threads, scheduling contexts, IPC endpoints, notifications, interrupt routing, capability tables, and device memory mappings. No model logic, file formats, or desktop policy belong in the kernel.
- **System services (`services/`)**: Separate restartable processes with attenuated handles. Drop surplus authority at bootstrap.
- **Human control (`ui/`)**: Protected approval surfaces and input routes remain owned by the compositor/input router and never depend on agent-generated markup or synthetic input.
- **Untrusted components (`runtime/`)**: Isolated processes (Wasm components or native Rust workers) behind identical service protocols.
- **Two published TCBs**:
  - *Memory isolation TCB*: loader, kernel, hardware, and DMA/IOMMU configuration.
  - *Approval integrity TCB*: input path, prompt renderer, policy evaluator, and effect executor.
  - Every privileged change must document its impact on rights, failure exposure, recovery, and proofs.

## 2. Evidence and Verification Discipline

- Treat `planning/AuxOS-Roadmap.md` as design intent and `planning/auxos.graph.json` as the dependency graph. Repository code and executed test results determine what is actually implemented.
- **Do not alter** the 7 verbatim handoff files in `planning/` (`START-HERE.md`, `AuxOS-Roadmap.md`, `AuxOS-Roadmap.pdf`, `auxos.graph.json`, `state.empty.json`, `ready.py`, `test_ready.py`).
- **Separate implementation from evaluation**: Never record a `passed` entry in `planning/state.json` for your own implementation. Independent verification on a clean revision must sign off first.
- **Honest environment labeling**: Never mark a physical-hardware test complete using emulation or simulation. Record missing hardware or dependencies explicitly.
- **Isolated outputs**: Write verification logs, reports, and temporary build directories under `target/verify-out/<TASK_ID>/` or temporary directories — never pollute tracked source directories.
- **Single verification entry point**: Run `./build/verify.py verify-base` (or the relevant subcommand) before declaring BASE work ready.

## 3. Clean-Code and Rust/Python Standards

- Solve the exact stated problem with minimal surface area and zero speculative abstractions.
- No dead code, commented-out code, `TODO`/`FIXME` placeholders, debug prints, or stub implementations.
- **Strict Rust lints** (enforced at workspace root): `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`.
- Every `unsafe` block must carry an explicit `// SAFETY:` comment naming the exact memory, lifetime, and concurrency invariants checked.
- Format all Rust code with `cargo fmt` and verify zero warnings under `cargo clippy --offline --locked --all-targets -- -D warnings`.
- Python tooling uses Python 3.10+ standard library only (`python3 -B` to avoid bytecode pollution in the repo).

## 4. No Mocks or Bypasses in Production Builds

- Privileged mocks, placeholder returns, mock approvers, and fault-injection hooks must be strictly excluded from production/release build graphs (gated under test-only harnesses or `#[cfg(test)]`).
- Deployment, release signing, and external publication stay outside routine implementation. Test those paths exclusively with dedicated fixtures and test keys.

## 5. Architecture Decision Records

- Record durable architectural choices under `docs/adr/` with: Problem, Decision, Rejected Alternatives, Invariant, Verification Method, and Migration Trigger (Roadmap section 19).

## 6. Repository and Git Hygiene

- Commit only as repository owner `robzilla1738` (`135086771+robzilla1738@users.noreply.github.com`).
- Never add AI/tool attribution or `Co-Authored-By` trailers to commit messages.
- Stage only your explicitly owned files — never run `git add -A` or `git add .` when concurrent branches or workers share the working tree.
- Never run `git push` unless explicitly instructed by the repository owner.
