# Contributing to AuxOS

AuxOS follows a dependency-driven, evidence-gated engineering process defined in [planning/AuxOS-Roadmap.md](planning/AuxOS-Roadmap.md) (sections 17–19) and [planning/START-HERE.md](planning/START-HERE.md).

## Execution Workflow

1. **Check task readiness**: Run `python3 planning/ready.py --state planning/state.json` and `python3 planning/ready.py --show <ID>` to confirm prerequisites and acceptance criteria.
2. **Isolate work**: Keep changes scoped to the task's ownership path. Serialize edits to shared interfaces and root workspace files through a single integrator.
3. **Implement with tests first**: Write failing positive, negative, and recovery tests that cover both the task acceptance text and applicable roadmap/scorecard rules. Resolve discrepancies by preserving the stronger requirement and documenting the choice.
4. **Verify offline and cleanly**: Run `./build/verify.py` (and subsystem harnesses) with zero network access, isolated target/output directories, `cargo fmt --check`, and `cargo clippy -- -D warnings`.
5. **Independent evaluation**: A reviewer independent of the implementation checks a clean revision, raw logs, binary hashes, and compiled feature flags before updating `planning/state.json`.

## Code and Safety Standards

- **Zero tech debt**: Solve the exact task without speculative hooks, dead code, `TODO`/`FIXME` comments, or placeholder implementations.
- **Reviewed `unsafe` Rust**: Every `unsafe` block requires a `// SAFETY:` comment stating the memory, lifetime, and concurrency invariants. `clippy::undocumented_unsafe_blocks` and `unsafe_op_in_unsafe_fn` are denied at the workspace level.
- **No mocks in production builds**: Keep test doubles, mock approvers, and fault-injection triggers strictly outside release build graphs.
- **Explicit hardware honesty**: Label simulated or emulated tests clearly. A simulator never satisfies a physical hardware gate.

## Architecture Decision Records (ADRs)

Every durable decision covering a kernel object, task protocol, storage format, display boundary, build contract, or model interface requires an ADR in `docs/adr/` containing:

- **Problem**: The concrete constraint or risk being resolved.
- **Decision**: The chosen mechanism and scope.
- **Rejected alternatives**: Credible options considered and why they were not chosen.
- **Invariant**: The exact property that must remain true.
- **Verification method**: Automated command or test proving the invariant holds.
- **Migration trigger**: Explicit condition under which a successor should revisit or replace the choice.

## Interface Stability and Temporary Adapters

- Do not declare an interface stable until it has at least two consumers, migration fixtures, downgrade tests, and a documented removal plan for deprecated forms.
- Every temporary adapter or exception must record an owner, an expiry gate, and a deletion test. Expired exceptions fail the build.
- Every privileged change must document new rights, memory and failure exposure, recovery behavior, and proof impact; an independent reviewer may block shipment.
