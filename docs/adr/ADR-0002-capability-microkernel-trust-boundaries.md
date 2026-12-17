# ADR-0002: Capability Microkernel Trust Boundaries

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `BASE` (Release 0 architectural baseline)
- **Owners**: Kernel & Security Architecture

## Problem

An operating system that runs concurrent user work alongside autonomous agents must enforce strict resource budgets, private storage branches, and revocable authority even when an agent, planner, driver, or desktop component is buggy or hostile. Monolithic kernel designs or ambient-authority POSIX permission models make it difficult to bound delegation depth, isolate device DMA, or prove that revoking an agent branch closes all future admissions without tearing down unrelated work.

## Decision

Adopt a capability-based Rust microkernel boundary as defined in `planning/AuxOS-Roadmap.md` (sections 04–10):

1. **Minimal `no_std` microkernel**:
   - Owns only address spaces, physical page frames, threads, scheduling contexts, bounded IPC endpoints, notifications, interrupt routing, per-process capability tables, and device memory/IOMMU mappings.
   - Exposes a small, versioned syscall surface. Model choice, file formats, storage semantics, networking, and desktop layout live in replaceable user-space processes.
2. **Process-local, generation-checked handles**:
   - Capabilities are process-local slot indices paired with monotonic generations, object references, and rights bitmasks. Raw integer handles carry no authority across processes.
   - Delegation requires explicit rights (`DERIVE` / `TRANSFER`), strictly attenuates rights (`child ⊆ parent`), bounds lineage depth, and reserves target IPC capacity atomically before committing transfers.
3. **Separation of admission revocation from execution quiescence**:
   - Revoking a grant branch invalidates the lineage at a single ordered epoch so no subsequent admission or queued in-flight transfer through that branch succeeds.
   - Asynchronous reclamation (parking threads, unmapping pages, TLB shootdowns, draining/resetting devices, zeroing memory before reuse) is tracked as a separate completion record; devices that cannot confirm quiescence are quarantined.
4. **Two orthogonal contracts**:
   - The kernel enforces rights on local kernel objects.
   - User-space services enforce versioned task contracts (principal, purpose, inputs, budgets, approvals, receipts) so planner or model changes never require new syscalls.
5. **Dual TCB accounting ("trust follows the claim")**:
   - Publish separate TCB lists per build for *memory isolation* (loader, kernel, hardware, DMA/IOMMU) and *approval integrity* (input path, protected prompt renderer, policy evaluator, effect executor).

## Rejected Alternatives

- **Linux-based container/sandbox appliance**: Rejected because ambient POSIX namespaces, cgroups, and shared monolithic driver/graphics stacks do not provide first-class revocable capability lineages, bounded per-task resource accounting across IPC, or clean separation of trusted input/approval paths from the shell.
- **Embedding planner/task policy inside the kernel**: Rejected because model and intent protocols evolve rapidly; placing policy in kernel space would inflate the memory-isolation TCB and require kernel changes for workflow evolution.
- **Language-only (Wasm-only) isolation without OS address spaces**: Rejected because native drivers, latency-sensitive tools, and model engines require hardware page-table and IOMMU enforcement; Wasm components complement rather than replace process isolation.

## Invariant

- Rights never increase along any delegation lineage (`rights(child) ⊆ rights(parent)`).
- No call or queued transfer admitted after a branch revocation epoch succeeds through that branch, while unrelated sibling branches to the same object remain valid.
- Every `unsafe` block in the kernel and privileged services documents its exact memory, lifetime, and concurrency invariant and is excluded from silent bypasses.
- Approval surfaces and policy enforcement never depend on untrusted or agent-generated UI markup.

## Verification Method

- Executable authority state-machine model (`SPEC` in `spec/authority/`) checking invariants across bounded exhaustive search and 10,000+ seeded histories, plus deliberate fault-injection counterexamples.
- Trace-equivalence comparison between the `SPEC` model and native kernel implementations in `IPC`, `CAPS`, and `SMP` (`G0` and `G1` gates).
- Workspace lint enforcement (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`) from `BASE` onward.

## Migration Trigger

Revisit this ADR if:
- Hardware qualification (`BOARD`, `DMA`, `GPU`, `NPU`) reveals that a target accelerator cannot enforce isolated contexts or safe reset, forcing exclusive device scheduling or hardware re-selection (Roadmap section 19).
- Formal verification (`PROOF`, Release 4) identifies syscall or IPC transfer semantics that must be simplified to achieve mechanized refinement for concurrent transfers.
