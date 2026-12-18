# ADR-0007: Kernel Capability Derivation, Generations, Branch Revocation, and Deferred Reclamation

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `CAPS` (Release 0)
- **Owners**: Kernel & Capability Architecture

## Problem

`IPC` established a fixed-capacity kernel authority state machine and bounded transfer
protocol. `CAPS` must expose the kernel capability semantics directly and prove across
10,000 seeded histories that derivation attenuates rights, delegation depth is bounded,
generation/slot reuse never resurrects stale handles, branch revocation blocks all
descendants without harming siblings, in-flight queued transfers are handled, and
reclamation is deferred to an explicit ordered operation. It must also integrate with
the running kernel and avoid a second divergent implementation of capability rules.

## Decision

1. **Single capability authority core with a kernel-facing facade (`kernel/caps`)**:
   - `auxos-kernel-caps` is `#![forbid(unsafe_code)]` and
     `#![cfg_attr(not(test), no_std)]`; it owns a `CapabilitySpace` wrapping the
     `auxos-kernel-ipc` authority tables rather than duplicating rules. The facade
     exposes explicit kernel operations `derive`, `copy`, `move_handle`, `close_handle`,
     `revoke`, `reclaim_revoked`, and `admit`, plus `retired_slot_count`,
     `handle_grant_revoked`, `revocation_progress`, and `pending_revocations`.
   - `kernel/ipc` exposes read-only observation helpers (`retired_slot_count`,
     `handle_grant_revoked`, `revocation_progress`, `pending_revocation_count`) used by
     the facade, differential tests, and the kernel self-test; no transitions were added
     outside the `SPEC` operation set.
2. **Derivation, attenuation, and depth**:
   - `derive` requires `DERIVE` on the source, rejects rights not a subset with
     `RightsEscalation`, increments depth along the recorded parent lineage, refuses at
     `max_delegation_depth` with `DelegationDepthExceeded`, and bounds grant capacity.
   - `copy`/`move` require `TRANSFER`; `move` bumps the source slot generation through
     `free_slot_at` and installs the same grant at a fresh slot without changing rights.
3. **Generation validation and slot reuse**:
   - Slots track `highest_issued`; freeing a handle increments the next generation or
     permanently `Retired`s at `max_generation`. Stale handles return
     `StaleGeneration` (or `SlotRetired`), never aliasing a newer occupant; reserved
     slots do not consume a generation until committed, and `Move`/`Receive` never leave
     both source and destination live simultaneously.
4. **Branch revocation and deferred reclamation**:
   - `revoke` marks the selected grant node revoked at one monotonic epoch and creates a
     pending `RevocationReceipt`; descendant resolution fails `GrantRevoked` while
     sibling branches to the same object continue to admit/copy/send.
   - `reclaim_revoked` advances epoch, purges queued transfers whose payload or send
     endpoint branch is revoked (restoring `PendingMove` sender ownership before freeing
     revoked slots), frees/retires every revoked occupied slot, increments receipt
     counters, and stamps `reclaimed_at` on all pending receipts. Receiving an in-flight
     message through a revoked branch yields `TransferRejectedRevoked` and restores
     ownership rather than delivering.
5. **Kernel integration and differential verification**:
   - The production freestanding kernel depends on `auxos-kernel-caps` and runs a CAPS
     self-test during bring-up, emitting deterministic
     `AUXOS_CAPS_SELFTEST status=pass derive=attenuated escalation=rejected depth=bounded
     generation=stale slot=retired revoke=branch sibling=valid reclaim=deferred`.
   - `kernel/caps/tests/model_agreement.rs` replays the 10,000 published seeded histories
     (640,000 transitions) through `CapabilitySpace`, asserts exact `SPEC` outcome/error/
     epoch agreement, reproduces the published FNV-1a64 digest `469e542c9397061a`, and
     matches every published coverage counter: 371,672 accepted / 268,328 rejected,
     121 generation retirements, 21,007 revocations, 13,773 reclaimed receipts, 205
     in-flight revocations rejected, 1,876 receiver-death rolled-back messages, 13,359
     cancels, 13,702 sibling budget denials, 14,081 stale-generation denials, 69,353
     post-revoke denials, and 1,811 escalation denials. It also records zero accepted
     requests targeting handles in a revoked branch.

## Rejected Alternatives

- **Implementing a second capability table inside `kernel/caps`**: Rejected; two copies
  of generation/revocation logic would drift from IPC and the model. The facade keeps one
  authority core and adds explicit capability-facing operations and observations.
- **Immediate synchronous revocation that frees slots at `Revoke`**: Rejected because the
  roadmap separates admission revocation (ordered at one epoch) from deferred reclamation
  (separate completion step). Immediate freeing would break in-flight ownership and
  receipt accounting; `ReclaimRevoked` performs that work at a later epoch.
- **Reusing freed slot indices without generation bumps**: Rejected; stale handles would
  alias new grants. Monotonic slot generations with retirement on wrap are verified across
  the seeded corpus (`121` observed retirements).
- **Reporting model agreement from a stored digest without replaying operations**:
  Rejected; the test steps every trace operation through `CapabilitySpace` and compares
  each result and epoch before updating the digest, so a single disagreement fails.
- **Using `spec/authority` directly in kernel builds**: Rejected; the reference model uses
  `alloc` and is a dev-dependency oracle only, while the kernel uses fixed-capacity
  no-heap tables.

## Invariant

- Rights never increase along a derivation/copy lineage; child rights are a subset of the
  source grant's rights and depth increases by exactly one per delegation edge.
- No operation admitted after a branch revocation succeeds through any descendant of that
  branch while it remains revoked; unrelated sibling branches remain fully usable.
- A retired slot is never resurrected, and any handle with a generation lower than the
  slot's next/accepted generation is rejected as stale/retired.
- Revocation admission and deferred reclamation are distinct ordered events: receipts are
  pending between `Revoke` and `ReclaimRevoked`, and reclamation completes/purges/frees at
  a strictly later epoch.
- Kernel, facade, and `SPEC` model agree on every outcome, error, and epoch across the
  published 10,000-history corpus.

## Verification Method

- `./build/verify.py verify-caps --out-dir target/verify-out/CAPS`
  - `auxos-kernel-caps` fmt/clippy `-D warnings`, 4 capability contract tests
    (attenuation/depth, generation/slot reuse/retirement, branch revocation + sibling
    independence + deferred reclamation + in-flight purge, revoked in-flight receive), and
    2 differential model-agreement tests (10,000 histories, published coverage counters,
    digest equality, zero post-revoke accepted requests).
  - Boot workspace fmt and nightly kernel clippy `-D warnings`.
  - `boot/qemu/run_caps_test.py` builds production artifacts offline `--locked`, checks
    production isolation, boots QEMU, and requires the exact `AUXOS_CAPS_SELFTEST` record.
- `./build/verify.py verify-r0` reruns CAPS, IPC, VM, BOOT, and remaining Release 0 gates.
- `kernel/caps/README.md` documents the facade, invariants, and reproduction commands.

## Migration Trigger

Revisit this ADR when:
- `SERV`/`SURFACE` add Ring-3 capability syscalls that must load/store capability tables
  per process and copy handles between process-local slots with transfer capabilities.
- `SMP` requires cross-core revocation epochs, generation atomics/TLB shootdown, and
  parallel deferred reclamation completion tracking.
- `PROOF` mechanizes attenuation/post-revoke admission and refinement for concurrent
  transfers, at which point the `SPEC`/kernel transition correspondence becomes a proof
  obligation rather than differential replay.
- `AGENT`/`SHARE` add checkpointed task trees, where live grants are reissued rather than
  serialized and lineage depth/quota bounds span restarts.
