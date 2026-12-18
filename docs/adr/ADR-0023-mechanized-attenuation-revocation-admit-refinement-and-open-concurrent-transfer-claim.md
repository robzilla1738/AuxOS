# ADR-0023: Mechanized Attenuation/Revocation Proofs, Concrete `Admit` Refinement, and Open Concurrent-Transfer Claim

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `PROOF` (Release 4)
- **Owners**: Assurance & Formal Methods

## Problem

PROOF requires mechanizing attenuation and revocation for the authority model, proving
refinement for a concrete handle operation, extending the argument to concurrent transfers,
rechecking proof artifacts against pinned definitions, listing assumptions and unsupported
cases, and leaving an unproven concurrency claim open.

## Decision

1. **Pinned SMT-LIB2 proof artifacts with a deterministic rechecker (`proofs/authority`)**:
   - `definitions.json` pins SHA-256 hashes of the exact `spec/authority`, `kernel/ipc`,
     `kernel/caps`, and `kernel/smp` definition sources, extracted Rights bits / SlotState /
     ModelError lists, required source anchors, proof artifact hashes/obligation lists,
     pinned Z3 version `5.5.0` and binary SHA-256, assumptions, unsupported cases, and open
     claims.
   - `recheck.py` validates every pinned source and proof hash, re-extracts Rights bit masks,
     `SlotState` variants, and matching spec/kernel `ModelError` variants from the pinned
     sources, checks required source anchors and SMT rights constants, locates the pinned Z3
     binary, runs every SMT obligation, and requires every echoed obligation to return
     `unsat`. Tampering with a pinned hash fails closed.
2. **Mechanized attenuation and revocation**:
   - `attenuation.smt2` proves 9 obligations over all 8-bit rights/depth combinations:
     single-derive attenuation, three-step transitive attenuation, escalation rejection,
     bounded derive/copy/bootstrap depth, Copy/Move rights preservation, and rights-mask
     identity across `Rights` bit definitions.
   - `revocation.smt2` proves 9 obligations on the pinned bounded branch tree: revoke
     precondition and re-revoke atomicity, branch + descendant effective revocation,
     post-revoke admission denial, sibling/root independence, deferred reclamation strictly
     later epoch, revoked in-flight transfer ownership restoration, and single-token transfer
     ownership conservation.
3. **Concrete refinement for `Admit`**:
   - `refinement_admit.smt2` symbolically models `resolve_handle` (task existence/alive,
     bounds, all five slot states, generation/highest_issued, effective revocation),
     `required.is_empty()`, grant rights, checked-add/limit budget behavior, and epoch update
     for both `spec/authority` and `kernel/ipc::KernelAuthority` `op_admit`.
   - 5 obligations prove decision equivalence, post-state equivalence including atomic
     failure state, accepted-handle safety conditions, overflow precedence, and exact limit
     boundary behavior.
4. **Bounded concurrent-transfer extension and open claim**:
   - `concurrent_transfer.smt2` proves 8 obligations for send/receive/cancel/kill/revoke
     ownership conservation, revoked in-flight rejection/restoration, two-sender queue race
     single winner, revoke-vs-receive both linearization orders, and three-step ownership
     conservation.
   - Assumptions explicitly restrict this to atomic linearization at one authority lock
     boundary (as in the SMP kernel `AUTH_STATE` spinlock). The full concurrency claim that
     the actual spinlock implementation refines this model under the x86-64 memory model and
     arbitrary interleavings (`concurrent_transfer_weak_memory_refinement`) remains **open**
     in `definitions.json`/`ASSUMPTIONS.md` and is not claimed as proved.

## Rejected Alternatives

- **Checking only differential tests without formal artifacts**: Rejected; PROOF requires
  proof artifacts rechecked against pinned definitions, not just execution traces.
- **Hardcoding results or storing only digests**: Rejected; `recheck.py` re-extracts pinned
  definitions and reruns every SMT obligation through the pinned Z3 binary.
- **Claiming full concurrency refinement**: Rejected; only the conditional atomic-
  linearization extension is mechanized; lock implementation/weak-memory refinement and
  unbounded quantified tree arguments are listed as unsupported/open.
- **Unpinned proof checker/model definitions**: Rejected; definition file hashes, Z3 version
  and binary SHA-256, extracted definitions, and artifact hashes are verified before checking.

## Invariant

- Every pinned definition file hash, extracted Rights/SlotState/ModelError definition, source
  anchor, and SMT rights constant matches; any tamper fails closed.
- All 31 SMT obligations across the four proof artifacts return `unsat` under pinned Z3
  5.5.0 with matching binary hash.
- Assumptions and unsupported cases are non-empty and an explicit open concurrency claim
  with status `open` is always reported.

## Verification Method

- `./build/verify.py verify-proof --out-dir target/verify-out/PROOF`:
  - `cargo fmt --all --check`; `cargo test -p auxos-authority-spec -p auxos-kernel-ipc
    -p auxos-kernel-caps -p auxos-kernel-smp --offline --locked`.
  - `python3 -B proofs/authority/recheck.py --report ...` -> `PROOF_DRILL status=pass
    obligations_checked=31 pinned_definitions=10 proof_artifacts=4 z3=5.5.0
    open_concurrency_claims=1`.
  - Negative tampered-manifest check must fail with hash mismatch before any proof passes.
  - Report records all definition/proof hashes, assumptions/unsupported counts, Z3 hashes,
    and the open concurrency claim.
- `verify-r0` includes PROOF with the other verifiers.

## Migration Trigger

Revisit when a modern pinned proof assistant (e.g. Lean/Coq) or updated Z3 is adopted:
translate/retain the pinned definition mapping, mechanize general structural induction over
unbounded grant trees, prove the kernel `Admit` source-level refinement and remaining
operations, and close or refine the open concurrent-transfer weak-memory/spinlock claim.
