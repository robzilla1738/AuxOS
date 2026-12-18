# PROOF Assumptions, Unsupported Cases, and Open Claims

This file is mirrored in `definitions.json` and rechecked by `recheck.py` against the pinned
definitions and pinned Z3 checker.

## Assumptions

1. The pinned definitions are the exact source files listed in `definitions.json`
   (`spec/authority`, `kernel/ipc`, `kernel/caps`, `kernel/smp`); any source change requires
   re-pinning and rechecking all proof artifacts.
2. SMT bitvectors use the exact `u8`/`u16`/`u32`/`u64` widths from the Rust types. Checked
   arithmetic preconditions prohibit overflow before budget addition; epoch increments are
   modeled as fixed-width bitvector additions.
3. Grant lineage depth is bounded by `Bounds.max_delegation_depth`; `revocation.smt2` checks
   the representative four-grant tree of depth <= 2 and `refinement_admit.smt2` checks a
   bounded two-level ancestor budget chain (the ancestor loop is homogeneous and generalizes
   to longer chains).
4. Both `SPEC` and kernel authority transitions are deterministic and side-effect-free on
   failed operations; grant existence is assumed for a resolved grant in the refinement
   proof.
5. The concurrent-transfer extension assumes every authority operation linearizes atomically
   at a single authority lock boundary (as in the SMP live kernel `AUTH_STATE` spinlock) and
   that revoke/transfer decisions observe one total epoch order.
6. No hardware memory model, compiler optimization, cache coherence, or actual spinlock
   implementation refinement is assumed by the SMT proofs.

## Unsupported Cases

- Unbounded/general-tree quantified proof for arbitrary grant counts and arbitrary depth
  beyond the published bounded shapes (structural induction is not mechanized in Z3 5.5.0).
- Lock-free or non-atomic concurrent implementations, weak-memory reordering, TLB shootdown
  races with authority revocation, and direct userspace capability-table access.
- Kernel implementation refinement beyond `Admit` (Derive/Copy/Move/CloseHandle/Send/Receive/
  Revoke/ReclaimRevoked are covered by executable differential tests, not each individually
  proved in SMT).
- Numeric epoch wrap, allocator/layout behavior, hardware faults, and side channels.

## Open Claim (Unproven Concurrency Claim)

`concurrent_transfer_weak_memory_refinement` — **status: open**. Only the conditional
atomic-linearization argument is mechanized in `concurrent_transfer.smt2`. Full refinement of
the actual SMP spinlock implementation under the x86-64 memory model, arbitrary concurrent
interleavings, lock-free alternatives, and cross-core epoch propagation remains unproven and
is intentionally listed as open rather than claimed.
