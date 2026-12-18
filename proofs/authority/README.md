# AuxOS Release 4 — Mechanized Authority Proofs (`proofs/authority`)

Task **PROOF** provides machine-checked SMT-LIB2 proof artifacts for attenuation and
revocation of the executable authority model, a concrete handle-operation refinement proof
(`Admit`), and a bounded concurrent-transfer atomic-linearization extension, all pinned to
exact source definition hashes and rechecked with a pinned Z3 5.5.0 binary.

## Artifacts

- `definitions.json` — pinned definition hashes (`spec/authority`, `kernel/ipc`,
  `kernel/caps`, `kernel/smp`), extracted rights/slot-state/error definitions, required source
  anchors, proof artifact hashes/obligations, Z3 version/binary hash, assumptions, unsupported
  cases, and open claims.
- `attenuation.smt2` — 9 obligations: derived child attenuation, three-step transitive chain,
  escalation rejection, bounded depth for derive/copy/bootstrap, transfer Copy/Move rights
  preservation, and rights-mask identity.
- `revocation.smt2` — 9 obligations: revoke precondition/rerevoke atomicity, branch +
  descendant revocation, post-revoke admission denial, sibling/root independence, deferred
  reclamation later epoch, revoked in-flight transfer ownership restoration, and transfer
  ownership conservation.
- `refinement_admit.smt2` — 5 obligations: kernel `KernelAuthority::op_admit` decision and
  post-state equivalence to `spec/authority` `Admit` over symbolic task/slot/generation/
  rights/revocation/overflow/two-level budget inputs, accepted-handle safety, overflow
  precedence, and exact limit boundary.
- `concurrent_transfer.smt2` — 8 obligations: atomic Send Move conservation/failure
  atomicity, revoked receive rejection/restoration, no post-revoke delivery, cancel/kill
  rollback, two-sender capacity-1 race single winner, revoke-vs-receive linearization in both
  orders, and three-step ownership conservation.
- `ASSUMPTIONS.md` — human-readable assumptions, unsupported cases, and the open concurrency
  claim.

## Recheck

```sh
./build/verify.py verify-proof --out-dir target/verify-out/PROOF
python3 -B proofs/authority/recheck.py --report target/verify-out/PROOF/proof-recheck.json
```

The rechecker verifies every pinned source and proof artifact SHA-256, extracts Rights bits /
SlotState / ModelError definitions from the pinned sources and checks them against the
manifest and SMT constants, validates the required source anchors, locates the pinned Z3
binary (sha256 and version checked), runs every SMT obligation, and requires every one to be
`unsat`. It prints:

```
PROOF_DRILL status=pass obligations_checked=31 pinned_definitions=10 proof_artifacts=4 z3=5.5.0 open_concurrency_claims=1
```

## Scope & Open Concurrency Claim

The SMT proofs cover the pinned abstract model, a concrete `Admit` refinement, and bounded
atomic-linearization concurrent-transfer properties. The full claim that the actual SMP
spinlock implementation refines the concurrency model under the x86-64 memory model and all
interleavings remains **open** and is recorded in `ASSUMPTIONS.md` / `definitions.json`
rather than claimed as proved. Unsupported cases are listed in `ASSUMPTIONS.md`.
