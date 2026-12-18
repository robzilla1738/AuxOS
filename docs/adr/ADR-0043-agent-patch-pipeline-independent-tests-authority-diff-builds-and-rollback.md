# ADR-0043: Agent Patch Pipeline — Isolated Branches, Independent Tests, Authority Diff, Reproducible Builds, and Staged Rollback

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `PATCH` (Release 4)
- **Owners**: Agent Evolution & Release Engineering

## Problem

PATCH requires an agent patch evolution pipeline with isolated branch proposals, independent
tests, authority diffs and escalation denial, evaluator protection, reproducible builds,
owner-only/no-self approval, staged activation, rollback, and user-data preservation. Real
compilers/sandboxes, deployment targets, boot slots, firmware, and production signing keys
are unavailable, so the pipeline must be modeled over shared workspace services with honest
fixture scope and explicit limits.

## Decision

1. **Pipeline setup and isolated patch proposals (`services/evolution`)**:
   - `EvolutionService` operates over encrypted `services/storage` branches/objects,
     `services/identity` principals/HMAC primitives, and the `BlockDevice` trait; it
     validates a distinct evolution domain, base branch, user-data branch, and owner,
     pins base branch/evaluator digests and trusted test suite, and records the base
     reproducible build as generation 0 active.
   - `propose_patch` verifies base freshness, rejects existing/non-isolated branches,
     pre-checks object capacity, clones base into the isolated branch, and applies bounded
     `FileEdit`s by renaming old objects to reserved `_evold0`/`_evold1` and putting new
     contents. Base and data branches are never mutated; the proposal record binds author,
     branches, edit count, and canonical branch digest.
   - Review recomputes proposal/branch freshness and rejects stale/unchanged candidates.
     Candidate `evaluator` must match the base-pinned digest (`EvaluatorModified`);
     candidate `authority` manifest is parsed and compared to base authority with any added
     capability or escalated rights bit denied (`AuthorityEscalation`); reductions/removals
     are allowed and recorded in `AuthorityDiff`. `ReviewedCandidate` binds authority diff,
     test report, build record, evaluator digest, and canonical candidate digest.
2. **Independent tests, reproducible builds, and owner-only approval**:
   - Tests are owned by `EvolutionService` (bounded `NonEmpty`/`Contains`/`NotContains`
     checks), never supplied by the agent; missing/changed evaluator refuses test execution.
     Reports bind suite/evaluator/branch digests and six bounded checks; stage/approve
     recompute tests from STORE and reject substitution.
   - `build_branch` performs two independent canonical image derivations over pinned recipe
     metadata, source, and authority files and requires identical digest/length
     (`BuildNotReproducible` on mismatch); approval, stage, activation, and rollback
     recompute builds and reject drift.
   - `approve_owner` denies self-approval (`approver == author`) before owner checks, denies
     non-owners, revalidates candidate/store freshness, and signs a domain-separated message
     binding domain/owner/key id/candidate/image digests with HMAC-SHA256 using the owner
     test key. Verification enforces anti-self-approval, owner/key identity, candidate/image
     binding, constant-time signature check, and full candidate freshness.
3. **Staged activation, rollback, and user-data preservation**:
   - `stage` requires valid approval and no pending stage, records the approved candidate
     without changing active, and checks user-data digest before/after. `activate` requires
     staged state, re-verifies staged/active branches/builds, moves previous active to
     rollback, makes staged active, increments generation, and confirms data preservation.
   - `rollback` requires no pending stage and retained rollback, re-verifies rollback
     branch/build, restores it active, clears rollback, and confirms user-data digest
     unchanged including edits written after activation. Any branch mutation after
     approval/review fails `StaleCandidate` before state changes; preservation failures fail
     `DataPreservationFailed`.
4. **Software fixture scope and limits**:
   - Not a real compiler/package deployer/hardware update/production signing service: the
     "build" hashes canonical metadata and branch source/authority twice (no native code);
     tests evaluate bounded file-content checks (no sandboxed process runner); activation/
     rollback use in-memory version slots over STORE branches (no boot slot/firmware
     mutation). Signing uses `fixtures/test_keys.json`
     (`TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`) with symmetric HMAC, not asymmetric hardware-
     backed owner signing; `fixtures/dry_run.json` is labeled
     `SOFTWARE_FIXTURE_NOT_FOR_DEPLOYMENT`. Fixed STORE branch object limits cap edits.

## Rejected Alternatives

- **Trusting agent-supplied tests or evaluators**: Rejected; tests are service-owned and the
  evaluator is pinned by digest and rechecked at review/test/approve/stage/activate.
- **Allowing authority additions/escalations or bypassing diffs**: Rejected; candidate
  authority is parsed and compared, escalation denies, and diffs bind the candidate digest.
- **Single build or self/outsider approval**: Rejected; two independent derivations must
  match, and only the configured owner different from the author can sign with verification.
- **Mutating active slots/jumping directly to activation**: Rejected; staging is separate,
  activation increments generation and moves previous active to rollback, and rollback is
  explicit.
- **Touching or losing user data during patch/activate/rollback**: Rejected; data branch is
  never mutated and before/after digests are verified across transitions.
- **Claiming real compiler/deployment/hardware signing support from fixtures**: Rejected;
  model scope, test keys, and dry-run classification are explicit.

## Invariant

- Proposals only write a fresh isolated branch cloned from base; base and data branches are
  never modified by propose/review/stage/activate/rollback.
- Evaluator digest equals pinned base; candidate authority cannot add capabilities or rights
  bits; test reports bind suite/evaluator/branch; builds are reproducible across two
  derivations.
- Owner approval requires configured owner/key, denies self-approval, signs candidate/image
  digests, and rechecks candidate freshness; any post-approval branch mutation fails closed.
- Staging never changes active; activation/rollback move retained versions correctly and
  preserve user-data branch digests (checked before/after); all failures leave state intact.

## Verification Method

- `cargo +stable clippy -p auxos-evolution-service --all-targets --offline --locked -- -D warnings`
  and `cargo +stable test -p auxos-evolution-service --offline --locked -- --nocapture`
  exercise the dry-run scenario (proposal, independent tests, authority diff, evaluator
  denial, self/outsider approval denial, owner signing, reproducible build, staging,
  activation, rollback, data preservation) and evaluator/escalation/test/build/staleness
  negatives, printing
  `PATCH_DRILL status=pass dry_run=1 isolated_branch=1 independent_tests=1 authority_diff=1 evaluator_denied=1 self_approval_denied=1 owner_sign=1 reproducible_build=1 staged_activation=1 rollback=1 data_preserved=1`.
- `./build/verify.py verify-patch --out-dir target/verify-out/PATCH` runs the pin-gated PATCH
  verification suite (integration wiring in the root verifier).
- Real compilation/sandboxing/deployment/firmware/signing qualification is not claimed.

## Migration Trigger

When real compiler/sandbox toolchain, service-update slots, and owner-controlled
hardware-backed signing/config exist: retain public contracts (isolated proposal digests,
evaluator-denial and service-owned suite, authority diff/escalation denial, reproducible
image digest binding, owner-only approval transcript, staged/rollback/data invariants) and
replace canonical hash builds with real clean rebuilds in isolated environments, content
checks with an independent sandboxed test executor, HMAC test keys with owner-held
asymmetric signing and hardware key storage, and in-memory activation slots with real
staged update/rollback slots that never touch the data branch. Remove test-key/dry-run
fixtures from production builds; keep dry-run/contract tests isolated.
