# AuxOS Release 4 — Agent Patch Pipeline (`services/evolution`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity, deterministic
software pipeline implementing task **PATCH**: isolated branch patch proposals, independent
tests, authority diffs and denial, evaluator-change detection, reproducible canonical builds,
owner-only approval/signing with test keys, and staged activation, rollback and user-data
preservation. It uses only workspace crates: `auxos-storage-service` (**STORE** encrypted
branches/objects), `auxos-identity-service` (principal/key identifiers and reviewed crypto
`hmac_sha256`) and `auxos-boot-handoff` SHA-256; `auxos-block-service` supplies the
`BlockDevice` bound. There are no external crates.

## Software Fixture Scope (Important)

This crate is a **bounded deterministic software model**, not a real compiler, package
deployer, hardware update system or production signing service:

- The "build" streams a canonical image digest over pinned recipe metadata plus the branch
  `source` and `authority` files twice; it models reproducible builds and does not compile or
  execute native code.
- "Independent tests" evaluate bounded checks (`NonEmpty`, `Contains`, `NotContains`) over
  branch file contents with the pipeline-owned evaluator pinned by digest; they are not a
  sandboxed process runner.
- Activation/rollback operate on in-memory pipeline version slots over durable STORE
  branches; no boot slot, firmware or deployment target is modified.
- Owner signing uses **deterministic test keys only** from
  `fixtures/test_keys.json` (`TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`) and symmetric
  HMAC-SHA256 via `auxos_identity_service::crypto`; it is not a production asymmetric
  signature scheme, hardware-backed key, or real owner identity. `fixtures/dry_run.json`
  labels the deterministic dry-run scenario `SOFTWARE_FIXTURE_NOT_FOR_DEPLOYMENT`.

## Public API

- **Fixture constants**: `EVOLUTION_DOMAIN = 2`, tracked object names `SOURCE_NAME`
  (`source`), `EVALUATOR_NAME` (`evaluator`), `AUTHORITY_NAME` (`authority`), data-branch
  user data `USER_DATA_NAME` (`data`), `MAX_FILE_BYTES = 384`, `MAX_PATCH_EDITS = 2`,
  `MAX_AUTHORITY_GRANTS = 8`, `MAX_TESTS = 4`, `BUILD_RECIPE`.
- **Pipeline (`EvolutionService`)**:
  - `EvolutionService::new(store, policy, owner_key, tests)` validates a distinct
    `domain`, `base_branch`, `data_branch` and `owner` (`PipelinePolicy`), requires the base
    and data branches, pins the base branch digest, evaluator digest, base authority
    manifest and trusted `TestSuite`, and records the base reproducible build as generation
    `0` active. `empty` test suite or invalid base/evaluator/authority fails closed.
  - `propose_patch(&mut store, PatchProposal { author, isolated_branch, edits }) -> ProposalRecord`:
    verifies base freshness, rejects an existing/non-isolated branch, pre-checks STORE object
    capacity, clones base to the isolated branch, and applies bounded `FileEdit`s by renaming
    existing objects to reserved `_evold0`/`_evold1` names and putting the new contents;
    edits targeting those reserved names are rejected (`InvalidPatch`). Base and user-data
    branches are never mutated. The returned record binds author, branches, edit count and
    canonical `branch_digest`.
  - `review_proposal(store, &ProposalRecord) -> ReviewedCandidate`: recomputes proposal and
    branch freshness; denies `StaleProposal` (including a missing isolated branch),
    `NoChanges`; checks the candidate `evaluator` file equals the pinned digest
    (`EvaluatorModified`); parses the candidate `authority` manifest and denies
    `AuthorityEscalation`; runs the pipeline-owned independent tests (`TestsFailed` if any
    fail); runs the reproducible build; and returns a `ReviewedCandidate` containing
    authority diff, test report, build record, evaluator digest and `candidate_digest`
    binding all fields.
  - `build_branch(store, domain, branch) -> BuildRecord`: two independent image derivations
    must yield identical digest/length (`reproducible = true`, `rebuilds = 2`,
    `recipe_digest`); mismatch fails with `BuildNotReproducible`.
  - `run_independent_tests(...) -> TestReport`: refuses missing/changed evaluator
    (`EvaluatorModified`), evaluates the fixed `TestSuite` against branch files, and emits
    per-test `name_digest`/`passed` outcomes plus counts and a canonical `report_digest`
    bound to suite, evaluator and branch digests.
  - `approve_owner(store, &ReviewedCandidate, approver) -> OwnerApproval`: denies
    `SelfApprovalDenied` when `approver == candidate.author` (before owner check), denies
    `NotOwner` for any other non-owner principal, revalidates the candidate and store
    freshness, then signs the canonical domain-separated message
    (domain/owner/key id/candidate digest/image digest) with HMAC-SHA256 using the test key.
  - `verify_approval(store, &ReviewedCandidate, &OwnerApproval) -> Result<(), EvolutionError>`:
    enforces anti-self-approval, owner identity, key id, candidate/image binding, constant-
    time signature check (`InvalidSignature`/`ApprovalMismatch`) and full candidate freshness
    validation (`StaleCandidate`, `EvaluatorModified`, `AuthorityEscalation`, `TestsFailed`,
    `CandidateMismatch`).
  - `stage(&store, &ReviewedCandidate, &OwnerApproval) -> StageReceipt`: requires valid
    approval and no pending stage; records the approved candidate as staged without changing
    `active`; verifies user-data digest before/after (`data_preserved`).
  - `activate(store) -> ActivationReceipt`: requires a staged version, re-verifies staged
    and active branches/builds in STORE, moves previous `active` to `rollback`, makes staged
    active, increments generation, and confirms user-data digest unchanged.
  - `rollback(store) -> RollbackReceipt`: requires no pending stage and retained rollback,
    re-verifies rollback branch/build, restores it as active, clears rollback, and confirms
    user-data digest unchanged (including new user data written after activation).
  - `status() -> PipelineStatus`: exposes active/staged/rollback `VersionRecord`s and next
    generation. `base_digest`, `evaluator_digest`, `suite_digest` expose pinned material.
- **Authority model**: `AuthorityGrant { capability, rights }`, canonical sorted
  `AuthoritySet`, binary format `AUXAUTH1` (8 bytes) + count (u8) + entries
  (`capability u16 LE`, `rights u8`) via `parse_authority`/`encode_authority`, and
  `compute_authority_diff(base, candidate) -> AuthorityDiff` classifying sorted changes into
  `added`, `removed`, `escalated` (any rights bit not present before), and `reduced`.
  `AuthorityDiff::is_escalation()` is true for additions or expansions; removals/reductions
  are allowed and recorded. `diff_digest` commits the complete diff.
- **Test suite model**: `TestSuite` (owned fixed-capacity up to 4 checks) with
  `TestCheck::non_empty`, `TestCheck::contains`, `TestCheck::not_contains`; `TestReport`
  and `TestOutcome`; `test_suite_digest`.
- **Approval record**: `OwnerApproval { signer, key_id, candidate_digest, image_digest,
  signature }`; `OwnerTestKey::new(owner, key_id, key)` rejects zero values and documents
  key redaction/zeroization on drop; `approval_digest`.
- **Errors**: `EvolutionError` covers storage failures, invalid patches/base/authority/suite/
  owner keys, evaluator modification, authority escalation, failed tests, non-reproducible
  builds, stale proposal/candidate, non-owner/self-approval/invalid signature, stage/rollback
  state errors and data-preservation failure; `Display` names are stable snake_case.

## Invariants

1. **Branch isolation**: proposals only clone `base_branch` to a fresh `isolated_branch`;
   base and data branches are never written by propose/review/stage/activate/rollback. Base
   digest drift fails closed (`BaseDigestMismatch`).
2. **Evaluator protection**: a candidate whose `evaluator` object is missing or differs from
   the base-pinned evaluator digest is denied by both review and independent test execution
   (`EvaluatorModified`), so patches cannot alter the evaluator that judges them.
3. **Authority non-escalation**: every candidate authority manifest is parsed
   deterministically; any added capability or new rights bit is denied
   (`AuthorityEscalation`). The computed `AuthorityDiff` is included in the reviewed
   candidate and committed by `candidate_digest`; reductions are recorded and permitted.
4. **Independent tests**: tests are owned by `EvolutionService` (`TestSuite` passed at
   construction), never supplied by the agent. Report digests bind suite, evaluator and
   branch digests; stage/approve recompute tests from STORE and reject report substitution.
5. **Reproducible build**: `build_branch` performs two image derivations and requires identical
   digest and length; re-approval/stage/activate recompute the build and reject drift.
6. **Owner-only approval / no self-approval**: signing requires the configured owner
   principal, a key id matching the owner test key, and `approver != candidate.author`;
   verification is constant-time over the HMAC and binds candidate and image digests plus
   fresh STORE contents. Agent self-approval and outsider approval fail closed.
7. **Staged activation and rollback**: staging never changes active; activation requires
   current staged/active versions, moves previous active into rollback, and increments the
   generation; rollback restores the retained previous version and clears it. Any branch
   mutation after approval/review is rejected (`StaleCandidate`) before state changes.
8. **User-data preservation**: the separate data branch is never touched by patch,
   activation or rollback transitions; each transition records before/after data digests
   (count plus `data` object digest) and fails closed (`DataPreservationFailed`) if they
   differ. Data written before or after activation remains readable after rollback.

## DRY-RUN Fixture and Verification

`fixtures/test_keys.json` is classified `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION` and contains
deterministic owner/agent/outsider test principals, owner key id, and owner/wrong test key
hex values; `fixtures/dry_run.json` is classified `SOFTWARE_FIXTURE_NOT_FOR_DEPLOYMENT`
with the deterministic base/improved source, evaluator and user-data fixture strings. The
dry-run test seeds STORE domain 2 with branches `10` (base), `30` (data) and isolated `20`,
proposes an improved `source`, reviews independent tests/authority diff/reproducible build,
denies agent self-approval and outsider approval, owner-signs, stages without changing
active, activates, adds new user data, rolls back, and verifies data intact.

```sh
cargo +stable clippy -p auxos-evolution-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-evolution-service --offline --locked -- --nocapture
```

The dry-run test prints:

```
PATCH_DRILL status=pass dry_run=1 isolated_branch=1 independent_tests=1 authority_diff=1 evaluator_denied=1 self_approval_denied=1 owner_sign=1 reproducible_build=1 staged_activation=1 rollback=1 data_preserved=1
```

The contract tests additionally verify: evaluator change denial leaves base/active/data
untouched; authority escalation is denied while reductions/removals are allowed and encoded
manifests reject malformed input; failed tests are denied; builds repeat identically; a
candidate branch mutated after approval or a missing/stale isolated branch is rejected;
reserved `_evold*` edit names and invalid pipeline setup are rejected; approval binding
(owner/key id/candidate/image digest tampering) and unauthorized direct test runs fail
closed; and active/rollback branch tampering is rejected without changing pipeline state.

## Bounded Model Limits / Removal Plan

This scaffolding deliberately lives in one `no_std` service with fixed STORE limits:
base branches hold `source`, `evaluator`, `authority` (3 objects), so replacing a file keeps
the old object under reserved `_evold0`/`_evold1` and consumes the 4th object slot; at most
one replacement file per branch is practical, and `MAX_PATCH_EDITS = 2` allows additions
only while `base_count + edits <= MAX_OBJECTS`. `TestCheck` patterns are bounded to 32 bytes;
the image build handles only `source` + `authority` with the pinned test recipe.

On Release 4 integration (real compiler/sandbox toolchain, service-update slots and
owner-controlled KEYS hardware signing), retain the public contracts (isolated proposal
digests, evaluator-denial and suite ownership, authority diff/escalation denial, reproducible
image digest binding, owner-only approval transcript and staged/rollback/data invariants) and
replace: the canonical digest build with real clean rebuilds in isolated environments; the
check runner with an independent sandboxed test executor; the HMAC test key with owner-held
asymmetric signing through `services/identity` and hardware-backed key storage; and the
in-memory activation slots with real staged update/rollback slots that never touch the data
branch. Remove `fixtures/test_keys.json` deterministic material from production builds and
keep only generated per-test ephemeral keys in isolated fixtures; delete `fixtures/dry_run.json`
model strings when the native compiler fixture replaces the software dry run.
