# ADR-0016: Direct Notes-to-Draft Actions, Restricted Host-Language Adapter, Stale-Source Binding, and Local Transactions

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `DIRECT` (Release 1)
- **Owners**: Actions & Automation

## Problem

DIRECT requires one structured notes-to-draft intent, a direct control path, a restricted
host-language adapter, and a local transactional executor. Both routes must produce the same
approved branch diff; changing the source after planning must invalidate the stale plan; and
the action must remain deterministic/usable with all models offline.

## Decision

1. **Two routes, one planner/digest contract (`services/actions/src/lib.rs`)**:
   - Structured route: `NotesToDraftIntent { base_branch, target_branch,
     Template::Standard }` -> `plan_structured_intent`.
   - Direct control route: `DirectControl { script }` -> `parse_restricted_script` ->
     `plan_direct_control`, using the same `build_plan`.
   - Both compute SHA-256 source digest over STORE branch `base_branch` object `source`,
     deterministic bounded draft bytes, draft digest, and canonical `plan_digest`; plans are
     equal and `model_required=false`.
2. **Restricted host language adapter**:
   - Only exact single-space-separated ASCII scripts of the form
     `notes_to_draft base=<decimal u16> target=<decimal u16> template=standard` (<=96 bytes) are
     accepted. Allowed characters are ASCII alphanumerics, `_`, `=`, and single spaces.
   - Undeclared commands (`exec`, etc.) return `UndeclaredOperation`; extra/duplicate/missing
     keys, non-decimal numbers, unsupported templates, zero/equal branches, metacharacters,
     newlines, double/leading/trailing spaces, and non-ASCII return explicit errors. No host
     process spawning, dynamic evaluation, filesystem, or network capability exists.
3. **Draft generation and bounded buffers**:
   - Source notes must be nonempty valid UTF-8 without NUL and <=128 bytes; STORE objects larger
     than the source buffer return `SourceTooLarge`; missing objects/branches return
     `SourceMissing`. Drafts use the fixed offline template
     (`# Draft\n\n<notes>\n\nGenerated offline by auxos.actions.v1\n`), bounded to <=320 bytes
     (`DraftTooLarge` beyond bounds).
4. **Approval and stale-source invalidation**:
   - `Approval::for_plan` binds `plan_digest`, `source_digest`, nonzero approver, and approval
     tick. `execute_transaction` rejects mismatched/tampered approvals (`ApprovalMismatch`),
     re-reads the base source object, and rejects changed sources (`StaleSource`) before any
     target branch creation/mutation. Re-planning binds the new source digest and draft; an old
     approval no longer matches.
5. **Local branch transaction**:
   - Validation (approval, fresh source, draft digest/length, base branch object count, target
     branch absence, object capacity) runs before mutation. On success it clones
     `base_branch` to `target_branch` via STORE and adds object `draft`, then emits a
     `BranchDiff` (base/target IDs, base/target object counts, added name/digest/length, plan
     digest, canonical `diff_digest`). Both routes on identical stores produce identical diffs;
     target draft/source contents are verified directly from STORE.

## Rejected Alternatives

- **Arbitrary shell/Python/JS adapter**: Rejected; the restricted declaration grammar has no
  execution/eval/network/file primitives and rejects extra tokens/metacharacters.
- **Model-dependent draft generation**: Rejected for DIRECT; the action must work offline and
  deterministic. Model use can be proposed elsewhere while the transaction binds exact source
  and draft digests.
- **Plan/approval without source digests**: Rejected; stale approval after source change would
  publish a draft from obsolete notes.
- **Unqualified target overwrite**: Rejected; existing target branches return `TargetExists`
  rather than mutating user branches silently.
- **Non-transactional pre-mutation checks**: Rejected; all approval/staleness/capacity checks
  complete before branch clone/put so rejected plans leave no partial target branch.

## Invariant

- Structured and direct routes produce equal `ActionPlan`s and `BranchDiff`s for the same
  source/store/intent/approval.
- No execution occurs under a mismatched approval or changed source digest; rejected execution
  leaves the target branch absent/unchanged.
- The restricted adapter accepts only the declared notes-to-draft grammar and has no host code
  execution, filesystem, or network capability.

## Verification Method

- `./build/verify.py verify-direct --out-dir target/verify-out/DIRECT`:
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, and
    `cargo test -p auxos-actions-service --offline --locked -- --nocapture`.
  - `tests/actions_contract.rs` checks both routes on identical STORE disks (plan/diff equality,
    readback of base/source/target draft), approvals, changed-source staleness and target
    absence, re-plan/new digest, target-exists rejection, restricted adapter positive/negative
    cases, source edge cases, and marker `DIRECT_DRILL status=pass ...`.
- `./build/verify.py verify-r0` includes DIRECT with the other verifiers.

## Migration Trigger

Revisit this ADR when real model proposers or richer host-language adapters are added: keep the
restricted declaration parser and explicit capability boundary, add typed intents per action,
and extend approval/expiry bindings with COMP hardware approval evidence. When STORE gains
multi-operation transactions/rollback, make the executor atomic across clone+put failures too.
