# AuxOS Release 1 — Direct Actions (`services/actions`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` notes-to-draft action service
implementing task **DIRECT**: structured intent route, direct control through a restricted
host-language adapter, approval binding, stale-source invalidation, and a local transactional
executor over `services/storage` branches.

## Behavior

- **Structured notes-to-draft intent**: `NotesToDraftIntent { base_branch, target_branch,
  Template::Standard }` reads source object `source` from STORE domain `1` branch `base_branch`
  (must be 1..=128 valid UTF-8 non-NUL bytes), generates a deterministic bounded draft
  (`# Draft\n\n<notes>\n\nGenerated offline by auxos.actions.v1\n`, <= 320 bytes), computes
  SHA-256 source/draft digests and a canonical `plan_digest`, and sets `model_required=false`.
- **Restricted host-language adapter / direct control**: `DirectControl::new(script)` accepts
  only ASCII alphanumeric/underscore/equals/single-space scripts of the exact form
  `notes_to_draft base=<decimal> target=<decimal> template=standard` (<=96 bytes). Undeclared
  operations return `UndeclaredOperation`; extra/duplicate/missing keys, non-decimal values,
  zero/equal branches, unsupported templates, shell metacharacters/newlines/double spaces, and
  non-ASCII input fail with explicit `ActionError`s. Both routes produce identical `ActionPlan`s.
- **Approval and stale source**: `Approval::for_plan(plan, approver, tick)` binds plan digest and
  source digest (nonzero approver). `execute_transaction` rejects missing/tampered approvals
  with `ApprovalMismatch`, re-reads the base branch `source` object and returns `StaleSource`
  before any branch mutation if the source digest changed since planning. Re-planning binds
  the new digest/draft; executing a target branch that already exists returns `TargetExists`.
- **Local transactional executor**: after validation, clones `base_branch` to `target_branch`
  and writes draft object `draft` through STORE. `BranchDiff` records base/target branch IDs,
  object counts, added name/digest/length, plan digest, and a canonical `diff_digest`; both
  routes executed on identical stores produce the same `BranchDiff` and identical target bytes.
  Any validation failure leaves the target branch absent/unchanged.
- **Offline**: no model/network dependency exists; the action executes deterministically with
  all models offline.

## Verification

```sh
./build/verify.py verify-direct --out-dir target/verify-out/DIRECT
cargo +stable clippy -p auxos-actions-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-actions-service --offline --locked -- --nocapture
```

Prints:

```
DIRECT_DRILL status=pass structured_route=1 direct_control=1 restricted_adapter=1 approved_branch_diff_equal=1 stale_source_invalidated=1 approval_binding=1 local_transaction=1 offline_no_model=1
```

## Temporary Scaffolding / Removal Plan

This Release 1 implementation is a deterministic bounded action/transaction model over the
virtual STORE service; no model provider or host scripting language is linked. When native UI
shell/action dispatch and hardware storage are wired, keep the intent/plan/approval/stale-source
contract and restricted adapter boundary while replacing the virtual store with the supervised
storage service and adding real operator approval UI from COMP.
