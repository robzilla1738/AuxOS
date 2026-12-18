# ADR-0032: Intent Resolution, Effectful Plans, Approvals, Standing Policies, and Versioned Views

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `PLAN` (Release 3)
- **Owners**: Planning & Policy Services

## Problem

PLAN requires resolving typed providers into deterministic alternative plans, validating
effectful plan graphs, binding approvals so any changed bound value invalidates them,
enforcing bounded standing policies without authority expansion, and supporting versioned
reusable views with manual edits preserved outside generated versions. Planning must remain
separate from execution authority and must fail closed on loops, budget/privacy violations,
private-release taint, or stale approvals.

## Decision

1. **Typed providers and alternate plans (`services/intent`)**:
   - `ProviderSpec` declares id, name, typed input/output, required rights, privacy ceiling,
     quality, estimated ticks/compute/spend, descriptor revision, and cancellation support.
     `ProviderRegistry` is bounded (`MAX_PROVIDERS = 8`), indexed by id, and rejects invalid
     or duplicate descriptors.
   - `Limits::effective` intersects grant, organization policy, and request ceilings for
     rights, spend, privacy, and deadlines. `resolve_alternative_plans` walks providers
     depth-first over typed ports, rejects incompatible providers (types, rights, privacy,
     budget/deadline, private release without `EXPORT_PRIVATE`), and returns up to
     `MAX_PLANS = 4` alternatives sorted deterministically by `(ticks, privacy exposure,
     compute, spend, -quality, digest)` with `fastest`/`most_private`/`lowest_compute`
     summaries.
2. **Effectful plan validation and canonical digests**:
   - Plans are bounded graphs (`MAX_PLAN_ACTIONS = 4`, `MAX_PLAN_EDGES = 8`) with provider,
     deadline, spend, and cancellation declarations. `validate_plan` checks contiguous slots,
     unique ids, provider resolution, cancellation equality, typed edges/start/goal, full
     reachability, and whole-plan ceilings.
   - Cycles require at least one `EdgeKind::Loop` edge with finite `max_iterations` and an
     explicit `StopCondition`; total loop bounds are capped and budget ceilings are
     multiplied by a conservative loop factor. Private input reaching an external-privacy
     provider or outbound `NETWORK_WRITE`/`PUBLISH` effect requires explicit `EXPORT_PRIVATE`
     even when network rights exist. `ValidatedPlan` exposes a canonical SHA-256 digest over
     the plan, edges, loops, and resolved provider descriptors/revisions.
3. **Approval binding, dispatch, and bounded standing policies**:
   - `ApprovalContext` binds payload digest, destination identity, canonical pinned
     input-version digest, expiry tick, and policy version. `Approval::grant` rejects zero
     approvers; `verify_dispatch` rechecks all bindings and returns specific errors for plan,
     payload, destination, input-version, policy-version, expiry-change, expiry, and tamper
     mismatches. `execute_approved_plan` takes shared references and returns a sealed
     `Receipt` without mutating authority.
   - `PolicyScope` fixes allowed rights, exact destination, and max privacy; `PolicyLimits`
     fixes absolute expiry, rate limit/window, and cumulative budget. A successful receipt
     can only yield an inactive `PolicyProposal` carrying its digest; installation requires
     a separate single-use `PolicyApproval` bound to that proposal digest, non-zero approver,
     and unexpired approval. `PolicyStore` is bounded (`MAX_POLICIES = 8`); authorization
     rejects out-of-scope/expired/regressed/rate-exhausted/budget-overflow uses, consumes
     counters monotonically, never widens scope/limits/version, and supports permanent
     revocation.
4. **Versioned reusable views and manual edits**:
   - `ToolLibrary::pin` creates version 1 of a layout+action view tool and
     `publish_version` retains up to four prior versions. Views carry no grants or rights.
     `EditStore` stores manual overrides keyed by `(user, view_id)` separately; `resolve`
     overlays matching edits on any version so edits survive refreshes/new versions while
     old versions remain reusable. Action identities in resolved views still require
     independent authority, validation, and approval to execute.
5. **Software scope**:
   - Fixed-capacity bounded deterministic service using workspace SHA-256; it does not
     execute external effects, contact networks/models, sign images, or authenticate
     approver principals. The caller supplies the trusted approver principal and approval
     surface; test helpers live only in `tests/plan_contract.rs`. Production has no mocks
     or bypass hooks.

## Rejected Alternatives

- **Selecting a single cheapest provider without typed/limit validation**: Rejected;
  providers resolve deterministically by exact typed ports and all limits, returning sorted
  alternatives and full plan validation.
- **Unbounded loops or implicit private data release**: Rejected; loops require finite
  bounds plus stop condition, budgets scale conservatively, and private-release taint
  requires explicit `EXPORT_PRIVATE` regardless of network handles.
- **Loosely bound approvals or receipts that grant authority**: Rejected; approvals bind all
  context fields and fail stale on any change; receipts are evidence only and cannot widen
  authority or install policies.
- **Standing policies with mutable/growing limits**: Rejected; scope/limits are fixed at
  installation, counters only consume monotonically, and installation requires a distinct
  single-use approval bound to the proposal digest.
- **Storing user edits inside generated view versions**: Rejected; edits live in a separate
  keyed overlay and views contain no authority.

## Invariant

- Providers resolve only by installed descriptors and exact typed compatibility; plans
  validate graph typing/reachability, finite loop bounds/stop conditions, deadlines, spend,
  privacy, intersected rights, and private-release taint before success.
- Approvals bind plan/payload/destination/input versions/expiry/policy version; any changed
  bound value fails dispatch. Receipts never expand authority; policy installation is
  single-use and separately approved.
- Policy scope/limits never grow; rate/budget counters consume monotonically; expiry,
  revocation, and clock regression fail closed. Views carry no authority; manual edits are
  preserved across refreshes and versions; all arithmetic is checked and all failures map
  to explicit `IntentError` values with no `unsafe` or allocation in production.

## Verification Method

- `cargo +stable fmt -p auxos-intent-service --check`,
  `cargo +stable clippy -p auxos-intent-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-intent-service --offline --locked -- --nocapture`
  exercise alternate plans, approval mismatch/staleness, private-release guards, bounded
  standing policies, receipt non-expansion, versioned views, and edit preservation, printing
  `PLAN_DRILL status=pass alternate_plans=1 approval_mismatch_invalidated=1 private_release_guarded=1 standing_policy_bounded=1 success_no_authority_expansion=1 versioned_views=1 manual_edits_preserved=1 actions_separate_from_grants=1`.
- `./build/verify.py verify-plan --out-dir target/verify-out/PLAN` runs the pin-gated PLAN
  verification suite (integration wiring in the root verifier).

## Migration Trigger

When live provider directories, `VIEWS` Rune rendering/action binding, persistent encrypted
stores, and the protected approval surface are integrated: wire those adapters to the same
canonical digest, validation, approval, policy, and edit-overlay contracts, keep fixed
bounds and tests as the deterministic conformance oracle, and remove harness-only fixture
wiring. Do not move approval authorization, grant expansion, or private-release checks into
generated views or provider metadata.
