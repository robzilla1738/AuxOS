# AuxOS Release 3 — Intent Resolution, Plans, Approvals, Policies, and Reusable Views (`services/intent`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, fixed-capacity deterministic
crate implementing task **PLAN** (Release 3): resolve typed providers, validate effectful plans,
bind approvals, enforce bounded standing policies, and support versioned reusable views with
preserved manual edits. No external crates or heap allocation are used; SHA-256 comes from the
workspace `auxos-boot-handoff` crate.

## Behavior and API

- **Typed providers (`provider`)**: `ProviderSpec` declares id, name, typed input/output,
  required `Rights` (public/private read, local write, network read/write, publish, private
  export, spend), `Privacy` ceiling (`Local`/`EncryptedRemote`/`ThirdParty`), quality, estimated
  ticks/compute/spend, descriptor `revision`, and declared `Cancellation` capability.
  `ProviderRegistry` has `MAX_PROVIDERS = 8` slots indexed by id `1..=8`; duplicate/invalid
  descriptors fail closed. `Limits::effective(grant, org_policy, request)` intersects rights,
  spend, privacy, and deadline ceilings. `TaskSpec` validates principal, types, visibility, and
  deadline.
- **Deterministic alternate plans (`plan`)**: `resolve_alternative_plans` walks installed
  providers in ascending slot order depth-first over typed ports, rejects incompatible providers
  (wrong types, excess rights/privacy, budget/deadline, private release without
  `EXPORT_PRIVATE`), deduplicates nothing implicitly, and returns up to `MAX_PLANS = 4`
  alternatives sorted by `(ticks, privacy exposure, compute, spend, -quality, digest)`.
  `PlanSet::fastest`, `most_private`, and `lowest_compute` expose comparable summaries containing
  total ticks/compute/spend, worst privacy, minimum quality, action count, and loop factor.
- **Effectful plan validation (`plan`)**: `Plan` is a bounded graph (`MAX_PLAN_ACTIONS = 4`,
  `MAX_PLAN_EDGES = 8`) of actions declaring provider, action deadline, maximum spend, and
  cancellation rule. `validate_plan` checks contiguous slots, unique non-zero action ids,
  provider resolution, cancellation equality with the resolved provider, typed edge endpoints,
  start/goal port typing, full start-to-goal reachability, and whole-plan ceilings. Cycles are
  rejected unless every cycle includes a `EdgeKind::Loop` edge carrying a finite
  `max_iterations` (`1..=MAX_LOOP_ITERATIONS = 8`, total `<= MAX_TOTAL_LOOP_ITERATIONS = 16`)
  and an explicit `StopCondition`; budget ceilings are multiplied by the conservative
  `loop_factor = 1 + sum(loop bounds)`. Costs and authority are checked against the supplied
  limits intersected with `TaskSpec::limits`; any private input reaching a provider with external
  privacy or an outbound `NETWORK_WRITE`/`PUBLISH` effect requires the explicit `EXPORT_PRIVATE`
  right even when the provider also holds a network handle. `ValidatedPlan` exposes a canonical
  SHA-256 digest over the plan, edges, loops, and resolved provider descriptors (including
  provider name and `revision`).
- **Approval binding and dispatch (`approval`)**: `ApprovalContext` binds payload digest,
  destination identity, canonical digest of current pinned input versions (`InputVersion`,
  non-zero versions, unique names), expiry tick, and policy version. `Approval::grant` refuses a
  zero approver; `Approval::verify_dispatch` rechecks the binding digest and returns specific
  errors for plan, payload, destination, input-version, policy-version, expiry-change, expiry,
  and tamper mismatches. `execute_approved_plan` takes only shared references to validated
  plans, approvals, and current context, returns a sealed `Receipt` with exercised rights,
  spend, ticks, policy version, and completion tick, and cannot mutate authority.
- **Bounded standing policies (`policy`)**: `PolicyScope` fixes allowed rights, exact
  destination, and maximum privacy; `PolicyLimits` fixes absolute expiry, rate limit plus rate
  window, and cumulative budget limit. Successful receipts can only produce an inactive
  `PolicyProposal` (`propose_policy_from_receipt`) recording the receipt digest as performance
  evidence. `PolicyStore::install` requires a separate `PolicyApproval` bound to that exact
  proposal digest, non-zero approver, and unexpired approval; each proposal can install at most
  once (`PolicyAlreadyInstalled`), and the store holds `MAX_POLICIES = 8` policies.
  `PolicyStore::authorize` rejects out-of-scope rights/destination/privacy, expired policies,
  clock regression, exhausted rate windows, and budget overflow; successful uses only consume
  rate/budget counters and never widen scope, limits, or version. `revoke` permanently disables
  a policy.
- **Versioned reusable views and manual edits (`view`)**: `ToolLibrary::pin` creates version 1
  of a view tool from layout fields and action references; `publish_version` retains up to
  `MAX_VIEW_VERSIONS = 4` total versions (version 1 plus up to three refreshes). `ViewVersion`
  stores layout (`MAX_VIEW_FIELDS = 4`) and action references (`MAX_VIEW_ACTIONS = 3`) separately
  and contains no grants or rights. `EditStore` stores manual field overrides separately keyed
  by `(user, view_id)` (up to `MAX_EDIT_ENTRIES = 8` records, 4 overrides each); user `0` is
  rejected on resolution and edit operations. `ToolLibrary::resolve` overlays matching user
  overrides on any requested version, so manual edits survive model refreshes and new versions
  while old versions remain reusable; `clear_override` removes an edit. Resolved views expose
  action identities only; planning/executing those actions still requires independent authority,
  validation, and approval.

## Invariants

1. Providers are resolved only by exact typed input/output compatibility and installed
   descriptors; unknown, malformed, or incompatible providers are rejected.
2. No plan executes without revalidating graph typing, finite loop bounds, stop conditions,
   deadlines, spend, privacy, intersected rights, and private-release taint rules.
3. Approval is bound to plan digest + payload + destination + input versions + expiry + policy
   version; any changed bound value invalidates it at dispatch.
4. A successful receipt is immutable evidence only. It cannot grant rights, install a policy,
   or widen a task's limits; policy installation requires a distinct approval bound to the exact
   proposal digest and is single-use.
5. Standing policy scope and limits never grow; every successful use monotonically consumes
   rate and budget, and expiry, revocation, and clock regression fail closed.
6. View versions and action references carry no authority; refreshing a view cannot authorize
   an action. Manual edits are stored outside generated versions and preserved across version
   refreshes.
7. All capacities and work bounds are fixed constants; arithmetic is checked and all failures
   map to explicit `IntentError` values with no `unsafe`, panic, or allocation in production.

## Deterministic Software Scope

This crate is a real deterministic service model over typed provider/effect descriptors,
canonical SHA-256 digests, fixed-capacity tables, and explicit policy/approval/view state. It
does not execute real external effects, contact networks/models, sign images, or authenticate
approver principals; the caller supplies the trusted approver principal and the approval
surface. Test helpers are confined to `tests/plan_contract.rs`; production builds contain no
privileged mocks, placeholder returns, or bypass hooks.

## Verification

When `services/intent` is listed in the workspace members (the isolated parallel-task commit
does not alter root `Cargo.toml`/`Cargo.lock`), run:

```sh
cargo +stable fmt --check
cargo +stable clippy -p auxos-intent-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-intent-service --offline --locked -- --nocapture
```

Tests print:

```
PLAN_DRILL status=pass alternate_plans=1 approval_mismatch_invalidated=1 private_release_guarded=1 standing_policy_bounded=1 success_no_authority_expansion=1 versioned_views=1 manual_edits_preserved=1 actions_separate_from_grants=1
```

## Temporary Scaffolding / Removal Plan

No temporary production scaffolding or privileged mocks exist. The in-memory provider registry,
policy store, tool library, and edit store are bounded `no_std` service state intended for the
runtime/service boundary. When live `AGENT` provider directories, `VIEWS` Rune rendering/action
binding, persistent encrypted stores, and the protected approval surface are integrated, wire
those adapters to these same canonical digest, validation, approval, policy, and edit-overlay
contracts; keep this crate's fixed bounds and tests as the deterministic conformance oracle and
remove any harness-only fixture wiring. Do not move approval authorization, grant expansion, or
private-release checks into generated views or provider metadata.
