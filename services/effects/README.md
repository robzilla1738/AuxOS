# AuxOS Release 2 — Effect Execution Service (`services/effects`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity effect
service implementing task **EFFECT**: proposal, policy evaluation, canonical approval,
durable dispatch, reconciliation, compensation, source-label propagation, authorized
source-to-destination flows, and executor-confined credentials over existing
`services/storage` (STORE/block) and `services/identity` primitives.

## API

| Area | Contract |
| --- | --- |
| Provenance | `SourceRef { id, version, digest, label }`; `DerivedArtifact::derive(content, sources)` joins source labels into `LabelSet`, sets `classification` to the lattice maximum (`Restricted` is greatest), keeps every pinned source reference, and hashes bounded content (`MAX_CONTENT_BYTES=128`, `MAX_SOURCES=4`). |
| Proposal | `EffectProposal::new(effect_id, principal, provider_id, destination, artifact, ProposalTerms)` binds destination identity/class, derived artifact, credential handle ID (`credential_id`, never secret bytes), compensation declaration, expiry, and max spend. |
| Policy | `Authority` carries principal, rights (`AUTH_EXECUTE`, `AUTH_RELEASE`, `AUTH_NETWORK`, `AUTH_COMPENSATE`), destination mask, and spend cap. `FlowPolicy::new(version).with_flow(label, class)` explicitly authorizes source-label to destination-class flows. `evaluate_policy` checks principal, rights, expiry, spend, destination grant, compensation right, network right, restricted-release blocking, and explicit flow; success returns canonical `EffectPlan` with plan digest and idempotency key. |
| Approval | `Approval::for_plan(plan, approver, approved_tick)` binds `plan_digest`, payload digest, destination identity/class, pinned input-version digest, expiry, policy version, approver, and tick. `Approval::digest()` is canonical. `verify_approval` fails with `StaleApproval` on any changed bound value, expired tick, policy version change, or current input-version mismatch. |
| Durable dispatch | `DurableJournal::open(device, master_key)` opens encrypted STORE domain `EFFECT_DOMAIN=3` and replays up to `MAX_JOURNAL_RECORDS=12` records across three branches (`JOURNAL_RECORD_BYTES=127`, one STORE chunk each). `dispatch` rechecks approval/policy/inputs, writes `Dispatching` before calling the provider, then records `Succeeded`, `Unknown`, or `Failed`. Restart replays state; re-dispatch on `Dispatching`/`Unknown` returns `Unknown` without calling the provider. |
| Reconciliation | `reconcile(journal, provider, executor, effect_id)` queries provider state. For a deduplicating provider (`descriptor.dedup == true`) with unknown lookup, it may retry with the same idempotency key through the executor; duplicate responses report the original receipt without a second side effect. For a non-deduplicating provider it never resends and returns explicit `ReconcileOutcome::Unknown` until the provider reports `Applied`/`NotApplied`. Resolved outcomes are appended durably (`Succeeded`, `ConfirmedNotApplied`, or `Unknown`). |
| Compensation | `compensate(journal, provider, executor, plan, approval, context)` requires a declared `Compensation`, fresh approval/policy/authority, provider `supports_compensation`, and a durably `Succeeded` effect. Writes `CompensationPending` before the provider call. Lost replies record `CompensationUnknown` and return `CompensationOutcome::Unknown`; repeating `compensate` does not resend. `reconcile_compensation` resolves via provider query (`Applied`, `NotApplied`, or explicit `Unknown`) and durably records `Compensated`. |
| Providers | `Provider` trait supplies descriptor capability/destination, deliver, reconcile, compensate, and reconcile-compensation methods. Requests carry only plan/effect/credential identifiers and digests; authentication is an executor-generated request-bound HMAC `AuthProof`. |

## Invariants

- **Separation of stages**: proposal contains no authority or approval; policy evaluation is
  deterministic and produces a canonical plan digest; approval is bound to all plan fields
  and current pinned input versions; durable dispatch precedes the provider side effect;
  reconciliation handles uncertain replies; compensation is a separate durable transition.
- **Labels cannot be laundered**: derived outputs inherit the join of all source labels;
  individual source labels remain in provenance. `Restricted` outputs are unconditionally
  blocked from `ExternalNetwork` destinations even when the caller holds `AUTH_NETWORK`,
  `AUTH_RELEASE`, and a permissive flow table entry. Other flows require explicit
  `FlowPolicy` authorization; holding a network grant alone never authorizes release.
- **No blind resend**: a lost reply records `Unknown` and subsequent `dispatch` calls
  return `Unknown` without invoking the provider. Non-deduplicating providers are never
  retried during reconciliation; only deduplicating providers may retry with the identical
  idempotency key, which the fixture verifies suppresses duplicate application.
- **No stale approval**: dispatch and compensation re-check approval binding, expiry,
  policy version, pinned source versions, current authority, and policy flow before any
  journal record or provider call. Any bound change returns `StaleApproval` or a closed
  policy denial with zero side effects.
- **Credential confinement**: proposals, approvals, plans, journal records, and provider
  requests contain only a credential identifier (never secret material). `Executor` owns
  the `IdentityService`, validates credential scope/rights/expiry/revocation, decrypts the
  key inside its stack frame, computes a request-bound HMAC proof, and zeroizes the key
  before returning. Providers receive only `AuthProof`. Revoked/mismatched credentials fail
  closed before any journal write or provider call.
- **Explicit unknown outcomes**: loss of reply, conditional provider unknown status, and
  unknown compensation status remain explicitly `Unknown`; they are never promoted to
  success or retried without capability evidence.

## Software Scope and Verification

This crate is deterministic and offline. All behavior is exercised through fixed-capacity
data structures and test-only software fixtures in `tests/effects_contract.rs`:

- `SimDisk` implements the existing copy-on-write block device over deterministic memory.
- `FixtureProvider` is a test-only provider over `Provider` that deterministically applies
  effects, supports with/without deduplication, injects lost replies and conditional lookup
  unknown status, verifies executor-generated HMAC proofs without storing the secret, and
  tracks duplicate suppression/compensation handshakes. No mock or fault-injection hook is
  compiled into production code.
- Identity credentials use `services/identity`'s `IdentityService` with deterministic test
  entropy; durable records use `services/storage`'s encrypted STORE and block service.

Temporarily add `"services/effects"` to root `Cargo.toml` workspace members (and update
`Cargo.lock`) to run package verification; restore shared root files before committing only
`services/effects/`:

```sh
cargo +stable fmt -p auxos-effects-service -- --check
cargo +stable clippy -p auxos-effects-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-effects-service --offline --locked -- --nocapture
```

Tests print:

```
EFFECT_DRILL status=pass lost_reply_dedup_applied=1 dedup_duplicate_suppressed=1 no_dedup_no_resend=1 no_dedup_explicit_unknown=1 no_dedup_reconciled=1 durable_restart_replayed=1 stale_source=1 stale_policy=1 stale_expiry=1 stale_tampered_approval=1 labels_propagated=1 restricted_release_blocked=1 flow_enforced=1 credential_proof_verified=1 credential_confined=1 credential_wrong_denied=1 credential_revoked_denied=1 compensation_unknown=1 compensation_conditional_unknown=1 compensation_reconciled=1
```

Additional negative tests cover policy denials, invalid approvals, compensation
authorization/declaration/provider-support checks, and provider mismatch.

## Hardware and Network Blockers

No live network or physical hardware is required or claimed by this software drill. The
provider fixture is explicitly a software test double and does not qualify a network stack
or external provider. Remaining blockers for production deployment:

- Live provider adapters for the external destinations, integrated with the `NET` scoped
  socket/DNS/endpoint-restriction service and real authenticated transport; this repo
  revision has no live provider endpoint or hardware network qualification.
- Platform provider discovery/versioning to bind `ProviderDescriptor` (identity, dedup
  guarantee, compensation support) to a discovered external service.
- Persistent encrypted storage and credential/key-service wiring to the supervised
  hardware-backed services (`STORE`, `KEYS`) on physical/VMs; current fixtures use the
  virtual block device and deterministic test entropy.
- Hardware clock/entropy qualification for monotonic expiry/approval deadlines and key
  generation; the deterministic test clock/tick inputs cover software semantics only.

## Temporary Scaffolding / Removal Plan

The deterministic `SimDisk`, `FixtureProvider`, and deterministic test entropy exist only
in `tests/effects_contract.rs`; production exports no fixture, fake provider, bypass, or
fault-injection path. When live `NET` transport, provider discovery, and hardware-backed
`STORE`/`KEYS` services are integrated, keep the proposal/policy/approval/journal/
reconciliation/compensation contracts and the software drill as permanent regression
harnesses, replace the virtual journal device with the supervised storage service and
capability handles, wire real provider descriptors/transports behind `Provider`, and
replace deterministic test keys with isolated VM test fixtures. Do not remove the
restricted-release guard, stale-approval rechecks, no-blind-resend rule, or executor-only
credential boundary during integration.
