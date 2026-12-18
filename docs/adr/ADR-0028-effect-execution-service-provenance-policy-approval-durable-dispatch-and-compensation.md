# ADR-0028: Effect Execution Service — Provenance, Policy, Approval, Durable Dispatch, Reconciliation, and Compensation

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `EFFECT` (Release 2)
- **Owners**: Effect Runtime & Policy Engineering

## Problem

EFFECT requires an effect path where proposals are separate from authority and approval,
policy evaluation yields a canonical plan, approvals bind every plan/input/policy field,
durable dispatch precedes provider side effects, uncertain provider replies never trigger
blind resends, compensation is a separate authenticated durable transition, source labels
cannot be laundered across destinations, and providers never receive raw credentials. The
workspace has no live external providers or hardware-backed services, so behavior must be
verified with deterministic software fixtures while documenting integration blockers.

## Decision

1. **Provenance, proposals, policy, and approval (`services/effects`)**:
   - `DerivedArtifact::derive` joins source labels into a `LabelSet`, classifies at the
     privacy lattice maximum, retains pinned source references, and hashes bounded content.
     `EffectProposal` binds effect/principal/provider/destination identity/class, artifact,
     credential handle id (never secret bytes), declared compensation, expiry, and spend cap.
   - `Authority` carries principal, rights (`AUTH_EXECUTE`, `AUTH_RELEASE`, `AUTH_NETWORK`,
     `AUTH_COMPENSATE`), destination mask, and spend cap. `FlowPolicy` explicitly authorizes
     source-label to destination-class flows. `evaluate_policy` checks principal, rights,
     expiry, spend, destination, compensation/network rights, restricted-release blocking,
     and explicit flow, producing a canonical `EffectPlan` with digest and idempotency key.
   - `Approval::for_plan` binds plan digest, payload digest, destination identity/class,
     pinned input-version digest, expiry, policy version, approver, and tick. Dispatch and
     compensation recheck approval binding, expiry, policy version, current pinned inputs,
     and authority before any journal write or provider call.
2. **Durable journal, reconciliation, and compensation**:
   - `DurableJournal` opens encrypted STORE domain `EFFECT_DOMAIN = 3` and replays bounded
     records. `dispatch` writes `Dispatching` before invoking the provider, then records
     `Succeeded`, `Unknown`, or `Failed`; replay preserves state and re-dispatch on
     `Dispatching`/`Unknown` returns `Unknown` without calling the provider.
   - `reconcile` queries provider state. Only deduplicating providers may retry with the
     same idempotency key and duplicate responses return the original receipt;
     non-deduplicating providers are never resent and remain explicit `Unknown` until
     resolved `Applied`/`NotApplied`. Resolutions append durable records.
   - `compensate` requires declared compensation, fresh approval/policy/authority, provider
     support, and a durably succeeded effect; it writes `CompensationPending` before the
     call and records `CompensationUnknown` on lost replies without resending.
     `reconcile_compensation` resolves via provider query and durably records `Compensated`.
3. **Label integrity and credential confinement**:
   - Derived outputs inherit the join of all source labels and keep source provenance.
     `Restricted` outputs are unconditionally blocked from external-network destinations
     even with network/release rights and a permissive flow entry; other flows require
     explicit policy authorization, never network grant alone.
   - Proposals, approvals, plans, journal records, and provider requests contain only a
     credential id. `Executor` owns `IdentityService`, validates scope/rights/expiry/
     revocation, decrypts the key in its stack frame, generates a request-bound HMAC
     `AuthProof`, and zeroizes the key before returning; providers receive only the proof.
4. **Software fixture scope and blockers**:
   - `SimDisk`, `FixtureProvider`, and deterministic test entropy exist only in
     `tests/effects_contract.rs`; production exports no fixture, fake provider, bypass, or
     fault-injection hook.
   - **Integration blockers**: no live external provider adapters or NET/TLS transport
     qualification; no platform provider discovery/versioning; no supervised hardware-backed
     STORE/KEYS services or physical-clock/entropy qualification (current tests use virtual
     block device, test keys, and deterministic clock/tick inputs). No live network/hardware
     pass is claimed.

## Rejected Alternatives

- **Combining proposal, approval, and dispatch authority**: Rejected; stages are separate,
  approval is bound to canonical plan/input/policy fields and rechecked before side effects.
- **Blind retry after lost provider reply**: Rejected; `Unknown` is recorded and never
  auto-promoted; only deduplicating providers may reconcile with the same idempotency key.
- **Storing secrets or invoking providers with raw credentials**: Rejected; only credential
  ids are persisted and providers receive executor-generated request-bound HMAC proofs.
- **Flow authorization by network grant alone or laundering restricted labels**: Rejected;
  labels join monotonically, restricted release is unconditionally blocked externally, and
  other flows require explicit `FlowPolicy` entries.
- **Promoting test fixtures into production paths**: Rejected; fixtures and test entropy are
  test-only; hardware/network integration remains explicit migration work.

## Invariant

- Proposals carry no authority or approval; policy evaluation is deterministic; approvals
  bind all plan fields, pinned input versions, expiry, and policy version and fail stale on
  any change.
- Durable dispatch precedes provider effects; lost replies, unknown provider state, and
  unknown compensation remain explicit `Unknown` with no blind resend; compensation is
  separately authorized, declared, durable, and reconciled.
- Restricted outputs never cross to external-network destinations; source labels and
  provenance are preserved; credentials never enter persistent records or provider requests.

## Verification Method

- `cargo +stable fmt -p auxos-effects-service --check`,
  `cargo +stable clippy -p auxos-effects-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-effects-service --offline --locked -- --nocapture`
  exercise the deterministic contract drill printing
  `EFFECT_DRILL status=pass lost_reply_dedup_applied=1 dedup_duplicate_suppressed=1 no_dedup_no_resend=1 no_dedup_explicit_unknown=1 no_dedup_reconciled=1 durable_restart_replayed=1 stale_source=1 stale_policy=1 stale_expiry=1 stale_tampered_approval=1 labels_propagated=1 restricted_release_blocked=1 flow_enforced=1 credential_proof_verified=1 credential_confined=1 credential_wrong_denied=1 credential_revoked_denied=1 compensation_unknown=1 compensation_conditional_unknown=1 compensation_reconciled=1`.
- `./build/verify.py verify-effect --out-dir target/verify-out/EFFECT` runs the pin-gated
  EFFECT verification suite (integration wiring in the root verifier).
- No live network/provider or physical qualification is claimed.

## Migration Trigger

When live NET transport, provider discovery/versioning, and hardware-backed STORE/KEYS
services are integrated: replace `SimDisk`/deterministic entropy/test keys with supervised
storage, capability handles, hardware-backed keys, and validated clocks; bind
`ProviderDescriptor` identity/dedup/compensation guarantees to discovered services; wire
real provider adapters behind `Provider`; retain the proposal/policy/approval/journal/
reconciliation/compensation contracts, restricted-release guard, stale-approval checks,
no-blind-resend rule, and executor credential boundary. Keep the contract drill as a
permanent regression harness.
