# ADR-0042: Component SDK, Signed Registry, Permission-Diff Grants, Marketplace, and Transactional Migration

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `REGISTRY` (Release 4)
- **Owners**: SDK & Package Registry

## Problem

REGISTRY requires a deterministic signed component/skill/package manifest model with
publisher/key revocation and audit, explicit permission-diff grants bound to consumer and
manifest digest, transactional install/update/schema migration with independent consumer
state, a skill marketplace, developer simulator, and conformance kit. Signing, transport,
and storage are fixture models here because no production asymmetric signing, hardware key
custody, durable store, or network transport exists.

## Decision

1. **Canonical signed manifests and artifact binding (`sdk/registry`)**:
   - Manifests use a fixed-order canonical text format (`auxos.registry.manifest.v1`) for
     kind, name, publisher, semver version, schema, summary, sorted permissions, sorted
     initial state, artifact SHA-256, optional migration descriptor for schema > 1, and a
     final lowercase hex HMAC-SHA256 signature line. `SignedPackage::parse` rejects
     non-canonical layouts, invalid fields, and artifact digest mismatches; artifacts are
     1..=65,536 bytes bound to exact manifest digest.
   - Test fixture signs the existing `notes_action.wasm` artifact
     (`0c3985fe7552238644fd64567d51ff6922e48a67007fb781b0747534f3c291d6`). Production
     callers supply signing keys; `fixtures/test_keys.json` is
     `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION` and no test key is embedded in the library.
2. **Explicit permission-diff grants and independent consumers**:
   - Fresh install requires an explicit `Consumer::grant` covering every declared permission;
     updates require a grant covering every permission added by the candidate manifest.
     Grants bind consumer id, package, publisher, version, manifest digest, and the approved
     permission subset; missing/insufficient/wrong-binding/undeclared-approval cases fail
     with specific errors.
   - `Consumer` instances isolate installed packages, artifacts, grants, schema, and state
     maps. Two consumers install/update/migrate independently; migrating one never touches
     another. State digests are SHA-256 over sorted `key=value;` pairs.
   - Updates require strictly increasing version and same-or-+1 schema; downgrades and
     unsupported jumps fail. Declarative migration ops (`rename`, `set`, `drop`) run against
     a cloned state map, so any error leaves installed manifest/artifact/grants/schema/
     counters/state unchanged.
3. **Registry revocation, marketplace, simulator, and conformance kit**:
   - `Registry` orders packages/releases deterministically, enforces immutable
     publisher/kind and strict version/schema ordering, and blocks revoked publishers/keys
     at publish and every `verify_for_use` install/update check. Revoking the last active
     signing key is refused; revocations append monotonic audit records and are idempotent.
   - `Marketplace` lists/searches skills and packages case-insensitively by name/summary/
     publisher with optional kind filter, excluding revoked publishers/keys.
   - `DeveloperSimulator` runs the real SDK/registry/consumer/marketplace/revocation APIs
     through v1 install, permission-gated v2 migration for two consumers, and post-revocation
     denial, reporting ordered events and a deterministic trace digest. `ConformanceKit`
     runs eight executable checks with pass/fail report and digest. Documentation covers
     SDK, contribution, conformance, and revocation runbooks.
4. **Scope limits**:
   - HMAC-SHA256 shared-key signing is a deterministic test-key fixture model, not
     production asymmetric signatures or hardware custody. Registry state is in-memory with
     no network transport, durable backing store, or federation. Migrations are bounded
     declarative ops, not executable code. Revocation blocks new publish/install/update and
     removes marketplace listings but does not delete already-installed artifacts (no
     uninstall API modeled). No dependency resolution, deltas, or multi-version
     co-installation. Simulator/conformance checks do not establish hardware qualification.

## Rejected Alternatives

- **Inferring permission approval from manifest acceptance**: Rejected; installs/updates
  require explicit consumer-bound grants covering required/new permissions and reject
  undeclared approval.
- **Mutating installed state in place during migration**: Rejected; migration runs on a
  clone and transactional errors leave all consumer state unchanged.
- **Letting revoked publishers/keys publish, install, update, or remain listed**: Rejected;
  revocation is checked at publish, verify-for-use, and marketplace filtering, with monotonic
  audit records; last-active-key revocation is refused.
- **Non-canonical manifest parsing or artifact mismatch tolerance**: Rejected; canonical
  layout, field bounds, artifact size, and digest binding are strictly verified.
- **Treating test HMAC keys or in-memory registry as production trust/storage**: Rejected;
  limitations and migration path are explicit.

## Invariant

- Canonical manifest parsing/signature/artifact binding fails closed on non-canonical layout,
  field bounds, or digest mismatch; grants bind consumer/package/publisher/version/manifest
  digest/permission subset and are required for new permissions.
- Consumers isolate installed state; updates are transactional with strict version/schema
  progression and declarative migration; failures leave state unchanged.
- Revoked publishers/keys cannot publish/verify/install/update/list; revocation audit is
  append-only/monotonic/idempotent; all failure paths are no-ops on registry/consumer state;
  fixed test keys never enter production artifacts.

## Verification Method

- `python3 -B sdk/registry/tools/verify_fixtures.py` validates test-key fixture
  classification and artifact digest, printing
  `REGISTRY_FIXTURE_CHECK status=pass classification=TEST_KEYS_ONLY_NOT_FOR_PRODUCTION publishers=2 consumers=2 artifact_sha256=0c3985fe7552238644fd64567d51ff6922e48a67007fb781b0747534f3c291d6`.
- `cargo +stable fmt -p auxos-registry -- --check`,
  `cargo +stable clippy -p auxos-registry --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-registry --offline --locked -- --nocapture` exercise
  manifest/signature/artifact rejections, revocation/rotation, ordering, grants/two-consumer
  migration, marketplace filtering, simulator determinism, and conformance checks, printing
  `REGISTRY_DRILL status=pass consumers_installed=2 consumers_updated=2 consumers_migrated=2 grants_required_denied=2 cross_consumer_denied=2 revoked_publish_denied=1 revoked_update_denied=1 marketplace_skill_before=1 marketplace_skill_after=0 conformance_checks=8/8 simulator_deterministic=1`.
- `./build/verify.py verify-registry --out-dir target/verify-out/REGISTRY` runs the pin-gated
  REGISTRY verification suite (integration wiring in the root verifier).

## Migration Trigger

When reviewed asymmetric signing, hardware key custody, durable storage, or network
transport are blessed: introduce new `signature_scheme`/`format` versions with dual-
verification fixtures and retire HMAC test-key fixtures from production; replace in-memory
maps behind `Registry`/`Consumer` with durable supervised storage and transport while
preserving canonicalization, permission-diff binding, revocation audit ordering, and
transactional migration; keep `PackageSpec`/`ComponentSdk` as SDK facade and fixture/
conformance checks as CI gates. Ensure no test keys enter production artifacts.
