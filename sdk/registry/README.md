# AuxOS Release 4 — Component SDK, Package Registry, Skill Marketplace, Simulator, and Conformance Kit (`sdk/registry`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` crate `auxos-registry` implementing
task **REGISTRY**: a deterministic signed component/skill/package manifest model, publisher and
signing-key revocation with an audit log, explicit permission-diff grants bound to a consumer and
manifest digest, transactional install/update/schema migration with independent per-consumer
state, an agent skill marketplace, a developer simulator, a conformance kit, and contribution/
revocation documentation. Zero external crates; only `auxos-boot-handoff` (SHA-256) and
`auxos-identity-service::crypto::hmac_sha256` are used.

## Hard Invariants

- **Canonical signed manifests**: fixed field order, lowercase hex HMAC-SHA256 signature as the
  last line, sorted permissions and initial-state keys. `SignedPackage::parse` rejects non-canonical
  layouts (`NonCanonicalManifest`) and artifact digest mismatch (`ArtifactHashMismatch`).
- **Artifact binding**: artifacts are 1..=65,536 bytes; the manifest digest is bound to the exact
  artifact bytes. The test fixture signs the existing natural Wasm fixture
  `runtime/components/fixtures/notes_action.wasm` (SHA-256
  `0c3985fe7552238644fd64567d51ff6922e48a67007fb781b0747534f3c291d6`) as a component payload.
- **New permissions require a grant**: fresh install requires a grant covering every declared
  permission; update requires a grant covering every permission added by the candidate manifest.
  Grants bind consumer id, package, publisher, version, manifest digest, and the explicitly
  approved subset of declared permissions. Missing/insufficient grant returns `GrantRequired`;
  wrong consumer/version/digest returns `GrantBindingMismatch`; undeclared permission approval
  returns `GrantUndeclaredPermission`.
- **Two independent consumers install, update, and migrate**: `Consumer` instances isolate
  installed packages and state maps; each consumer grants separately, and migrating one consumer's
  state never touches another's. `state_digest` is SHA-256 over sorted `key=value;` pairs.
- **Transactional updates**: version must strictly increase, schema can stay the same or advance by
  exactly one, schema decreases fail with `SchemaDowngrade`, unsupported schema jumps fail with
  `MigrationUnsupported`/`MigrationRequired`, and declarative migration ops (`rename:from=to`,
  `set:key=value`, `drop:key`) run against a cloned state map. Any error leaves installed manifest,
  artifact, grants, schema, counters, and state unchanged.
- **Revoked publishers cannot ship accepted updates**: `Registry::publish` rejects revoked
  publishers (`PublisherRevoked`) and revoked signing keys (`SigningKeyRevoked`);
  `Registry::verify_for_use` re-checks publisher/key revocation and accepted release digest on every
  install/update, so previously published candidates from a revoked publisher are also rejected.
  `Marketplace` excludes revoked publishers/keys. Revocations append monotonic sequence-numbered
  audit records and cannot be repeated (`AlreadyRevoked`). Revoking the last active signing key is
  refused (`LastSigningKey`); add a rotated key first.
- **Deterministic registry**: packages and releases are ordered by `BTreeMap`; version/schema
  ordering is strict (first release must be schema 1; schema only stays equal or increments by 1;
  versions equal -> `DuplicateVersion`, lower -> `VersionNotIncreasing`). Package publisher and kind
  are immutable (`PackageOwnedByOther`, `KindMismatch`). All failure paths are no-ops.
- **Explicit test keys only**: `fixtures/test_keys.json` is labeled
  `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION` and holds throwaway publisher keys/consumer ids for SDK,
  simulator, and conformance fixtures. Production callers supply their own signing keys; no test
  key is embedded in the library.

## Manifest Wire Format

Canonical body lines (exact order, LF-terminated), followed by the scheme line and final signature:

```
format=auxos.registry.manifest.v1
kind=component|skill|package
name=<[a-z0-9][a-z0-9._-]{0,47}>
publisher=<[a-z0-9][a-z0-9._-]{0,31}>
version=<major.minor.patch>           # each <= 65535, no leading zeros
schema=<1..=65535>
summary=<1..=160 printable ASCII>
permissions=<comma-separated sorted Permission tokens, max 8>
initial_state=<semicolon-separated sorted key=value pairs, max 8>
artifact_sha256=<64 lowercase hex>
migration_from=<schema-1>             # present iff schema > 1
migration_ops=<semicolon-separated ops, 1..=4>  # present iff schema > 1
signature_scheme=hmac-sha256
signature=<64 lowercase hex>
```

Permissions use lowercase ASCII `[a-z0-9._:/-]` (for example `fs.read:notes`,
`fs.write:notes`, `skill.invoke:notes`). State keys are `[a-z][a-z0-9_]{0,15}`; state values are
1..=64 printable non-space ASCII bytes excluding `;` and `=`. Migration ops are
`rename:<from>=<to>`, `set:<key>=<value>`, or `drop:<key>`. A manifest with `schema > 1` must carry
a migration descriptor from `schema - 1`; it is only applied when a consumer’s installed schema is
lower than the candidate schema (same-schema updates leave state untouched). The signature input is
the canonical body plus `signature_scheme=hmac-sha256\n`.

## Public API Overview

- **SDK (`sdk`, `manifest`, `types`)**: `PackageSpec::new(kind, name, publisher, version, schema)`
  with `with_summary`, `with_permissions`, `with_initial_state`, `with_migration`;
  `ComponentSdk::build_signed(&spec, artifact, signing_key) -> SignedPackage`. `SignedPackage`
  exposes `manifest()`, `manifest_bytes()`, `artifact()`, `signature()`, `manifest_digest()`,
  `artifact_sha256()`, `verify_signature(key)`, and `parse(manifest_bytes, artifact)`. Types include
  `Version`, `Permission`, `PackageKind`, `StateEntry`, `Migration`, `MigrationOp`,
  `PermissionDiff::between`, and `state_digest`. See [docs/SDK.md](docs/SDK.md).
- **Registry (`registry`)**: `Registry::new`, `register_publisher`, `add_publisher_key`, `publish`,
  `verify_for_use`, `release`, `latest_release`, `releases`, `package_names`, `revoke_publisher`,
  `revoke_key`, `revocation_log`, `is_publisher_revoked`, `is_signing_key_revoked`. Returns
  `ReleaseRef`/`Release` and `RevocationRecord { sequence, publisher, target, reason }`.
- **Consumer (`consumer`)**: `Consumer::new(id)`, `grant(&signed, approved)`, `install`,
  `update`, `installed`, `installed_names`, `state_value`, `set_state_value`.
  `InstallReceipt`/`UpdateReceipt` report versions, schemas, migration ops, permission diff, state
  digests, and artifact digest. `InstalledPackage` holds manifest, artifact bytes, granted
  permissions, schema, state map, and update/migration counters.
- **Marketplace (`marketplace`)**: `Marketplace::listings`, `Marketplace::search(registry, kind,
  query)` (case-insensitive substring over name/summary/publisher with optional kind filter), and
  `Marketplace::skill_listings`. Listings omit revoked publishers/keys and expose summary,
  permissions, version, schema, signing key id, and manifest digest.
- **Developer simulator (`simulator`)**: `DeveloperSimulator::run(&SimulationFixture)` drives real
  SDK/registry/consumer/marketplace/revocation APIs through v1 install, permission-gated v2
  migration for two independent consumers, and post-revocation publish/update denial. The report
  includes ordered `SimulationEvent` steps, counters, state-distinct/data-preserved checks, and a
  deterministic SHA-256 trace digest. See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).
- **Conformance kit (`conformance`)**: `ConformanceKit::run(&ConformanceFixture)` executes eight
  executable checks and returns `ConformanceReport` (`checks()`, `passed()`, `total()`,
  `all_passed()`, `failed_checks()`, `report_digest()`). See [docs/CONFORMANCE.md](docs/CONFORMANCE.md).
- **Revocation**: code paths are `revoke_publisher`, `revoke_key`, `verify_for_use`, and marketplace
  filtering; operational runbook is [docs/REVOCATION.md](docs/REVOCATION.md).

## Verification

`sdk/registry` is crate `auxos-registry`; the repository integrator owns adding it to root
`Cargo.toml` workspace members and refreshing `Cargo.lock` (temporary during isolated development,
reverted before commit). With that workspace membership in place:

```sh
python3 -B sdk/registry/tools/verify_fixtures.py
cargo +stable fmt -p auxos-registry -- --check
cargo +stable clippy -p auxos-registry --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-registry --offline --locked -- --nocapture
```

Fixture check prints:

```
REGISTRY_FIXTURE_CHECK status=pass classification=TEST_KEYS_ONLY_NOT_FOR_PRODUCTION publishers=2 consumers=2 artifact_sha256=0c3985fe7552238644fd64567d51ff6922e48a67007fb781b0747534f3c291d6
```

Tests print:

```
REGISTRY_DRILL status=pass consumers_installed=2 consumers_updated=2 consumers_migrated=2 grants_required_denied=2 cross_consumer_denied=2 revoked_publish_denied=1 revoked_update_denied=1 marketplace_skill_before=1 marketplace_skill_after=0 conformance_checks=8/8 simulator_deterministic=1
```

Tests cover canonical manifest/signature/artifact rejections, validation bounds, publisher/key
revocation and rotation, registry ownership/version/schema ordering, explicit consumer/manifest
bound grants, two-consumer install/update/migration with isolated state, transactional migration
conflicts and state-limit errors, marketplace filtering/search, simulator determinism, and all
eight conformance checks.

## Known Limits

- Signing is an HMAC-SHA256 shared-key fixture model suited to deterministic offline test keys,
  not production asymmetric signatures or hardware key custody.
- Registry state is in-memory and deterministic; there is no network transport, durable backing
  store, or multi-registry federation yet.
- Migrations are bounded declarative ops (`rename`/`set`/`drop`) rather than arbitrary executable
  migration code.
- Revocation blocks new publishes, fresh installs, and updates of revoked-publisher/revoked-key
  releases and removes marketplace listings. It does not delete already-installed local artifacts;
  operators uninstall/quarantine them separately (no uninstall API is modeled here).
- The simulator and conformance kit are deterministic software checks and never establish physical
  hardware qualification.
- Package dependency resolution, delta artifacts, and multi-version co-installation are out of scope
  for this task.

## Temporary Scaffolding / Removal Plan

The HMAC-SHA256 canonical manifest scheme, `fixtures/test_keys.json`, and the in-memory registry
are Release 4 conformance scaffolding. When reviewed asymmetric signing/key custody or a pinned
upstream package format is blessed, introduce it as a new `signature_scheme`/`format` version with
dual-verification fixtures, keep the manifest canonicalization, permission-diff grant binding,
publisher/key revocation checks, and transactional migration/state contracts, and retire the old
test-key fixture from release packaging. When durable supervised storage and network transport are
available, replace `Registry`'s in-memory maps behind the same `publish`/`verify_for_use`/
`revocation_log` API while preserving append-only revocation ordering and digest checks. Keep
`PackageSpec`/`ComponentSdk` as the developer-facing SDK facade and retain the fixture-key Python
checker and conformance suite as CI gates; ensure no test keys enter production artifacts.
