# Conformance Kit and Developer Simulator (`sdk/registry`)

`ConformanceKit::run(&ConformanceFixture)` executes eight checks with caller-supplied test keys
and artifact bytes (the repository fixture uses labeled test keys and the existing
`runtime/components/fixtures/notes_action.wasm` artifact). Each check returns a `ConformanceCheck
{ name, passed }`; `ConformanceReport` exposes `checks`, `passed`, `total`, `all_passed`,
`failed_checks`, and a deterministic `report_digest`.

## Checks

1. `signed_manifest_and_canonical_encoding` — valid signing verifies; wrong key, tampered signature
   hex, and non-canonical field order are rejected (`SignatureInvalid`/`NonCanonicalManifest`).
2. `artifact_integrity_and_bounds` — tampered artifact bytes fail `ArtifactHashMismatch`; empty and
   oversized artifacts fail `EmptyArtifact`/`ArtifactTooLarge`.
3. `permissions_require_explicit_grant` — install/update without grants fail `GrantRequired`;
   undeclared approvals fail `GrantUndeclaredPermission`; partial approval fails `GrantRequired`;
   full added-permission grant succeeds and denial leaves installed state unchanged.
4. `two_independent_consumers_install_update_migrate` — two consumers with distinct ids install,
   update, and migrate schema 1 -> 2; cross-consumer grants fail `GrantBindingMismatch`; migrated
   state preserves per-consumer edited values and produces distinct state digests.
5. `revoked_publisher_cannot_publish_or_update` — after publisher revocation, pre-published update
   candidates are rejected (`PublisherRevoked`), new publishes fail, fresh installs fail, repeat
   revocation fails, and marketplace search omits the package.
6. `revoked_signing_key_and_rotation` — added key allows rotation; revoking the old key blocks stale
   publishes, stale updates, and fresh installs by that key, while a new release signed by the new
   key succeeds; revoking the last active key fails `LastSigningKey`.
7. `marketplace_catalog_and_search` — component/skill listings, kind and case-insensitive query
   filtering, skill permission metadata, and hiding after revocation.
8. `developer_simulator_deterministic` — two simulator runs produce identical reports and trace
   digests with all simulator checks passing.

## Developer Simulator

`DeveloperSimulator::run(&SimulationFixture)` drives the real public APIs without mocks or
shortcuts: registers a publisher, publishes a v1 component and a skill, searches the marketplace,
installs v1 on two independent consumers with explicit grants (including expected grant-required
and cross-consumer-binding denials), edits each consumer’s local state, publishes v2 with a new
permission and schema-2 migration ops, updates/migrates both consumers with per-consumer grants,
publishes a pre-revocation v3, revokes the publisher, and verifies the pre-published v3 update and a
post-revocation v4 publish are denied and marketplace skill listings disappear.

`SimulatorReport` records the ordered `SimulationEvent` log, counters
(`installed_consumers`, `updated_consumers`, `migrated_consumers`, `grant_denials`,
`cross_consumer_denials`, `revoked_publish_denials`, `revoked_update_denials`,
`marketplace_skill_listings_before`, `marketplace_skill_listings_after`), booleans
`states_distinct` and `migration_preserved_data`, a deterministic `trace_digest`, and
`all_checks_passed()`. The fixture is explicitly a software simulation of the package ecosystem and
never substitutes for hardware qualification.
