# Contribution and Review Path (`sdk/registry`)

This document defines the package contribution path for components, agent skills, and packages
published through the AuxOS registry and marketplace.

## 1. Prepare the Package

1. Keep changes inside your task’s ownership path and do not touch planning handoffs, shared root
   workspace files, `build/verify.py`, or existing crates without integrator coordination.
2. Build the artifact and declare manifest metadata with `PackageSpec` (`sdk/registry/src/sdk.rs`).
   Use least-privilege permission tokens, a bounded printable summary, and schema 1 for a first
   release.
3. For an existing package whose schema must change, increment schema by exactly one and declare
   `migration_from = schema - 1` with deterministic `rename`/`set`/`drop` ops. Keep a test showing
   pre-migration state transforms correctly and that conflicts leave state unchanged.
4. Sign with a designated key: in repository fixtures use the labeled test keys in
   `fixtures/test_keys.json` only (`TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`). Production signing keys and
   publication stay outside routine implementation.

## 2. Local Checks Before Review

Run the shortest checks that establish the acceptance claims:

```sh
python3 -B sdk/registry/tools/verify_fixtures.py
cargo +stable fmt -p auxos-registry -- --check
cargo +stable clippy -p auxos-registry --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-registry --offline --locked -- --nocapture
```

Reviewers expect:

- SDK conformance fixture results (`ConformanceKit::run`) with all eight checks passing.
- Simulator determinism: two `DeveloperSimulator::run` calls with the fixture produce equal reports
  and trace digests, with two installed/updated/migrated consumers, permission denials, cross-
  consumer grant denials, and revoked publish/update denials.
- Negative coverage for tampered signatures/artifacts, canonical layout rejection, invalid
  names/versions/permissions/state/migrations, registry ordering/ownership errors, missing or
  cross-consumer grant rejection, migration conflicts, and revoked publisher/key behavior.

## 3. Review Policy

Independent review (someone other than the author) checks:

1. **Trust and permissions**: every declared permission is exercised least-privilege and added
   permissions are rejected without an explicit per-consumer grant; grants are bound to consumer,
   package, publisher, version, and manifest digest.
2. **Version and schema progression**: versions strictly increase; schema only stays equal or
   increments by one; migration descriptors are signed and deterministic; downgrade/schema-jump and
   migration-conflict tests fail transactionally without mutating installed state.
3. **Revocation readiness**: publisher and key revocation tests prove no new publish/fresh install/
   update of revoked releases is accepted and marketplace listings disappear; revocation audit
   sequence records are append-only.
4. **Two independent consumers**: both consumers install, update, and migrate independently with
   distinct local state and cannot reuse each other’s grants.
5. **Fixture hygiene**: test keys stay labeled `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`; no mock/placeholder
   bypass exists in production paths; no external crates or network access are introduced.
6. **Documentation**: README API/invariants/verification/limits/removal plan and SDK/contribution/
   revocation docs match the implemented behavior.

Package review approval is represented by accepting the signed release into a configured registry
and publishing marketplace listings only for active publishers and keys. Owners control signing
keys; self-approval of permission escalation is not recognized by the grant binding model.

## 4. Marketplace and Publication

`Marketplace::listings` / `Marketplace::search` expose signed latest releases for active publishers
and signing keys. Listings include summary, permissions, version, schema, and manifest digest so
users can inspect permission changes before installing. Distribution defaults to offline fixture
keys; external publication and real release signing require explicit repository-owner action
outside routine implementation.

## 5. Incident and Revocation Path

If a publisher key or publisher identity is suspected compromised, follow
[REVOCATION.md](REVOCATION.md). Do not publish a replacement release under the compromised key.
