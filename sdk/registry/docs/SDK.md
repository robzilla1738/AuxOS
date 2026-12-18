# Component SDK Guide (`sdk/registry`)

The SDK turns a component, agent skill, or package artifact into a canonically signed manifest
that the registry and consumers can verify deterministically.

## Build and Sign a Package

```rust
use auxos_registry::{ComponentSdk, MigrationOp, PackageKind, PackageSpec, Version};

let spec = PackageSpec::new(
    PackageKind::Component,
    "notes-component",
    "auxos-labs",
    Version::new(1, 0, 0),
    1,
)?
.with_summary("Notes component")?
.with_permissions(&["fs.read:notes"])?
.with_initial_state(&[("display_name", "notes"), ("mode", "local")])?;

let signed = ComponentSdk::build_signed(&spec, wasm_bytes, &signing_key)?;
```

Type rules:

- `PackageKind` is `component`, `skill`, or `package`.
- Package names: 1..=48 chars starting lowercase alphanumeric, then `[a-z0-9._-]`. Publisher
  names: 1..=32 chars same alphabet. Consumer ids: 1..=32 chars same alphabet.
- `Version` is `major.minor.patch`, each component 0..=65535, parsed without leading zeros.
- Permissions: max 8, each 1..=48 chars of `[a-z0-9._:/-]`, canonicalized sorted.
- Summary: 1..=160 printable ASCII bytes (0x20..=0x7e).
- Initial state: max 8 unique `key=value` entries sorted by key. Keys match
  `[a-z][a-z0-9_]{0,15}`; values are 1..=64 non-space printable ASCII bytes excluding `;` and `=`.
- Artifacts: 1..=65,536 bytes; `SignedPackage` binds the manifest to the exact artifact SHA-256.
- Signing key: caller-supplied 32-byte key (fixtures use labeled test keys only).

## Schema Migration Declarations

A manifest with `schema == 1` must not declare a migration. A manifest with `schema > 1` must
declare `migration_from == schema - 1` and 1..=4 migration ops:

```rust
use auxos_registry::MigrationOp;

let spec = PackageSpec::new(
    PackageKind::Component,
    "notes-component",
    "auxos-labs",
    Version::new(2, 0, 0),
    2,
)?
.with_summary("Notes component with sync")?
.with_permissions(&["fs.read:notes", "fs.write:notes"])?
.with_initial_state(&[("display_name", "notes"), ("mode", "local")])?
.with_migration(
    1,
    vec![
        MigrationOp::rename("display_name", "profile_name")?,
        MigrationOp::set("mode", "sync")?,
    ],
)?;
```

Ops apply in order to a clone of consumer state only when the installed schema is lower:

- `rename:<from>=<to>`: move an existing value; source missing -> `MigrationSourceMissing`,
  destination present -> `MigrationTargetExists`.
- `set:<key>=<value>`: insert or replace, refusing to exceed 8 state entries
  (`StateLimitReached`).
- `drop:<key>`: remove an existing key; missing -> `MigrationSourceMissing`.

A same-schema release (for example `2.0.0` -> `2.1.0` both schema 2) must still carry the schema-2
migration declaration in its manifest, but the consumer skips ops because the schemas match.

## Publish and Verify

```rust
let mut registry = Registry::new();
let key_id = registry.register_publisher("auxos-labs", &signing_key)?;
registry.publish(signed.clone())?;
let release = registry.verify_for_use(&signed)?;
```

The registry checks publisher registration/revocation, an active matching signing key, artifact
digest, package publisher/kind ownership, strict version increase, initial schema 1, and schema
stay-or-increment-by-one. `SignedPackage::parse` can reconstruct a signed package from manifest
bytes plus artifact bytes for review pipelines and fixtures; it validates canonical encoding and
artifact hash, while signature verification occurs against a publisher key via
`verify_signature`/the registry.

## Limits and Test Keys

`fixtures/test_keys.json` contains throwaway deterministic keys labeled
`TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`; `tools/verify_fixtures.py` validates the label, key lengths,
consumer/package names, and the Wasm artifact binding. Never ship or reuse these keys.
