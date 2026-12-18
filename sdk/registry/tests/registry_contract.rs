//! REGISTRY contract tests: signed manifests, permission grants, two independent consumers,
//! install/update/schema migration, publisher/key revocation, marketplace, simulator/conformance.

use auxos_registry::{
    ComponentSdk, ConformanceFixture, ConformanceKit, Consumer, DeveloperSimulator,
    MAX_ARTIFACT_BYTES, Marketplace, MigrationOp, PackageKind, PackageSpec, Permission,
    PermissionDiff, Registry, RegistryError, RevocationTarget, SignedPackage, SimulationFixture,
    StateEntry, Version, state_digest,
};

const FIXTURE: &str = include_str!("../fixtures/test_keys.json");
const WASM_ARTIFACT: &[u8] =
    include_bytes!("../../../runtime/components/fixtures/notes_action.wasm");
const PUBLISHER: &str = "auxos-labs";
const PARTNER: &str = "partner-skills";
const KEY_A: [u8; 32] = [0x11; 32];
const KEY_B: [u8; 32] = [0x22; 32];
const CONSUMER_A: &str = "workstation-alpha";
const CONSUMER_B: &str = "workstation-beta";
const PACKAGE: &str = "notes-component";
const SKILL: &str = "notes-skill";

fn ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn err<T, E>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

struct PackageShape<'a> {
    kind: PackageKind,
    name: &'a str,
    publisher: &'a str,
    version: Version,
    schema: u16,
    summary: &'a str,
    permissions: &'a [&'a str],
    initial_state: &'a [(&'a str, &'a str)],
    migration: Option<(u16, Vec<MigrationOp>)>,
}

fn signed_package(shape: PackageShape<'_>, key: &[u8; 32]) -> SignedPackage {
    let base = ok(PackageSpec::new(
        shape.kind,
        shape.name,
        shape.publisher,
        shape.version,
        shape.schema,
    ));
    let base = ok(base.with_summary(shape.summary));
    let base = ok(base.with_permissions(shape.permissions));
    let base = ok(base.with_initial_state(shape.initial_state));
    let base = match shape.migration {
        Some((from_schema, ops)) => ok(base.with_migration(from_schema, ops)),
        None => base,
    };
    ok(ComponentSdk::build_signed(&base, WASM_ARTIFACT, key))
}

fn build_component(
    key: &[u8; 32],
    version: Version,
    schema: u16,
    permissions: &[&str],
    initial_state: &[(&str, &str)],
    migration: Option<(u16, Vec<MigrationOp>)>,
) -> SignedPackage {
    signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: PACKAGE,
            publisher: PUBLISHER,
            version,
            schema,
            summary: "Notes component",
            permissions,
            initial_state,
            migration,
        },
        key,
    )
}

fn v1_component() -> SignedPackage {
    build_component(
        &KEY_A,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    )
}

fn v2_component() -> SignedPackage {
    build_component(
        &KEY_A,
        Version::new(2, 0, 0),
        2,
        &["fs.read:notes", "fs.write:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        Some((
            1,
            vec![
                ok(MigrationOp::rename("display_name", "profile_name")),
                ok(MigrationOp::set("mode", "sync")),
            ],
        )),
    )
}

#[test]
fn fixture_test_keys_and_wasm_artifact_bind_signed_component() {
    assert!(FIXTURE.contains("TEST_KEYS_ONLY_NOT_FOR_PRODUCTION"));
    assert!(FIXTURE.contains("1111111111111111111111111111111111111111111111111111111111111111"));
    assert!(FIXTURE.contains("2222222222222222222222222222222222222222222222222222222222222222"));
    assert!(FIXTURE.contains("runtime/components/fixtures/notes_action.wasm"));
    assert!(FIXTURE.contains(CONSUMER_A));
    assert!(FIXTURE.contains(CONSUMER_B));
    assert_eq!(&WASM_ARTIFACT[..4], b"\0asm");

    let package = v1_component();
    assert_eq!(package.artifact(), WASM_ARTIFACT);
    assert_eq!(package.manifest().publisher, PUBLISHER);
    assert_eq!(
        package.manifest().permissions,
        vec![ok(Permission::parse("fs.read:notes"))]
    );
    assert!(package.verify_signature(&KEY_A).is_ok());
    assert!(matches!(
        package.verify_signature(&KEY_B),
        Err(RegistryError::SignatureInvalid)
    ));

    let mut registry = Registry::new();
    let key_id = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let debug_registry = format!("{registry:?}");
    assert!(debug_registry.contains("redacted"));
    assert!(!debug_registry.contains("17, 17"));
    assert!(matches!(
        registry.register_publisher(PUBLISHER, &KEY_A),
        Err(RegistryError::PublisherAlreadyRegistered)
    ));
    let release_ref = ok(registry.publish(package.clone()));
    assert_eq!(release_ref.name, PACKAGE);
    assert_eq!(release_ref.publisher, PUBLISHER);
    assert_eq!(release_ref.version, Version::new(1, 0, 0));
    assert_eq!(release_ref.manifest_digest, package.manifest_digest());

    let Some(release) = registry.release(PACKAGE, &Version::new(1, 0, 0)) else {
        unreachable!();
    };
    assert_eq!(release.signing_key_id(), key_id);
    assert_eq!(release.manifest_digest(), package.manifest_digest());
    assert_eq!(release.artifact_sha256(), package.artifact_sha256());
    assert_eq!(release.published_order(), 1);
    assert_eq!(release.artifact(), WASM_ARTIFACT);
    assert_eq!(release.package(), &package);
    assert_eq!(release.manifest().name, PACKAGE);
    assert_eq!(registry.package_names(), vec![PACKAGE.to_string()]);
    assert_eq!(registry.revocation_log().len(), 0);
    assert_eq!(
        registry.releases(PACKAGE).map(|releases| releases.len()),
        Some(1)
    );
}

#[test]
fn two_independent_consumers_install_update_and_migrate_with_grants() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let v1 = v1_component();
    let v2 = v2_component();
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v2.clone()));

    let mut consumer_a = ok(Consumer::new(CONSUMER_A));
    let mut consumer_b = ok(Consumer::new(CONSUMER_B));
    let grant_a_v1 = ok(consumer_a.grant(&v1, &["fs.read:notes"]));
    let grant_b_v1 = ok(consumer_b.grant(&v1, &["fs.read:notes"]));
    let install_a = ok(consumer_a.install(&registry, &v1, Some(&grant_a_v1)));
    let install_b = ok(consumer_b.install(&registry, &v1, Some(&grant_b_v1)));
    assert_eq!(install_a.consumer, CONSUMER_A);
    assert_eq!(install_b.consumer, CONSUMER_B);
    assert_eq!(install_a.schema, 1);
    assert_eq!(install_a.permissions.len(), 1);
    assert_eq!(install_b.permissions.len(), 1);
    assert_eq!(consumer_a.state_value(PACKAGE, "mode"), Some("local"));
    assert_eq!(consumer_b.state_value(PACKAGE, "mode"), Some("local"));

    ok(consumer_a.set_state_value(PACKAGE, "display_name", "alpha"));
    ok(consumer_b.set_state_value(PACKAGE, "display_name", "beta"));

    let before = consumer_a.installed(PACKAGE).cloned();
    assert_eq!(
        err(consumer_a.update(&registry, &v2, None)),
        RegistryError::GrantRequired
    );
    assert_eq!(consumer_a.installed(PACKAGE), before.as_ref());

    let grant_b_v2 = ok(consumer_b.grant(&v2, &["fs.write:notes"]));
    assert_eq!(
        err(consumer_a.update(&registry, &v2, Some(&grant_b_v2))),
        RegistryError::GrantBindingMismatch
    );
    assert_eq!(consumer_a.installed(PACKAGE), before.as_ref());

    let grant_a_v2 = ok(consumer_a.grant(&v2, &["fs.write:notes"]));
    let receipt_a = ok(consumer_a.update(&registry, &v2, Some(&grant_a_v2)));
    assert_eq!(receipt_a.consumer, CONSUMER_A);
    assert_eq!(receipt_a.from_version, Version::new(1, 0, 0));
    assert_eq!(receipt_a.to_version, Version::new(2, 0, 0));
    assert_eq!(receipt_a.from_schema, 1);
    assert_eq!(receipt_a.to_schema, 2);
    assert!(receipt_a.migrated);
    assert_eq!(receipt_a.migration_ops_applied, 2);
    assert_eq!(
        receipt_a.added_permissions,
        vec![ok(Permission::parse("fs.write:notes"))]
    );
    assert!(receipt_a.removed_permissions.is_empty());
    assert_ne!(receipt_a.state_before_digest, receipt_a.state_after_digest);
    assert_eq!(receipt_a.artifact_sha256, v2.artifact_sha256());
    assert_eq!(
        consumer_a.state_value(PACKAGE, "profile_name"),
        Some("alpha")
    );
    assert_eq!(consumer_a.state_value(PACKAGE, "mode"), Some("sync"));
    assert_eq!(consumer_a.state_value(PACKAGE, "display_name"), None);

    let Some(installed_a) = consumer_a.installed(PACKAGE).cloned() else {
        unreachable!();
    };
    assert_eq!(installed_a.state_schema, 2);
    assert_eq!(installed_a.update_count, 1);
    assert_eq!(installed_a.migration_count, 1);
    assert_eq!(installed_a.granted_permissions.len(), 2);
    assert_eq!(installed_a.artifact, WASM_ARTIFACT);
    assert_eq!(
        state_digest(&installed_a.state),
        receipt_a.state_after_digest
    );

    assert_eq!(
        err(consumer_a.update(&registry, &v1, None)),
        RegistryError::VersionNotIncreasing
    );

    let grant_b_v2_own = ok(consumer_b.grant(&v2, &["fs.write:notes"]));
    let receipt_b = ok(consumer_b.update(&registry, &v2, Some(&grant_b_v2_own)));
    assert_eq!(receipt_b.consumer, CONSUMER_B);
    assert!(receipt_b.migrated);
    assert_eq!(
        consumer_b.state_value(PACKAGE, "profile_name"),
        Some("beta")
    );
    assert_eq!(consumer_b.state_value(PACKAGE, "mode"), Some("sync"));
    let Some(installed_b) = consumer_b.installed(PACKAGE).cloned() else {
        unreachable!();
    };
    assert_eq!(installed_b.update_count, 1);
    assert_eq!(installed_b.migration_count, 1);
    assert_ne!(
        state_digest(&installed_a.state),
        state_digest(&installed_b.state)
    );
    assert_eq!(consumer_a.installed_names(), vec![PACKAGE.to_string()]);
    assert_eq!(consumer_b.installed_names(), vec![PACKAGE.to_string()]);
}

#[test]
fn grants_are_explicit_consumer_and_manifest_bound() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let v1 = v1_component();
    let v2 = build_component(
        &KEY_A,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes", "fs.write:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v2.clone()));
    let mut consumer_a = ok(Consumer::new(CONSUMER_A));
    let mut consumer_b = ok(Consumer::new(CONSUMER_B));

    assert_eq!(
        err(consumer_a.install(&registry, &v1, None)),
        RegistryError::GrantRequired
    );
    assert!(consumer_a.installed(PACKAGE).is_none());
    assert_eq!(
        err(consumer_a.grant(&v1, &["net.sync:local"])),
        RegistryError::GrantUndeclaredPermission
    );
    let grant_a_v1 = ok(consumer_a.grant(&v1, &["fs.read:notes"]));
    assert_eq!(
        err(consumer_b.install(&registry, &v1, Some(&grant_a_v1))),
        RegistryError::GrantBindingMismatch
    );
    assert!(consumer_b.installed(PACKAGE).is_none());
    let _ = ok(consumer_a.install(&registry, &v1, Some(&grant_a_v1)));
    assert_eq!(
        err(consumer_a.install(&registry, &v1, Some(&grant_a_v1))),
        RegistryError::AlreadyInstalled
    );

    let before = consumer_a.installed(PACKAGE).cloned();
    assert_eq!(
        err(consumer_a.update(&registry, &v2, Some(&grant_a_v1))),
        RegistryError::GrantBindingMismatch
    );
    assert_eq!(consumer_a.installed(PACKAGE), before.as_ref());
    let partial = ok(consumer_a.grant(&v2, &["fs.read:notes"]));
    assert_eq!(
        err(consumer_a.update(&registry, &v2, Some(&partial))),
        RegistryError::GrantRequired
    );
    assert_eq!(consumer_a.installed(PACKAGE), before.as_ref());
    let full = ok(consumer_a.grant(&v2, &["fs.write:notes"]));
    assert_eq!(full.consumer(), CONSUMER_A);
    assert_eq!(full.package(), PACKAGE);
    assert_eq!(full.publisher(), PUBLISHER);
    assert_eq!(full.version(), Version::new(1, 1, 0));
    assert_eq!(full.manifest_digest(), v2.manifest_digest());
    assert_eq!(full.permissions().len(), 1);
    assert_eq!(
        full.permissions().first().map(Permission::as_str),
        Some("fs.write:notes")
    );
    let receipt = ok(consumer_a.update(&registry, &v2, Some(&full)));
    assert!(!receipt.migrated);
    assert_eq!(receipt.migration_ops_applied, 0);
    assert_eq!(receipt.added_permissions.len(), 1);
    assert_eq!(
        receipt.added_permissions.first().map(Permission::as_str),
        Some("fs.write:notes")
    );
    assert_eq!(
        PermissionDiff::between(&v1.manifest().permissions, &v2.manifest().permissions)
            .added
            .len(),
        1
    );
}

#[test]
fn grants_are_still_binding_when_no_new_permissions_are_required() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let no_perms = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "no-perms",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "No permissions component",
            permissions: &[],
            initial_state: &[],
            migration: None,
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(no_perms.clone()));
    let mut consumer_a = ok(Consumer::new(CONSUMER_A));
    let consumer_b = ok(Consumer::new(CONSUMER_B));
    let foreign_grant = ok(consumer_b.grant(&no_perms, &[]));
    assert_eq!(
        err(consumer_a.install(&registry, &no_perms, Some(&foreign_grant))),
        RegistryError::GrantBindingMismatch
    );
    assert!(consumer_a.installed("no-perms").is_none());
    let _ = ok(consumer_a.install(&registry, &no_perms, None));

    let v1 = v1_component();
    let v1_1 = build_component(
        &KEY_A,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v1_1.clone()));
    let grant_a = ok(consumer_a.grant(&v1, &["fs.read:notes"]));
    let _ = ok(consumer_a.install(&registry, &v1, Some(&grant_a)));
    let before = consumer_a.installed(PACKAGE).cloned();
    let foreign_update_grant = ok(consumer_b.grant(&v1_1, &["fs.read:notes"]));
    assert_eq!(
        err(consumer_a.update(&registry, &v1_1, Some(&foreign_update_grant))),
        RegistryError::GrantBindingMismatch
    );
    assert_eq!(consumer_a.installed(PACKAGE), before.as_ref());
    let receipt = ok(consumer_a.update(&registry, &v1_1, None));
    assert!(!receipt.migrated);
    assert!(receipt.added_permissions.is_empty());
}

#[test]
fn revoked_publisher_cannot_publish_or_ship_accepted_updates() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let _ = ok(registry.register_publisher(PARTNER, &KEY_B));
    let v1 = v1_component();
    let v2 = build_component(
        &KEY_A,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v2.clone()));
    let mut consumer = ok(Consumer::new(CONSUMER_A));
    let grant = ok(consumer.grant(&v1, &["fs.read:notes"]));
    let _ = ok(consumer.install(&registry, &v1, Some(&grant)));

    let revocation = ok(registry.revoke_publisher(PUBLISHER, "publisher compromised"));
    assert_eq!(revocation.sequence, 1);
    assert_eq!(revocation.publisher, PUBLISHER);
    assert_eq!(revocation.reason, "publisher compromised");
    assert!(matches!(revocation.target, RevocationTarget::Publisher));
    assert!(registry.is_publisher_revoked(PUBLISHER));
    assert!(!registry.is_publisher_revoked(PARTNER));
    assert_eq!(registry.revocation_log().len(), 1);

    let before = consumer.installed(PACKAGE).cloned();
    assert_eq!(
        err(consumer.update(&registry, &v2, None)),
        RegistryError::PublisherRevoked
    );
    assert_eq!(consumer.installed(PACKAGE), before.as_ref());
    let v3 = build_component(
        &KEY_A,
        Version::new(1, 2, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    assert_eq!(err(registry.publish(v3)), RegistryError::PublisherRevoked);
    assert_eq!(
        registry.releases(PACKAGE).map(|releases| releases.len()),
        Some(2)
    );

    let mut fresh = ok(Consumer::new(CONSUMER_B));
    let fresh_grant = ok(fresh.grant(&v1, &["fs.read:notes"]));
    assert_eq!(
        err(fresh.install(&registry, &v1, Some(&fresh_grant))),
        RegistryError::PublisherRevoked
    );
    assert!(fresh.installed(PACKAGE).is_none());
    assert!(Marketplace::listings(&registry).is_empty());
    assert!(Marketplace::search(&registry, None, "notes").is_empty());
    assert_eq!(
        err(registry.revoke_publisher(PUBLISHER, "again")),
        RegistryError::AlreadyRevoked
    );
    assert_eq!(
        err(registry.revoke_publisher("missing-publisher", "reason")),
        RegistryError::UnknownPublisher
    );
    assert_eq!(
        err(registry.revoke_publisher(PARTNER, "")),
        RegistryError::InvalidReason
    );
    let second = ok(registry.revoke_publisher(PARTNER, "retired partner"));
    assert_eq!(second.sequence, 2);
    assert_eq!(registry.revocation_log().len(), 2);
    assert_eq!(
        registry
            .revocation_log()
            .first()
            .map(|record| record.sequence),
        Some(1)
    );
}

#[test]
fn revoked_signing_key_blocks_stale_releases_and_rotation_continues() {
    let mut registry = Registry::new();
    let key1_id = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let v1 = v1_component();
    let _ = ok(registry.publish(v1.clone()));
    let key2_id = ok(registry.add_publisher_key(PUBLISHER, &KEY_B));
    assert_ne!(key1_id, key2_id);
    assert_eq!(
        err(registry.add_publisher_key(PUBLISHER, &KEY_B)),
        RegistryError::KeyExists
    );
    assert_eq!(
        err(registry.add_publisher_key("missing-publisher", &KEY_B)),
        RegistryError::UnknownPublisher
    );
    let v1_1 = build_component(
        &KEY_A,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    let _ = ok(registry.publish(v1_1.clone()));
    let mut consumer = ok(Consumer::new(CONSUMER_A));
    let grant = ok(consumer.grant(&v1, &["fs.read:notes"]));
    let _ = ok(consumer.install(&registry, &v1, Some(&grant)));

    let revocation = ok(registry.revoke_key(PUBLISHER, key1_id, "test key compromised"));
    assert_eq!(revocation.sequence, 1);
    assert!(matches!(
        revocation.target,
        RevocationTarget::SigningKey(id) if id == key1_id
    ));
    assert!(registry.is_signing_key_revoked(PUBLISHER, key1_id));
    assert!(!registry.is_signing_key_revoked(PUBLISHER, key2_id));
    assert_eq!(
        err(registry.revoke_key(PUBLISHER, key1_id, "again")),
        RegistryError::AlreadyRevoked
    );
    assert_eq!(
        err(registry.revoke_key(PUBLISHER, 0, "missing")),
        RegistryError::KeyNotFound
    );
    assert!(Marketplace::listings(&registry).is_empty());
    assert!(Marketplace::search(&registry, None, "notes").is_empty());

    let stale_publish = build_component(
        &KEY_A,
        Version::new(1, 2, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    assert_eq!(
        err(registry.publish(stale_publish)),
        RegistryError::SigningKeyRevoked
    );
    let before = consumer.installed(PACKAGE).cloned();
    assert_eq!(
        err(consumer.update(&registry, &v1_1, None)),
        RegistryError::SigningKeyRevoked
    );
    assert_eq!(consumer.installed(PACKAGE), before.as_ref());
    let mut fresh = ok(Consumer::new(CONSUMER_B));
    let fresh_grant = ok(fresh.grant(&v1, &["fs.read:notes"]));
    assert_eq!(
        err(fresh.install(&registry, &v1, Some(&fresh_grant))),
        RegistryError::SigningKeyRevoked
    );

    let v2 = build_component(
        &KEY_B,
        Version::new(2, 0, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes"), ("mode", "local")],
        None,
    );
    let _ = ok(registry.publish(v2.clone()));
    let listings = Marketplace::listings(&registry);
    assert_eq!(listings.len(), 1);
    assert_eq!(
        listings
            .first()
            .map(|listing| (listing.name.as_str(), listing.signing_key_id)),
        Some((PACKAGE, key2_id))
    );
    let receipt = ok(consumer.update(&registry, &v2, None));
    assert_eq!(receipt.to_version, Version::new(2, 0, 0));
    assert!(!receipt.migrated);
    assert_eq!(receipt.migration_ops_applied, 0);
    assert_eq!(
        err(registry.revoke_key(PUBLISHER, key2_id, "last key")),
        RegistryError::LastSigningKey
    );
    assert!(!registry.is_signing_key_revoked(PUBLISHER, key2_id));
    assert!(matches!(
        registry.add_publisher_key(PUBLISHER, &KEY_B),
        Err(RegistryError::KeyExists)
    ));
}

#[test]
fn signed_manifest_canonical_artifact_and_validation_negatives() {
    let package = v1_component();
    let mut tampered_bytes = package.manifest_bytes().to_vec();
    let signature_index = tampered_bytes.len() - 2;
    tampered_bytes[signature_index] = if tampered_bytes[signature_index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let tampered = ok(SignedPackage::parse(&tampered_bytes, WASM_ARTIFACT));
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    assert_eq!(
        err(registry.publish(tampered)),
        RegistryError::SignatureInvalid
    );

    let text = ok(core::str::from_utf8(package.manifest_bytes()));
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    let first = lines.remove(0);
    let second = lines.remove(0);
    let mut reordered = String::new();
    reordered.push_str(second);
    reordered.push_str(first);
    for line in lines {
        reordered.push_str(line);
    }
    assert_eq!(
        err(SignedPackage::parse(reordered.as_bytes(), WASM_ARTIFACT)),
        RegistryError::NonCanonicalManifest
    );
    let sorted_permissions = build_component(
        &KEY_A,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes", "fs.write:notes"],
        &[],
        None,
    );
    let sorted_permissions_text = ok(core::str::from_utf8(sorted_permissions.manifest_bytes()));
    let distinct_unsorted = sorted_permissions_text.replace(
        "permissions=fs.read:notes,fs.write:notes",
        "permissions=fs.write:notes,fs.read:notes",
    );
    assert_ne!(distinct_unsorted, sorted_permissions_text);
    assert_eq!(
        err(SignedPackage::parse(
            distinct_unsorted.as_bytes(),
            WASM_ARTIFACT
        )),
        RegistryError::NonCanonicalManifest
    );
    let too_many_permissions = sorted_permissions_text.replace(
        "permissions=fs.read:notes,fs.write:notes",
        "permissions=fs.read:notes,fs.write:notes,a0,a1,a2,a3,a4,a5,a6",
    );
    assert_eq!(
        err(SignedPackage::parse(
            too_many_permissions.as_bytes(),
            WASM_ARTIFACT
        )),
        RegistryError::InvalidPermission
    );
    assert_eq!(
        err(SignedPackage::parse(
            b"format=auxos.registry.manifest.v1\n",
            WASM_ARTIFACT
        )),
        RegistryError::InvalidManifest
    );
    let mut bad_artifact = WASM_ARTIFACT.to_vec();
    let Some(first_byte) = bad_artifact.first_mut() else {
        unreachable!();
    };
    *first_byte ^= 0xff;
    assert_eq!(
        err(SignedPackage::parse(
            package.manifest_bytes(),
            &bad_artifact
        )),
        RegistryError::ArtifactHashMismatch
    );
    let unknown = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "ghost-package",
            publisher: "ghost-publisher",
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Ghost package",
            permissions: &["fs.read:notes"],
            initial_state: &[],
            migration: None,
        },
        &KEY_A,
    );
    assert_eq!(
        err(registry.publish(unknown)),
        RegistryError::UnknownPublisher
    );

    assert_eq!(
        err(PackageSpec::new(
            PackageKind::Component,
            "Bad_Name",
            PUBLISHER,
            Version::new(1, 0, 0),
            1
        )),
        RegistryError::InvalidPackageName
    );
    assert_eq!(
        err(PackageSpec::new(
            PackageKind::Component,
            PACKAGE,
            "bad publisher",
            Version::new(1, 0, 0),
            1
        )),
        RegistryError::InvalidPublisherName
    );
    assert_eq!(
        err(PackageSpec::new(
            PackageKind::Component,
            PACKAGE,
            PUBLISHER,
            Version::new(1, 0, 0),
            0
        )),
        RegistryError::InvalidManifest
    );
    assert_eq!(err(Version::parse("1.2")), RegistryError::InvalidVersion);
    assert_eq!(err(Version::parse("01.2.3")), RegistryError::InvalidVersion);
    assert_eq!(
        err(Version::parse("1.2.3.4")),
        RegistryError::InvalidVersion
    );
    assert_eq!(
        err(Version::parse("70000.0.0")),
        RegistryError::InvalidVersion
    );
    assert_eq!(
        err(PackageSpec::new(
            PackageKind::Component,
            PACKAGE,
            PUBLISHER,
            Version::new(70_000, 0, 0),
            1
        )),
        RegistryError::InvalidVersion
    );
    assert_eq!(
        err(Permission::parse("Bad Permission")),
        RegistryError::InvalidPermission
    );
    assert_eq!(
        err(Consumer::new("Bad Consumer")),
        RegistryError::InvalidConsumerId
    );

    let valid_spec = ok(ok(PackageSpec::new(
        PackageKind::Component,
        PACKAGE,
        PUBLISHER,
        Version::new(1, 0, 0),
        1,
    ))
    .with_summary("Notes component"));
    assert_eq!(
        err(valid_spec.clone().with_summary("")),
        RegistryError::InvalidSummary
    );
    assert_eq!(
        err(valid_spec.clone().with_permissions(&["Bad Permission"])),
        RegistryError::InvalidPermission
    );
    assert_eq!(
        err(valid_spec
            .clone()
            .with_permissions(&["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8",])),
        RegistryError::InvalidPermission
    );
    assert_eq!(
        err(valid_spec
            .clone()
            .with_initial_state(&[("BadKey", "value")])),
        RegistryError::InvalidStateKey
    );
    assert_eq!(
        err(valid_spec
            .clone()
            .with_initial_state(&[("key", "bad value")])),
        RegistryError::InvalidStateValue
    );
    assert_eq!(
        err(valid_spec.clone().with_migration(1, Vec::new())),
        RegistryError::InvalidMigration
    );
    assert_eq!(
        err(MigrationOp::rename("same", "same")),
        RegistryError::InvalidMigration
    );
    assert_eq!(
        err(MigrationOp::set("key", "bad;value")),
        RegistryError::InvalidStateValue
    );
    assert_eq!(
        err(StateEntry::new("BadKey", "value")),
        RegistryError::InvalidStateKey
    );

    let duplicate_permissions_spec = ok(valid_spec
        .clone()
        .with_permissions(&["fs.read:notes", "fs.read:notes"]));
    let duplicate_permissions = ok(duplicate_permissions_spec.with_initial_state(&[]));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &duplicate_permissions,
            WASM_ARTIFACT,
            &KEY_A
        )),
        RegistryError::InvalidPermission
    );
    let duplicate_state_spec = ok(valid_spec.clone().with_permissions(&["fs.read:notes"]));
    let duplicate_state =
        ok(duplicate_state_spec
            .with_initial_state(&[("display_name", "a"), ("display_name", "b")]));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &duplicate_state,
            WASM_ARTIFACT,
            &KEY_A
        )),
        RegistryError::InvalidStateEntries
    );
    let schema_two_spec = ok(PackageSpec::new(
        PackageKind::Component,
        PACKAGE,
        PUBLISHER,
        Version::new(2, 0, 0),
        2,
    ));
    let schema_two_missing = ok(schema_two_spec.with_summary("Missing migration"));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &schema_two_missing,
            WASM_ARTIFACT,
            &KEY_A
        )),
        RegistryError::InvalidMigration
    );
    let schema_one_base = ok(PackageSpec::new(
        PackageKind::Component,
        PACKAGE,
        PUBLISHER,
        Version::new(1, 0, 0),
        1,
    ));
    let schema_one_summary = ok(schema_one_base.with_summary("Schema one migration"));
    let schema_one_permissions = ok(schema_one_summary.with_permissions(&["fs.read:notes"]));
    let schema_one_state = ok(schema_one_permissions.with_initial_state(&[]));
    let schema_one_migration =
        ok(schema_one_state.with_migration(1, vec![ok(MigrationOp::set("mode", "sync"))]));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &schema_one_migration,
            WASM_ARTIFACT,
            &KEY_A
        )),
        RegistryError::InvalidMigration
    );
    let schema_two_base = ok(PackageSpec::new(
        PackageKind::Component,
        PACKAGE,
        PUBLISHER,
        Version::new(2, 0, 0),
        2,
    ));
    let schema_two_summary = ok(schema_two_base.with_summary("Bad migration source"));
    let schema_two_permissions = ok(schema_two_summary.with_permissions(&["fs.read:notes"]));
    let schema_two_state = ok(schema_two_permissions.with_initial_state(&[]));
    let schema_two_bad_from =
        ok(schema_two_state.with_migration(2, vec![ok(MigrationOp::set("mode", "sync"))]));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &schema_two_bad_from,
            WASM_ARTIFACT,
            &KEY_A
        )),
        RegistryError::InvalidMigration
    );
    let empty_artifact_spec_base = ok(valid_spec.clone().with_permissions(&["fs.read:notes"]));
    let empty_artifact_spec = ok(empty_artifact_spec_base.with_initial_state(&[]));
    assert_eq!(
        err(ComponentSdk::build_signed(
            &empty_artifact_spec,
            &[],
            &KEY_A
        )),
        RegistryError::EmptyArtifact
    );
    let oversized = vec![0u8; MAX_ARTIFACT_BYTES + 1];
    assert_eq!(
        err(ComponentSdk::build_signed(
            &empty_artifact_spec,
            &oversized,
            &KEY_A
        )),
        RegistryError::ArtifactTooLarge
    );

    let unsorted = build_component(
        &KEY_A,
        Version::new(1, 0, 0),
        1,
        &["fs.write:notes", "fs.read:notes"],
        &[],
        None,
    );

    assert_eq!(
        unsorted.manifest().permissions,
        vec![
            ok(Permission::parse("fs.read:notes")),
            ok(Permission::parse("fs.write:notes")),
        ]
    );
    assert!(
        ok(core::str::from_utf8(unsorted.manifest_bytes()))
            .starts_with("format=auxos.registry.manifest.v1\nkind=component\n")
    );
}

#[test]
fn registry_enforces_ownership_versioning_schema_and_identity_negatives() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let _ = ok(registry.register_publisher(PARTNER, &KEY_B));
    let v1 = v1_component();
    let _ = ok(registry.publish(v1.clone()));
    assert_eq!(
        err(registry.publish(v1.clone())),
        RegistryError::DuplicateVersion
    );
    let older = build_component(
        &KEY_A,
        Version::new(0, 9, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes")],
        None,
    );
    assert_eq!(
        err(registry.publish(older)),
        RegistryError::VersionNotIncreasing
    );
    let foreign = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: PACKAGE,
            publisher: PARTNER,
            version: Version::new(2, 0, 0),
            schema: 1,
            summary: "Partner notes component",
            permissions: &["fs.read:notes"],
            initial_state: &[],
            migration: None,
        },
        &KEY_B,
    );
    assert_eq!(
        err(registry.publish(foreign)),
        RegistryError::PackageOwnedByOther
    );
    let morphed = signed_package(
        PackageShape {
            kind: PackageKind::Skill,
            name: PACKAGE,
            publisher: PUBLISHER,
            version: Version::new(2, 0, 0),
            schema: 1,
            summary: "Morphed skill",
            permissions: &["fs.read:notes"],
            initial_state: &[],
            migration: None,
        },
        &KEY_A,
    );
    assert_eq!(err(registry.publish(morphed)), RegistryError::KindMismatch);

    let initial_schema = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "initial-schema",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 2,
            summary: "Starts at schema two",
            permissions: &["fs.read:notes"],
            initial_state: &[("mode", "local")],
            migration: Some((1, vec![ok(MigrationOp::set("mode", "sync"))])),
        },
        &KEY_A,
    );
    assert_eq!(
        err(registry.publish(initial_schema)),
        RegistryError::InvalidInitialSchema
    );

    let walk_v1 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "schema-walk",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Schema walk component",
            permissions: &["fs.read:notes"],
            initial_state: &[("mode", "local")],
            migration: None,
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(walk_v1));
    let walk_jump = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "schema-walk",
            publisher: PUBLISHER,
            version: Version::new(2, 0, 0),
            schema: 3,
            summary: "Schema walk jump",
            permissions: &["fs.read:notes"],
            initial_state: &[("mode", "local")],
            migration: Some((2, vec![ok(MigrationOp::set("mode", "sync"))])),
        },
        &KEY_A,
    );
    assert_eq!(
        err(registry.publish(walk_jump)),
        RegistryError::SchemaJumpRefused
    );
    let walk_v2 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "schema-walk",
            publisher: PUBLISHER,
            version: Version::new(2, 0, 0),
            schema: 2,
            summary: "Schema walk v2",
            permissions: &["fs.read:notes"],
            initial_state: &[("mode", "local")],
            migration: Some((1, vec![ok(MigrationOp::set("mode", "sync"))])),
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(walk_v2));
    let walk_downgrade = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "schema-walk",
            publisher: PUBLISHER,
            version: Version::new(3, 0, 0),
            schema: 1,
            summary: "Schema walk downgrade",
            permissions: &["fs.read:notes"],
            initial_state: &[("mode", "local")],
            migration: None,
        },
        &KEY_A,
    );
    assert_eq!(
        err(registry.publish(walk_downgrade)),
        RegistryError::SchemaDowngrade
    );

    let unpublished = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "unpublished",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Unpublished component",
            permissions: &["fs.read:notes"],
            initial_state: &[],
            migration: None,
        },
        &KEY_A,
    );
    assert_eq!(
        err(registry.verify_for_use(&unpublished)),
        RegistryError::ReleaseNotFound
    );
    let mut different_signature = v1.manifest_bytes().to_vec();
    let signature_index = different_signature.len() - 2;
    different_signature[signature_index] = if different_signature[signature_index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let altered = ok(SignedPackage::parse(&different_signature, WASM_ARTIFACT));
    assert_eq!(
        err(registry.verify_for_use(&altered)),
        RegistryError::ReleaseDigestMismatch
    );
    assert_eq!(
        err(registry.publish(altered)),
        RegistryError::SignatureInvalid
    );
    let Some(release) = registry.latest_release("schema-walk") else {
        unreachable!();
    };
    assert_eq!(release.manifest().version, Version::new(2, 0, 0));
    assert!(Registry::default().package_names().is_empty());
}

#[test]
fn schema_migration_conflicts_are_transactional_and_leave_state_intact() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let v1 = build_component(
        &KEY_A,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        &[("display_name", "notes")],
        None,
    );
    let v2 = build_component(
        &KEY_A,
        Version::new(2, 0, 0),
        2,
        &["fs.read:notes"],
        &[("display_name", "notes")],
        Some((
            1,
            vec![
                ok(MigrationOp::rename("display_name", "profile_name")),
                ok(MigrationOp::set("mode", "sync")),
            ],
        )),
    );
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v2.clone()));
    let mut consumer = ok(Consumer::new(CONSUMER_A));
    let grant = ok(consumer.grant(&v1, &["fs.read:notes"]));
    let _ = ok(consumer.install(&registry, &v1, Some(&grant)));
    ok(consumer.set_state_value(PACKAGE, "profile_name", "occupied"));
    let before = consumer.installed(PACKAGE).cloned();
    assert_eq!(
        err(consumer.update(&registry, &v2, None)),
        RegistryError::MigrationTargetExists
    );
    assert_eq!(consumer.installed(PACKAGE), before.as_ref());
    assert_eq!(
        consumer.state_value(PACKAGE, "profile_name"),
        Some("occupied")
    );
    assert_eq!(consumer.state_value(PACKAGE, "display_name"), Some("notes"));
    assert_eq!(consumer.state_value(PACKAGE, "mode"), None);

    let m1 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "missing-component",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Missing source component",
            permissions: &[],
            initial_state: &[("mode", "local")],
            migration: None,
        },
        &KEY_A,
    );
    let m2 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "missing-component",
            publisher: PUBLISHER,
            version: Version::new(2, 0, 0),
            schema: 2,
            summary: "Missing source component v2",
            permissions: &[],
            initial_state: &[("mode", "local")],
            migration: Some((
                1,
                vec![
                    ok(MigrationOp::rename("display_name", "profile_name")),
                    ok(MigrationOp::set("mode", "sync")),
                ],
            )),
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(m1.clone()));
    let _ = ok(registry.publish(m2.clone()));
    let mut missing = ok(Consumer::new(CONSUMER_B));
    let _ = ok(missing.install(&registry, &m1, None));
    let before_missing = missing.installed("missing-component").cloned();
    assert_eq!(
        err(missing.update(&registry, &m2, None)),
        RegistryError::MigrationSourceMissing
    );
    assert_eq!(
        missing.installed("missing-component"),
        before_missing.as_ref()
    );
    assert_eq!(
        missing.state_value("missing-component", "mode"),
        Some("local")
    );

    let mut idle = ok(Consumer::new("idle-consumer"));
    assert_eq!(
        err(idle.set_state_value(PACKAGE, "mode", "sync")),
        RegistryError::NotInstalled
    );
    assert_eq!(
        err(consumer.set_state_value(PACKAGE, "Bad", "x")),
        RegistryError::InvalidStateKey
    );
    assert_eq!(
        err(consumer.set_state_value(PACKAGE, "mode", "bad value")),
        RegistryError::InvalidStateValue
    );
    for key in ["k1", "k2", "k3", "k4", "k5", "k6"] {
        ok(consumer.set_state_value(PACKAGE, key, "value"));
    }
    assert_eq!(
        err(consumer.set_state_value(PACKAGE, "k7", "value")),
        RegistryError::StateLimitReached
    );
}

#[test]
fn same_schema_updates_skip_migration_ops_and_schema_jumps_are_refused() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let v1 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "migration-package",
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Migration package v1",
            permissions: &[],
            initial_state: &[("display_name", "notes"), ("mode", "local")],
            migration: None,
        },
        &KEY_A,
    );
    let v2 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "migration-package",
            publisher: PUBLISHER,
            version: Version::new(2, 0, 0),
            schema: 2,
            summary: "Migration package v2",
            permissions: &[],
            initial_state: &[("display_name", "notes"), ("mode", "local")],
            migration: Some((
                1,
                vec![
                    ok(MigrationOp::rename("display_name", "profile_name")),
                    ok(MigrationOp::set("mode", "sync")),
                ],
            )),
        },
        &KEY_A,
    );
    let v2_1 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "migration-package",
            publisher: PUBLISHER,
            version: Version::new(2, 1, 0),
            schema: 2,
            summary: "Migration package v2.1",
            permissions: &[],
            initial_state: &[("display_name", "notes"), ("mode", "local")],
            migration: Some((1, vec![ok(MigrationOp::set("mode", "should-not-run"))])),
        },
        &KEY_A,
    );
    let v3 = signed_package(
        PackageShape {
            kind: PackageKind::Component,
            name: "migration-package",
            publisher: PUBLISHER,
            version: Version::new(3, 0, 0),
            schema: 3,
            summary: "Migration package v3",
            permissions: &[],
            initial_state: &[("display_name", "notes"), ("mode", "local")],
            migration: Some((2, vec![ok(MigrationOp::set("mode", "final"))])),
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(v1.clone()));
    let _ = ok(registry.publish(v2.clone()));
    let _ = ok(registry.publish(v2_1.clone()));
    let _ = ok(registry.publish(v3.clone()));

    let mut consumer = ok(Consumer::new(CONSUMER_A));
    let _ = ok(consumer.install(&registry, &v1, None));
    let receipt_v2 = ok(consumer.update(&registry, &v2, None));
    assert!(receipt_v2.migrated);
    assert_eq!(receipt_v2.migration_ops_applied, 2);
    ok(consumer.set_state_value("migration-package", "profile_name", "alpha"));
    let receipt_same = ok(consumer.update(&registry, &v2_1, None));
    assert!(!receipt_same.migrated);
    assert_eq!(receipt_same.migration_ops_applied, 0);
    assert_eq!(
        consumer.state_value("migration-package", "profile_name"),
        Some("alpha")
    );
    assert_eq!(
        consumer.state_value("migration-package", "mode"),
        Some("sync")
    );
    assert_eq!(
        consumer
            .installed("migration-package")
            .map(|installed| installed.update_count),
        Some(2)
    );
    assert_eq!(
        consumer
            .installed("migration-package")
            .map(|installed| installed.migration_count),
        Some(1)
    );

    let mut jumper = ok(Consumer::new(CONSUMER_B));
    let _ = ok(jumper.install(&registry, &v1, None));
    let before_jump = jumper.installed("migration-package").cloned();
    assert_eq!(
        err(jumper.update(&registry, &v3, None)),
        RegistryError::MigrationUnsupported
    );
    assert_eq!(jumper.installed("migration-package"), before_jump.as_ref());
    assert_eq!(
        jumper.state_value("migration-package", "mode"),
        Some("local")
    );
}

#[test]
fn skill_marketplace_lists_and_searches_active_signed_packages() {
    let mut registry = Registry::new();
    let _ = ok(registry.register_publisher(PUBLISHER, &KEY_A));
    let component = v1_component();
    let _ = ok(registry.publish(component));
    let skill = signed_package(
        PackageShape {
            kind: PackageKind::Skill,
            name: SKILL,
            publisher: PUBLISHER,
            version: Version::new(1, 0, 0),
            schema: 1,
            summary: "Safe notes summarizer skill",
            permissions: &["skill.invoke:notes"],
            initial_state: &[],
            migration: None,
        },
        &KEY_A,
    );
    let _ = ok(registry.publish(skill));

    let listings = Marketplace::listings(&registry);
    assert_eq!(listings.len(), 2);
    assert_eq!(
        listings
            .iter()
            .map(|listing| listing.name.as_str())
            .collect::<Vec<_>>(),
        vec![PACKAGE, SKILL]
    );
    let skill_listings = Marketplace::skill_listings(&registry);
    assert_eq!(skill_listings.len(), 1);
    let Some(listing) = skill_listings.first() else {
        unreachable!();
    };
    assert_eq!(listing.name, SKILL);
    assert_eq!(listing.kind, PackageKind::Skill);
    assert_eq!(listing.publisher, PUBLISHER);
    assert_eq!(listing.version, Version::new(1, 0, 0));
    assert_eq!(listing.schema, 1);
    assert_eq!(listing.summary, "Safe notes summarizer skill");
    assert_eq!(
        listing.permission_names(),
        vec!["skill.invoke:notes".to_string()]
    );
    assert_eq!(
        Marketplace::search(&registry, Some(PackageKind::Skill), "summar").len(),
        1
    );
    assert!(Marketplace::search(&registry, Some(PackageKind::Component), "summar").is_empty());
    assert_eq!(Marketplace::search(&registry, None, "component").len(), 1);
    assert_eq!(Marketplace::search(&registry, None, "NOTES").len(), 2);

    let _ = ok(registry.revoke_publisher(PUBLISHER, "retired"));
    assert!(Marketplace::listings(&registry).is_empty());
    assert!(Marketplace::search(&registry, None, "notes").is_empty());
    assert!(Marketplace::skill_listings(&registry).is_empty());
}

#[test]
fn simulator_conformance_and_drill_summary() {
    let conformance_fixture = ConformanceFixture {
        publisher: PUBLISHER.to_string(),
        signing_key: KEY_A,
        partner: PARTNER.to_string(),
        partner_key: KEY_B,
        package: PACKAGE.to_string(),
        skill: SKILL.to_string(),
        artifact: WASM_ARTIFACT.to_vec(),
        consumer_a: CONSUMER_A.to_string(),
        consumer_b: CONSUMER_B.to_string(),
    };
    let report = ConformanceKit::run(&conformance_fixture);
    assert!(
        report.all_passed(),
        "conformance failures: {:?}",
        report.failed_checks()
    );
    assert_eq!(report.total(), 8);
    assert_eq!(report.passed(), 8);
    assert_eq!(report.checks().len(), 8);
    assert_ne!(report.report_digest(), [0u8; 32]);

    let simulation = SimulationFixture {
        publisher: PUBLISHER.to_string(),
        signing_key: KEY_A,
        component_name: PACKAGE.to_string(),
        skill_name: SKILL.to_string(),
        artifact: WASM_ARTIFACT.to_vec(),
        consumer_a: CONSUMER_A.to_string(),
        consumer_b: CONSUMER_B.to_string(),
        display_name_a: "alpha".to_string(),
        display_name_b: "beta".to_string(),
    };
    let first = ok(DeveloperSimulator::run(&simulation));
    let second = ok(DeveloperSimulator::run(&simulation));
    assert_eq!(first, second);
    assert_eq!(first.trace_digest, second.trace_digest);
    assert_ne!(first.trace_digest, [0u8; 32]);
    assert!(!first.events.is_empty());
    assert_eq!(first.events.first().map(|event| event.step), Some(1));
    assert!(first.all_checks_passed());
    assert_eq!(first.installed_consumers, 2);
    assert_eq!(first.updated_consumers, 2);
    assert_eq!(first.migrated_consumers, 2);
    assert_eq!(first.grant_denials, 2);
    assert_eq!(first.cross_consumer_denials, 2);
    assert_eq!(first.revoked_publish_denials, 1);
    assert_eq!(first.revoked_update_denials, 1);
    assert_eq!(first.marketplace_skill_listings_before, 1);
    assert_eq!(first.marketplace_skill_listings_after, 0);
    assert!(first.states_distinct);
    assert!(first.migration_preserved_data);

    println!(
        "REGISTRY_DRILL status=pass consumers_installed={} consumers_updated={} consumers_migrated={} grants_required_denied={} cross_consumer_denied={} revoked_publish_denied={} revoked_update_denied={} marketplace_skill_before={} marketplace_skill_after={} conformance_checks={}/{} simulator_deterministic=1",
        first.installed_consumers,
        first.updated_consumers,
        first.migrated_consumers,
        first.grant_denials,
        first.cross_consumer_denials,
        first.revoked_publish_denials,
        first.revoked_update_denials,
        first.marketplace_skill_listings_before,
        first.marketplace_skill_listings_after,
        report.passed(),
        report.total(),
    );
}
