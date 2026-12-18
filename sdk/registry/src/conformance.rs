//! Conformance kit: executable checks over SDK signing, permissions, migration,
//! independent consumers, marketplace filtering, publisher/key revocation, and simulator.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::consumer::Consumer;
use crate::error::RegistryError;
use crate::manifest::SignedPackage;
use crate::marketplace::Marketplace;
use crate::registry::{Registry, RevocationTarget};
use crate::sdk::{ComponentSdk, PackageSpec};
use crate::simulator::{DeveloperSimulator, SimulationFixture};
use crate::types::{
    MAX_ARTIFACT_BYTES, MigrationOp, PackageKind, Version, sha256_digest, state_digest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceFixture {
    pub publisher: String,
    pub signing_key: [u8; 32],
    pub partner: String,
    pub partner_key: [u8; 32],
    pub package: String,
    pub skill: String,
    pub artifact: Vec<u8>,
    pub consumer_a: String,
    pub consumer_b: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceCheck {
    pub name: &'static str,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceReport {
    checks: Vec<ConformanceCheck>,
}

impl ConformanceReport {
    pub fn checks(&self) -> &[ConformanceCheck] {
        &self.checks
    }

    pub fn passed(&self) -> usize {
        self.checks.iter().filter(|check| check.passed).count()
    }

    pub fn total(&self) -> usize {
        self.checks.len()
    }

    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn failed_checks(&self) -> Vec<&'static str> {
        self.checks
            .iter()
            .filter(|check| !check.passed)
            .map(|check| check.name)
            .collect()
    }

    pub fn report_digest(&self) -> [u8; 32] {
        let mut text = String::new();
        for check in &self.checks {
            text.push_str(check.name);
            text.push('=');
            text.push_str(if check.passed { "pass" } else { "fail" });
            text.push('\n');
        }
        sha256_digest(text.as_bytes())
    }
}

#[derive(Debug)]
pub struct ConformanceKit;

impl ConformanceKit {
    pub fn run(fixture: &ConformanceFixture) -> ConformanceReport {
        let checks = vec![
            ConformanceCheck {
                name: "signed_manifest_and_canonical_encoding",
                passed: check_signed_manifest(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "artifact_integrity_and_bounds",
                passed: check_artifact_integrity(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "permissions_require_explicit_grant",
                passed: check_permissions_grant(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "two_independent_consumers_install_update_migrate",
                passed: check_two_consumers(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "revoked_publisher_cannot_publish_or_update",
                passed: check_publisher_revocation(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "revoked_signing_key_and_rotation",
                passed: check_key_revocation(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "marketplace_catalog_and_search",
                passed: check_marketplace(fixture).unwrap_or(false),
            },
            ConformanceCheck {
                name: "developer_simulator_deterministic",
                passed: check_simulator(fixture).unwrap_or(false),
            },
        ];
        ConformanceReport { checks }
    }
}

fn component_spec(
    fixture: &ConformanceFixture,
    version: Version,
    schema: u16,
    permissions: &[&str],
) -> Result<PackageSpec, RegistryError> {
    PackageSpec::new(
        PackageKind::Component,
        &fixture.package,
        &fixture.publisher,
        version,
        schema,
    )?
    .with_summary("Conformance notes component")?
    .with_permissions(permissions)?
    .with_initial_state(&[("display_name", "notes"), ("mode", "local")])
}

fn component_with_key(
    fixture: &ConformanceFixture,
    signing_key: &[u8; 32],
    version: Version,
    schema: u16,
    permissions: &[&str],
    migration: Option<(u16, Vec<MigrationOp>)>,
) -> Result<SignedPackage, RegistryError> {
    let mut spec = component_spec(fixture, version, schema, permissions)?;
    if let Some((from_schema, ops)) = migration {
        spec = spec.with_migration(from_schema, ops)?;
    }
    ComponentSdk::build_signed(&spec, &fixture.artifact, signing_key)
}

fn check_signed_manifest(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let package = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(package.clone())?;
    let forged = component_with_key(
        fixture,
        &fixture.partner_key,
        Version::new(1, 0, 1),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let wrong_key_denied = matches!(
        registry.publish(forged),
        Err(RegistryError::SignatureInvalid)
    );
    let bytes = package.manifest_bytes();
    if bytes.len() < 2 {
        return Ok(false);
    }
    let mut tampered_bytes = bytes.to_vec();
    let last_signature_index = tampered_bytes.len() - 2;
    tampered_bytes[last_signature_index] = if tampered_bytes[last_signature_index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let tampered_package = SignedPackage::parse(&tampered_bytes, &fixture.artifact)?;
    let tampered_denied = matches!(
        registry.publish(tampered_package),
        Err(RegistryError::SignatureInvalid)
    );
    let Some(first_end) = bytes.iter().position(|&byte| byte == b'\n') else {
        return Ok(false);
    };
    let Some(second_rel) = bytes[first_end + 1..]
        .iter()
        .position(|&byte| byte == b'\n')
    else {
        return Ok(false);
    };
    let second_end = first_end + 1 + second_rel;
    let mut reordered = Vec::with_capacity(bytes.len());
    reordered.extend_from_slice(&bytes[first_end + 1..=second_end]);
    reordered.extend_from_slice(&bytes[..=first_end]);
    reordered.extend_from_slice(&bytes[second_end + 1..]);
    let noncanonical_denied = matches!(
        SignedPackage::parse(&reordered, &fixture.artifact),
        Err(RegistryError::NonCanonicalManifest)
    );
    let signature_ok = package.verify_signature(&fixture.signing_key).is_ok();
    Ok(wrong_key_denied && tampered_denied && noncanonical_denied && signature_ok)
}

fn check_artifact_integrity(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let package = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let mut bad_artifact = fixture.artifact.clone();
    let Some(first_byte) = bad_artifact.first_mut() else {
        return Ok(false);
    };
    *first_byte ^= 0xff;
    let tampered_rejected = matches!(
        SignedPackage::parse(package.manifest_bytes(), &bad_artifact),
        Err(RegistryError::ArtifactHashMismatch)
    );
    let spec = component_spec(fixture, Version::new(1, 0, 0), 1, &["fs.read:notes"])?;
    let empty_rejected = matches!(
        ComponentSdk::build_signed(&spec, &[], &fixture.signing_key),
        Err(RegistryError::EmptyArtifact)
    );
    let oversized = vec![0u8; MAX_ARTIFACT_BYTES + 1];
    let oversize_rejected = matches!(
        ComponentSdk::build_signed(&spec, &oversized, &fixture.signing_key),
        Err(RegistryError::ArtifactTooLarge)
    );
    Ok(tampered_rejected && empty_rejected && oversize_rejected)
}

fn check_permissions_grant(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let v1 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v1.clone())?;
    let mut consumer = Consumer::new(&fixture.consumer_a)?;
    let install_without_grant_denied = matches!(
        consumer.install(&registry, &v1, None),
        Err(RegistryError::GrantRequired)
    );
    let undeclared_grant_denied = matches!(
        consumer.grant(&v1, &["net.sync:local"]),
        Err(RegistryError::GrantUndeclaredPermission)
    );
    let grant_v1 = consumer.grant(&v1, &["fs.read:notes"])?;
    let installed = consumer.install(&registry, &v1, Some(&grant_v1)).is_ok();
    let v2 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes", "fs.write:notes"],
        None,
    )?;
    let _published = registry.publish(v2.clone())?;
    let before = consumer.installed(&fixture.package).cloned();
    let update_without_grant_denied = matches!(
        consumer.update(&registry, &v2, None),
        Err(RegistryError::GrantRequired)
    );
    let unchanged_after_denial = consumer.installed(&fixture.package) == before.as_ref();
    let partial_grant = consumer.grant(&v2, &["fs.read:notes"])?;
    let update_with_partial_grant_denied = matches!(
        consumer.update(&registry, &v2, Some(&partial_grant)),
        Err(RegistryError::GrantRequired)
    );
    let grant_v2 = consumer.grant(&v2, &["fs.write:notes"])?;
    let receipt = consumer.update(&registry, &v2, Some(&grant_v2))?;
    let update_ok = !receipt.migrated
        && receipt.added_permissions.len() == 1
        && receipt
            .added_permissions
            .first()
            .is_some_and(|permission| permission.as_str() == "fs.write:notes")
        && consumer
            .installed(&fixture.package)
            .is_some_and(|installed| installed.granted_permissions.len() == 2);
    Ok(install_without_grant_denied
        && undeclared_grant_denied
        && installed
        && update_without_grant_denied
        && unchanged_after_denial
        && update_with_partial_grant_denied
        && update_ok)
}

fn check_two_consumers(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let v1 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v1.clone())?;
    let v2 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(2, 0, 0),
        2,
        &["fs.read:notes", "fs.write:notes"],
        Some((
            1,
            vec![
                MigrationOp::rename("display_name", "profile_name")?,
                MigrationOp::set("mode", "sync")?,
            ],
        )),
    )?;
    let _published = registry.publish(v2.clone())?;
    let mut consumer_a = Consumer::new(&fixture.consumer_a)?;
    let mut consumer_b = Consumer::new(&fixture.consumer_b)?;
    let grant_a_v1 = consumer_a.grant(&v1, &["fs.read:notes"])?;
    let install_a = consumer_a
        .install(&registry, &v1, Some(&grant_a_v1))
        .is_ok();
    let cross_install_denied = matches!(
        consumer_b.install(&registry, &v1, Some(&grant_a_v1)),
        Err(RegistryError::GrantBindingMismatch)
    );
    let grant_b_v1 = consumer_b.grant(&v1, &["fs.read:notes"])?;
    let install_b = consumer_b
        .install(&registry, &v1, Some(&grant_b_v1))
        .is_ok();
    consumer_a.set_state_value(&fixture.package, "display_name", "alpha")?;
    consumer_b.set_state_value(&fixture.package, "display_name", "beta")?;
    let grant_a_v2 = consumer_a.grant(&v2, &["fs.write:notes"])?;
    let receipt_a = consumer_a.update(&registry, &v2, Some(&grant_a_v2))?;
    let cross_update_denied = matches!(
        consumer_b.update(&registry, &v2, Some(&grant_a_v2)),
        Err(RegistryError::GrantBindingMismatch)
    );
    let grant_b_v2 = consumer_b.grant(&v2, &["fs.write:notes"])?;
    let receipt_b = consumer_b.update(&registry, &v2, Some(&grant_b_v2))?;
    let states_ok = consumer_a.state_value(&fixture.package, "profile_name") == Some("alpha")
        && consumer_a.state_value(&fixture.package, "mode") == Some("sync")
        && consumer_a
            .state_value(&fixture.package, "display_name")
            .is_none()
        && consumer_b.state_value(&fixture.package, "profile_name") == Some("beta")
        && consumer_b.state_value(&fixture.package, "mode") == Some("sync")
        && consumer_b
            .state_value(&fixture.package, "display_name")
            .is_none();
    let digest_a = consumer_a
        .installed(&fixture.package)
        .map(|installed| state_digest(&installed.state))
        .unwrap_or([0u8; 32]);
    let digest_b = consumer_b
        .installed(&fixture.package)
        .map(|installed| state_digest(&installed.state))
        .unwrap_or([0u8; 32]);
    let receipts_ok = receipt_a.migrated
        && receipt_b.migrated
        && receipt_a.from_schema == 1
        && receipt_a.to_schema == 2
        && receipt_b.from_schema == 1
        && receipt_b.to_schema == 2
        && receipt_a.consumer == fixture.consumer_a
        && receipt_b.consumer == fixture.consumer_b;
    Ok(install_a
        && install_b
        && cross_install_denied
        && cross_update_denied
        && states_ok
        && digest_a != digest_b
        && receipts_ok)
}

fn check_publisher_revocation(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let v1 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v1.clone())?;
    let mut consumer = Consumer::new(&fixture.consumer_a)?;
    let grant_v1 = consumer.grant(&v1, &["fs.read:notes"])?;
    let _installed = consumer.install(&registry, &v1, Some(&grant_v1))?;
    let v2 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v2.clone())?;
    let revocation = registry.revoke_publisher(&fixture.publisher, "conformance revocation")?;
    let revoked_flagged = registry.is_publisher_revoked(&fixture.publisher)
        && matches!(revocation.target, RevocationTarget::Publisher)
        && revocation.sequence == 1
        && registry.revocation_log().len() == 1;
    let update_refused = matches!(
        consumer.update(&registry, &v2, None),
        Err(RegistryError::PublisherRevoked)
    );
    let installed_unchanged = consumer
        .installed(&fixture.package)
        .is_some_and(|installed| installed.manifest.version == Version::new(1, 0, 0));
    let v3 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 2, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let publish_denied = matches!(registry.publish(v3), Err(RegistryError::PublisherRevoked));
    let mut fresh = Consumer::new(&fixture.consumer_b)?;
    let grant_fresh = fresh.grant(&v1, &["fs.read:notes"])?;
    let fresh_install_denied = matches!(
        fresh.install(&registry, &v1, Some(&grant_fresh)),
        Err(RegistryError::PublisherRevoked)
    );
    let revoke_again_denied = matches!(
        registry.revoke_publisher(&fixture.publisher, "again"),
        Err(RegistryError::AlreadyRevoked)
    );
    let marketplace_empty = Marketplace::search(&registry, None, &fixture.package).is_empty();
    Ok(revoked_flagged
        && update_refused
        && installed_unchanged
        && publish_denied
        && fresh_install_denied
        && revoke_again_denied
        && marketplace_empty)
}

fn check_key_revocation(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let key1_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let v1 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v1.clone())?;
    let key2_id = registry.add_publisher_key(&fixture.publisher, &fixture.partner_key)?;
    let duplicate_key_denied = matches!(
        registry.add_publisher_key(&fixture.publisher, &fixture.partner_key),
        Err(RegistryError::KeyExists)
    );
    let v1_1 = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 1, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(v1_1.clone())?;
    let mut consumer = Consumer::new(&fixture.consumer_a)?;
    let grant_v1 = consumer.grant(&v1, &["fs.read:notes"])?;
    let _installed = consumer.install(&registry, &v1, Some(&grant_v1))?;
    let revocation =
        registry.revoke_key(&fixture.publisher, key1_id, "conformance key revocation")?;
    let key_revoked_ok = registry.is_signing_key_revoked(&fixture.publisher, key1_id)
        && matches!(revocation.target, RevocationTarget::SigningKey(id) if id == key1_id)
        && registry.revocation_log().len() == 1;
    let stale_publish = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 2, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let stale_publish_denied = matches!(
        registry.publish(stale_publish),
        Err(RegistryError::SigningKeyRevoked)
    );
    let stale_update_denied = matches!(
        consumer.update(&registry, &v1_1, None),
        Err(RegistryError::SigningKeyRevoked)
    );
    let mut fresh = Consumer::new(&fixture.consumer_b)?;
    let grant_fresh = fresh.grant(&v1, &["fs.read:notes"])?;
    let stale_install_denied = matches!(
        fresh.install(&registry, &v1, Some(&grant_fresh)),
        Err(RegistryError::SigningKeyRevoked)
    );
    let v2 = component_with_key(
        fixture,
        &fixture.partner_key,
        Version::new(2, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let new_key_publish_ok = registry.publish(v2.clone()).is_ok();
    let updated_ok = consumer
        .update(&registry, &v2, None)
        .is_ok_and(|receipt| receipt.to_version == Version::new(2, 0, 0));
    let last_key_protected = matches!(
        registry.revoke_key(&fixture.publisher, key2_id, "last key"),
        Err(RegistryError::LastSigningKey)
    );
    Ok(duplicate_key_denied
        && key_revoked_ok
        && stale_publish_denied
        && stale_update_denied
        && stale_install_denied
        && new_key_publish_ok
        && updated_ok
        && last_key_protected)
}

fn check_marketplace(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let mut registry = Registry::new();
    let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
    let component = component_with_key(
        fixture,
        &fixture.signing_key,
        Version::new(1, 0, 0),
        1,
        &["fs.read:notes"],
        None,
    )?;
    let _published = registry.publish(component)?;
    let skill_spec = PackageSpec::new(
        PackageKind::Skill,
        &fixture.skill,
        &fixture.publisher,
        Version::new(1, 0, 0),
        1,
    )?
    .with_summary("Safe notes summarizer skill")?
    .with_permissions(&["skill.invoke:notes"])?;
    let skill = ComponentSdk::build_signed(&skill_spec, &fixture.artifact, &fixture.signing_key)?;
    let _published = registry.publish(skill)?;
    let listings = Marketplace::listings(&registry);
    let listings_ok = listings.len() == 2
        && listings.iter().any(|listing| {
            listing.name == fixture.package && listing.kind == PackageKind::Component
        })
        && listings
            .iter()
            .any(|listing| listing.name == fixture.skill && listing.kind == PackageKind::Skill);
    let search_skill = Marketplace::search(&registry, Some(PackageKind::Skill), "summar");
    let skill_ok = search_skill.len() == 1
        && search_skill.first().is_some_and(|listing| {
            listing.name == fixture.skill
                && listing.kind == PackageKind::Skill
                && listing.permission_names() == vec!["skill.invoke:notes".to_string()]
        });
    let skill_listings = Marketplace::skill_listings(&registry);
    let skill_listings_ok = skill_listings.len() == 1
        && skill_listings
            .first()
            .is_some_and(|l| l.name == fixture.skill);
    let search_component = Marketplace::search(&registry, None, "conformance");
    let search_component_ok = search_component.len() == 1
        && search_component
            .first()
            .is_some_and(|listing| listing.name == fixture.package);
    let _revocation = registry.revoke_publisher(&fixture.publisher, "marketplace revocation")?;
    let hidden_after_revoke = Marketplace::listings(&registry).is_empty()
        && Marketplace::search(&registry, None, "").is_empty();
    Ok(listings_ok && skill_ok && skill_listings_ok && search_component_ok && hidden_after_revoke)
}

fn check_simulator(fixture: &ConformanceFixture) -> Result<bool, RegistryError> {
    let simulation = SimulationFixture {
        publisher: fixture.publisher.clone(),
        signing_key: fixture.signing_key,
        component_name: fixture.package.clone(),
        skill_name: fixture.skill.clone(),
        artifact: fixture.artifact.clone(),
        consumer_a: fixture.consumer_a.clone(),
        consumer_b: fixture.consumer_b.clone(),
        display_name_a: "alpha".to_string(),
        display_name_b: "beta".to_string(),
    };
    let first = DeveloperSimulator::run(&simulation)?;
    let second = DeveloperSimulator::run(&simulation)?;
    Ok(first == second && first.all_checks_passed() && first.trace_digest == second.trace_digest)
}
