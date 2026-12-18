//! Deterministic developer simulator exercising SDK, registry, marketplace, consumers,
//! permission grants, migration, and revocation end to end with caller-supplied test keys.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::consumer::{Consumer, InstallReceipt, UpdateReceipt};
use crate::error::RegistryError;
use crate::marketplace::Marketplace;
use crate::registry::{Registry, ReleaseRef, RevocationTarget};
use crate::sdk::{ComponentSdk, PackageSpec};
use crate::types::{MigrationOp, PackageKind, Version, sha256_digest, state_digest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationFixture {
    pub publisher: String,
    pub signing_key: [u8; 32],
    pub component_name: String,
    pub skill_name: String,
    pub artifact: Vec<u8>,
    pub consumer_a: String,
    pub consumer_b: String,
    pub display_name_a: String,
    pub display_name_b: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationEvent {
    pub step: u32,
    pub actor: String,
    pub action: String,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatorReport {
    pub events: Vec<SimulationEvent>,
    pub installed_consumers: u8,
    pub updated_consumers: u8,
    pub migrated_consumers: u8,
    pub grant_denials: u8,
    pub cross_consumer_denials: u8,
    pub revoked_publish_denials: u8,
    pub revoked_update_denials: u8,
    pub marketplace_skill_listings_before: u8,
    pub marketplace_skill_listings_after: u8,
    pub states_distinct: bool,
    pub migration_preserved_data: bool,
    pub trace_digest: [u8; 32],
}

impl SimulatorReport {
    pub fn all_checks_passed(&self) -> bool {
        self.installed_consumers == 2
            && self.updated_consumers == 2
            && self.migrated_consumers == 2
            && self.grant_denials >= 2
            && self.cross_consumer_denials >= 2
            && self.revoked_publish_denials == 1
            && self.revoked_update_denials == 1
            && self.marketplace_skill_listings_before == 1
            && self.marketplace_skill_listings_after == 0
            && self.states_distinct
            && self.migration_preserved_data
    }
}

#[derive(Debug)]
pub struct DeveloperSimulator;

impl DeveloperSimulator {
    pub fn run(fixture: &SimulationFixture) -> Result<SimulatorReport, RegistryError> {
        let mut events = Vec::new();
        let mut registry = Registry::new();
        let _key_id = registry.register_publisher(&fixture.publisher, &fixture.signing_key)?;
        push_event(&mut events, "registry", "register_publisher", "ok");

        let v1_spec = PackageSpec::new(
            PackageKind::Component,
            &fixture.component_name,
            &fixture.publisher,
            Version::new(1, 0, 0),
            1,
        )?
        .with_summary("AuxOS notes component")?
        .with_permissions(&["fs.read:notes"])?
        .with_initial_state(&[("display_name", "notes"), ("mode", "local")])?;
        let v1 = ComponentSdk::build_signed(&v1_spec, &fixture.artifact, &fixture.signing_key)?;
        let _v1_ref: ReleaseRef = registry.publish(v1.clone())?;
        push_event(&mut events, "registry", "publish component 1.0.0", "ok");

        let skill_spec = PackageSpec::new(
            PackageKind::Skill,
            &fixture.skill_name,
            &fixture.publisher,
            Version::new(1, 0, 0),
            1,
        )?
        .with_summary("Safe notes summarizer skill")?
        .with_permissions(&["skill.invoke:notes"])?;
        let skill =
            ComponentSdk::build_signed(&skill_spec, &fixture.artifact, &fixture.signing_key)?;
        let _skill_ref: ReleaseRef = registry.publish(skill)?;
        push_event(&mut events, "registry", "publish skill 1.0.0", "ok");

        let skill_listings_before =
            Marketplace::search(&registry, Some(PackageKind::Skill), "summar");
        let marketplace_skill_listings_before = u8::try_from(skill_listings_before.len())
            .map_err(|_| RegistryError::CapacityExceeded)?;
        push_event(&mut events, "marketplace", "search skill summar", "ok");

        let mut consumer_a = Consumer::new(&fixture.consumer_a)?;
        let mut consumer_b = Consumer::new(&fixture.consumer_b)?;
        let mut installed_consumers = 0u8;
        let mut updated_consumers = 0u8;
        let mut migrated_consumers = 0u8;
        let mut grant_denials = 0u8;
        let mut cross_consumer_denials = 0u8;

        let v1_action = format!("install {} 1.0.0", fixture.component_name);
        if record_error(
            &mut events,
            &fixture.consumer_a,
            &v1_action,
            consumer_a.install(&registry, &v1, None),
            RegistryError::GrantRequired,
        )? {
            grant_denials = grant_denials.saturating_add(1);
        }
        let grant_a_v1 = consumer_a.grant(&v1, &["fs.read:notes"])?;
        push_event(
            &mut events,
            &fixture.consumer_a,
            "grant fs.read:notes 1.0.0",
            "ok",
        );
        let install_a: InstallReceipt = consumer_a.install(&registry, &v1, Some(&grant_a_v1))?;
        if install_a.consumer == fixture.consumer_a && install_a.schema == 1 {
            installed_consumers = installed_consumers.saturating_add(1);
            push_event(&mut events, &fixture.consumer_a, &v1_action, "installed");
        }
        if record_error(
            &mut events,
            &fixture.consumer_b,
            &v1_action,
            consumer_b.install(&registry, &v1, Some(&grant_a_v1)),
            RegistryError::GrantBindingMismatch,
        )? {
            cross_consumer_denials = cross_consumer_denials.saturating_add(1);
        }
        let grant_b_v1 = consumer_b.grant(&v1, &["fs.read:notes"])?;
        push_event(
            &mut events,
            &fixture.consumer_b,
            "grant fs.read:notes 1.0.0",
            "ok",
        );
        let install_b: InstallReceipt = consumer_b.install(&registry, &v1, Some(&grant_b_v1))?;
        if install_b.consumer == fixture.consumer_b && install_b.schema == 1 {
            installed_consumers = installed_consumers.saturating_add(1);
            push_event(&mut events, &fixture.consumer_b, &v1_action, "installed");
        }
        consumer_a.set_state_value(
            &fixture.component_name,
            "display_name",
            &fixture.display_name_a,
        )?;
        consumer_b.set_state_value(
            &fixture.component_name,
            "display_name",
            &fixture.display_name_b,
        )?;
        push_event(&mut events, &fixture.consumer_a, "set display_name", "ok");
        push_event(&mut events, &fixture.consumer_b, "set display_name", "ok");

        let v2_spec = PackageSpec::new(
            PackageKind::Component,
            &fixture.component_name,
            &fixture.publisher,
            Version::new(2, 0, 0),
            2,
        )?
        .with_summary("AuxOS notes component with local sync")?
        .with_permissions(&["fs.read:notes", "fs.write:notes"])?
        .with_initial_state(&[("display_name", "notes"), ("mode", "local")])?
        .with_migration(
            1,
            vec![
                MigrationOp::rename("display_name", "profile_name")?,
                MigrationOp::set("mode", "sync")?,
            ],
        )?;
        let v2 = ComponentSdk::build_signed(&v2_spec, &fixture.artifact, &fixture.signing_key)?;
        let _v2_ref: ReleaseRef = registry.publish(v2.clone())?;
        push_event(&mut events, "registry", "publish component 2.0.0", "ok");

        let v2_action = format!("update {} 2.0.0", fixture.component_name);
        if record_error(
            &mut events,
            &fixture.consumer_a,
            &v2_action,
            consumer_a.update(&registry, &v2, None),
            RegistryError::GrantRequired,
        )? {
            grant_denials = grant_denials.saturating_add(1);
        }
        let grant_a_v2 = consumer_a.grant(&v2, &["fs.write:notes"])?;
        push_event(
            &mut events,
            &fixture.consumer_a,
            "grant fs.write:notes 2.0.0",
            "ok",
        );
        let update_a: UpdateReceipt = consumer_a.update(&registry, &v2, Some(&grant_a_v2))?;
        if update_a.migrated && update_a.from_schema == 1 && update_a.to_schema == 2 {
            updated_consumers = updated_consumers.saturating_add(1);
            migrated_consumers = migrated_consumers.saturating_add(1);
            push_event(
                &mut events,
                &fixture.consumer_a,
                &v2_action,
                "updated_migrated",
            );
        } else {
            push_event(
                &mut events,
                &fixture.consumer_a,
                &v2_action,
                "updated_without_migration",
            );
        }
        if record_error(
            &mut events,
            &fixture.consumer_b,
            &v2_action,
            consumer_b.update(&registry, &v2, Some(&grant_a_v2)),
            RegistryError::GrantBindingMismatch,
        )? {
            cross_consumer_denials = cross_consumer_denials.saturating_add(1);
        }
        let grant_b_v2 = consumer_b.grant(&v2, &["fs.write:notes"])?;
        push_event(
            &mut events,
            &fixture.consumer_b,
            "grant fs.write:notes 2.0.0",
            "ok",
        );
        let update_b: UpdateReceipt = consumer_b.update(&registry, &v2, Some(&grant_b_v2))?;
        if update_b.migrated && update_b.from_schema == 1 && update_b.to_schema == 2 {
            updated_consumers = updated_consumers.saturating_add(1);
            migrated_consumers = migrated_consumers.saturating_add(1);
            push_event(
                &mut events,
                &fixture.consumer_b,
                &v2_action,
                "updated_migrated",
            );
        } else {
            push_event(
                &mut events,
                &fixture.consumer_b,
                &v2_action,
                "updated_without_migration",
            );
        }

        let consumer_a_data_ok = consumer_a.state_value(&fixture.component_name, "profile_name")
            == Some(fixture.display_name_a.as_str())
            && consumer_a.state_value(&fixture.component_name, "mode") == Some("sync")
            && consumer_a
                .state_value(&fixture.component_name, "display_name")
                .is_none();
        let consumer_b_data_ok = consumer_b.state_value(&fixture.component_name, "profile_name")
            == Some(fixture.display_name_b.as_str())
            && consumer_b.state_value(&fixture.component_name, "mode") == Some("sync")
            && consumer_b
                .state_value(&fixture.component_name, "display_name")
                .is_none();
        let state_a_digest = consumer_a
            .installed(&fixture.component_name)
            .map(|installed| state_digest(&installed.state))
            .unwrap_or([0u8; 32]);
        let state_b_digest = consumer_b
            .installed(&fixture.component_name)
            .map(|installed| state_digest(&installed.state))
            .unwrap_or([0u8; 32]);
        let states_distinct = state_a_digest != state_b_digest;
        let migration_preserved_data = consumer_a_data_ok && consumer_b_data_ok;

        let v3_spec = PackageSpec::new(
            PackageKind::Component,
            &fixture.component_name,
            &fixture.publisher,
            Version::new(3, 0, 0),
            3,
        )?
        .with_summary("AuxOS notes component final schema")?
        .with_permissions(&["fs.read:notes", "fs.write:notes"])?
        .with_initial_state(&[("display_name", "notes"), ("mode", "local")])?
        .with_migration(2, vec![MigrationOp::set("mode", "final")?])?;
        let v3 = ComponentSdk::build_signed(&v3_spec, &fixture.artifact, &fixture.signing_key)?;
        let _v3_ref: ReleaseRef = registry.publish(v3.clone())?;
        push_event(&mut events, "registry", "publish component 3.0.0", "ok");

        let revocation =
            registry.revoke_publisher(&fixture.publisher, "simulated publisher revocation")?;
        if !matches!(revocation.target, RevocationTarget::Publisher) {
            return Err(RegistryError::InvalidManifest);
        }
        push_event(&mut events, "registry", "revoke_publisher", "ok");

        let mut revoked_update_denials = 0u8;
        if record_error(
            &mut events,
            &fixture.consumer_a,
            &format!("update {} 3.0.0", fixture.component_name),
            consumer_a.update(&registry, &v3, None),
            RegistryError::PublisherRevoked,
        )? {
            revoked_update_denials = revoked_update_denials.saturating_add(1);
        }

        let v4_spec = PackageSpec::new(
            PackageKind::Component,
            &fixture.component_name,
            &fixture.publisher,
            Version::new(3, 1, 0),
            3,
        )?
        .with_summary("AuxOS notes component post-revocation")?
        .with_permissions(&["fs.read:notes", "fs.write:notes"])?
        .with_initial_state(&[("display_name", "notes"), ("mode", "local")])?
        .with_migration(2, vec![MigrationOp::set("mode", "final")?])?;
        let v4 = ComponentSdk::build_signed(&v4_spec, &fixture.artifact, &fixture.signing_key)?;
        let mut revoked_publish_denials = 0u8;
        if record_error(
            &mut events,
            "registry",
            "publish component 3.1.0",
            registry.publish(v4),
            RegistryError::PublisherRevoked,
        )? {
            revoked_publish_denials = revoked_publish_denials.saturating_add(1);
        }

        let skill_listings_after =
            Marketplace::search(&registry, Some(PackageKind::Skill), "summar");
        let marketplace_skill_listings_after = u8::try_from(skill_listings_after.len())
            .map_err(|_| RegistryError::CapacityExceeded)?;
        push_event(&mut events, "marketplace", "search skill summar", "ok");

        let trace_digest = compute_trace_digest(&events);
        Ok(SimulatorReport {
            events,
            installed_consumers,
            updated_consumers,
            migrated_consumers,
            grant_denials,
            cross_consumer_denials,
            revoked_publish_denials,
            revoked_update_denials,
            marketplace_skill_listings_before,
            marketplace_skill_listings_after,
            states_distinct,
            migration_preserved_data,
            trace_digest,
        })
    }
}

fn push_event(events: &mut Vec<SimulationEvent>, actor: &str, action: &str, outcome: &str) {
    let step = u32::try_from(events.len().saturating_add(1)).unwrap_or(u32::MAX);
    events.push(SimulationEvent {
        step,
        actor: actor.to_string(),
        action: action.to_string(),
        outcome: outcome.to_string(),
    });
}

fn record_error<T>(
    events: &mut Vec<SimulationEvent>,
    actor: &str,
    action: &str,
    result: Result<T, RegistryError>,
    expected: RegistryError,
) -> Result<bool, RegistryError> {
    match result {
        Ok(_) => {
            push_event(events, actor, action, "unexpected_ok");
            Ok(false)
        }
        Err(error) if error == expected => {
            push_event(events, actor, action, expected.as_str());
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn compute_trace_digest(events: &[SimulationEvent]) -> [u8; 32] {
    let mut buffer = String::new();
    for event in events {
        buffer.push_str(&format!(
            "{}|{}|{}|{}\n",
            event.step, event.actor, event.action, event.outcome
        ));
    }
    sha256_digest(buffer.as_bytes())
}
