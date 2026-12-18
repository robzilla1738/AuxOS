//! Consumer installs, updates, schema migrations, explicit permission grants, and local state.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::RegistryError;
use crate::manifest::{Manifest, SignedPackage};
use crate::registry::Registry;
use crate::types::{
    MAX_STATE_ENTRIES, Permission, PermissionDiff, Version, apply_migration_op, state_digest,
    validate_consumer_id, validate_state_key, validate_state_value,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionGrant {
    consumer: String,
    package: String,
    publisher: String,
    version: Version,
    manifest_digest: [u8; 32],
    permissions: Vec<Permission>,
}

impl PermissionGrant {
    pub fn consumer(&self) -> &str {
        &self.consumer
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    pub fn publisher(&self) -> &str {
        &self.publisher
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub manifest: Manifest,
    pub manifest_digest: [u8; 32],
    pub artifact: Vec<u8>,
    pub artifact_sha256: [u8; 32],
    pub granted_permissions: Vec<Permission>,
    pub state_schema: u16,
    pub state: BTreeMap<String, String>,
    pub update_count: u32,
    pub migration_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReceipt {
    pub consumer: String,
    pub package: String,
    pub publisher: String,
    pub version: Version,
    pub schema: u16,
    pub permissions: Vec<Permission>,
    pub artifact_sha256: [u8; 32],
    pub state_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReceipt {
    pub consumer: String,
    pub package: String,
    pub from_version: Version,
    pub to_version: Version,
    pub from_schema: u16,
    pub to_schema: u16,
    pub migrated: bool,
    pub migration_ops_applied: u8,
    pub added_permissions: Vec<Permission>,
    pub removed_permissions: Vec<Permission>,
    pub state_before_digest: [u8; 32],
    pub state_after_digest: [u8; 32],
    pub artifact_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    id: String,
    installed: BTreeMap<String, InstalledPackage>,
}

impl Consumer {
    pub fn new(id: &str) -> Result<Self, RegistryError> {
        validate_consumer_id(id)?;
        Ok(Self {
            id: id.to_string(),
            installed: BTreeMap::new(),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn installed(&self, package: &str) -> Option<&InstalledPackage> {
        self.installed.get(package)
    }

    pub fn installed_names(&self) -> Vec<String> {
        self.installed.keys().cloned().collect()
    }

    pub fn state_value(&self, package: &str, key: &str) -> Option<&str> {
        self.installed
            .get(package)
            .and_then(|installed| installed.state.get(key))
            .map(String::as_str)
    }

    /// Edit local consumer state for a package before a later migration.
    pub fn set_state_value(
        &mut self,
        package: &str,
        key: &str,
        value: &str,
    ) -> Result<(), RegistryError> {
        validate_state_key(key)?;
        validate_state_value(value)?;
        let Some(installed) = self.installed.get_mut(package) else {
            return Err(RegistryError::NotInstalled);
        };
        if !installed.state.contains_key(key) && installed.state.len() >= MAX_STATE_ENTRIES {
            return Err(RegistryError::StateLimitReached);
        }
        let _previous = installed.state.insert(key.to_string(), value.to_string());
        Ok(())
    }

    /// Issue a consumer-bound grant for an explicit subset of declared permissions.
    pub fn grant(
        &self,
        signed: &SignedPackage,
        approved: &[&str],
    ) -> Result<PermissionGrant, RegistryError> {
        let manifest = signed.manifest();
        let mut permissions = Vec::new();
        for token in approved {
            let permission = Permission::parse(token)?;
            if !manifest.permissions.contains(&permission) {
                return Err(RegistryError::GrantUndeclaredPermission);
            }
            permissions.push(permission);
        }
        permissions.sort();
        permissions.dedup();
        Ok(PermissionGrant {
            consumer: self.id.clone(),
            package: manifest.name.clone(),
            publisher: manifest.publisher.clone(),
            version: manifest.version,
            manifest_digest: signed.manifest_digest(),
            permissions,
        })
    }

    pub fn install(
        &mut self,
        registry: &Registry,
        signed: &SignedPackage,
        grant: Option<&PermissionGrant>,
    ) -> Result<InstallReceipt, RegistryError> {
        let manifest = signed.manifest();
        if self.installed.contains_key(&manifest.name) {
            return Err(RegistryError::AlreadyInstalled);
        }
        let _release = registry.verify_for_use(signed)?;
        let required = manifest.permissions.clone();
        self.authorize_update(signed, &required, grant)?;
        let mut state = BTreeMap::new();
        for entry in &manifest.initial_state {
            let _previous = state.insert(entry.key.clone(), entry.value.clone());
        }
        let digest = state_digest(&state);
        let package = InstalledPackage {
            manifest: manifest.clone(),
            manifest_digest: signed.manifest_digest(),
            artifact: signed.artifact().to_vec(),
            artifact_sha256: manifest.artifact_sha256,
            granted_permissions: manifest.permissions.clone(),
            state_schema: manifest.schema,
            state,
            update_count: 0,
            migration_count: 0,
        };
        let _previous = self.installed.insert(manifest.name.clone(), package);
        Ok(InstallReceipt {
            consumer: self.id.clone(),
            package: manifest.name.clone(),
            publisher: manifest.publisher.clone(),
            version: manifest.version,
            schema: manifest.schema,
            permissions: manifest.permissions.clone(),
            artifact_sha256: manifest.artifact_sha256,
            state_digest: digest,
        })
    }

    pub fn update(
        &mut self,
        registry: &Registry,
        signed: &SignedPackage,
        grant: Option<&PermissionGrant>,
    ) -> Result<UpdateReceipt, RegistryError> {
        let name = signed.manifest().name.clone();
        let Some(installed) = self.installed.get(&name) else {
            return Err(RegistryError::NotInstalled);
        };
        let snapshot = installed.clone();
        let _release = registry.verify_for_use(signed)?;
        let manifest = signed.manifest().clone();
        if manifest.publisher != snapshot.manifest.publisher {
            return Err(RegistryError::PublisherMismatch);
        }
        if manifest.kind != snapshot.manifest.kind {
            return Err(RegistryError::KindMismatch);
        }
        if manifest.version <= snapshot.manifest.version {
            return Err(RegistryError::VersionNotIncreasing);
        }
        let from_schema = snapshot.state_schema;
        if manifest.schema < from_schema {
            return Err(RegistryError::SchemaDowngrade);
        }
        let migrating = manifest.schema > from_schema;
        if migrating && manifest.schema != from_schema.saturating_add(1) {
            return Err(RegistryError::MigrationUnsupported);
        }
        let migration = if migrating {
            let Some(migration) = manifest.migration.as_ref() else {
                return Err(RegistryError::MigrationRequired);
            };
            if migration.from_schema != from_schema {
                return Err(RegistryError::MigrationUnsupported);
            }
            Some(migration)
        } else {
            None
        };
        let diff = PermissionDiff::between(&snapshot.manifest.permissions, &manifest.permissions);
        self.authorize_update(signed, &diff.added, grant)?;
        let mut new_state = snapshot.state.clone();
        let before_digest = state_digest(&new_state);
        let ops_applied = if let Some(migration) = migration {
            for op in &migration.ops {
                apply_migration_op(op, &mut new_state)?;
            }
            u8::try_from(migration.ops.len()).map_err(|_| RegistryError::InvalidMigration)?
        } else {
            0
        };
        let after_digest = state_digest(&new_state);
        let new_update_count = snapshot
            .update_count
            .checked_add(1)
            .ok_or(RegistryError::CapacityExceeded)?;
        let new_migration_count = snapshot
            .migration_count
            .checked_add(u32::from(migrating))
            .ok_or(RegistryError::CapacityExceeded)?;
        let Some(target) = self.installed.get_mut(&name) else {
            return Err(RegistryError::NotInstalled);
        };
        target.manifest = manifest.clone();
        target.manifest_digest = signed.manifest_digest();
        target.artifact = signed.artifact().to_vec();
        target.artifact_sha256 = manifest.artifact_sha256;
        target.granted_permissions = manifest.permissions.clone();
        target.state_schema = manifest.schema;
        target.state = new_state;
        target.update_count = new_update_count;
        target.migration_count = new_migration_count;
        Ok(UpdateReceipt {
            consumer: self.id.clone(),
            package: name,
            from_version: snapshot.manifest.version,
            to_version: manifest.version,
            from_schema,
            to_schema: manifest.schema,
            migrated: migrating,
            migration_ops_applied: ops_applied,
            added_permissions: diff.added,
            removed_permissions: diff.removed,
            state_before_digest: before_digest,
            state_after_digest: after_digest,
            artifact_sha256: manifest.artifact_sha256,
        })
    }

    fn authorize_update(
        &self,
        signed: &SignedPackage,
        required: &[Permission],
        grant: Option<&PermissionGrant>,
    ) -> Result<(), RegistryError> {
        let Some(grant) = grant else {
            return if required.is_empty() {
                Ok(())
            } else {
                Err(RegistryError::GrantRequired)
            };
        };
        let manifest = signed.manifest();
        let binding_matches = grant.consumer == self.id
            && grant.package == manifest.name
            && grant.publisher == manifest.publisher
            && grant.version == manifest.version
            && grant.manifest_digest == signed.manifest_digest();
        if !binding_matches {
            return Err(RegistryError::GrantBindingMismatch);
        }
        for permission in required {
            if !grant.permissions.contains(permission) {
                return Err(RegistryError::GrantRequired);
            }
        }
        Ok(())
    }
}
