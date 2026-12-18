//! Component/skill/package SDK manifest builder and signing entry point.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auxos_boot_handoff::sha256::Sha256;

use crate::error::RegistryError;
use crate::manifest::{Manifest, SignedPackage};
use crate::types::{
    MAX_PERMISSIONS, MAX_STATE_ENTRIES, MAX_VERSION, Migration, MigrationOp, PackageKind,
    Permission, StateEntry, Version, validate_package_name, validate_publisher_name,
    validate_summary,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSpec {
    kind: PackageKind,
    name: String,
    publisher: String,
    version: Version,
    schema: u16,
    summary: String,
    permissions: Vec<Permission>,
    initial_state: Vec<StateEntry>,
    migration: Option<Migration>,
}

impl PackageSpec {
    pub fn new(
        kind: PackageKind,
        name: &str,
        publisher: &str,
        version: Version,
        schema: u16,
    ) -> Result<Self, RegistryError> {
        validate_package_name(name)?;
        validate_publisher_name(publisher)?;
        if version.major > MAX_VERSION || version.minor > MAX_VERSION || version.patch > MAX_VERSION
        {
            return Err(RegistryError::InvalidVersion);
        }
        if schema == 0 {
            return Err(RegistryError::InvalidManifest);
        }
        Ok(Self {
            kind,
            name: name.to_string(),
            publisher: publisher.to_string(),
            version,
            schema,
            summary: String::new(),
            permissions: Vec::new(),
            initial_state: Vec::new(),
            migration: None,
        })
    }

    pub fn with_summary(mut self, summary: &str) -> Result<Self, RegistryError> {
        validate_summary(summary)?;
        self.summary = summary.to_string();
        Ok(self)
    }

    pub fn with_permissions(mut self, permissions: &[&str]) -> Result<Self, RegistryError> {
        if permissions.len() > MAX_PERMISSIONS {
            return Err(RegistryError::InvalidPermission);
        }
        let mut parsed = Vec::new();
        for permission in permissions {
            parsed.push(Permission::parse(permission)?);
        }
        self.permissions = parsed;
        Ok(self)
    }

    pub fn with_initial_state(mut self, entries: &[(&str, &str)]) -> Result<Self, RegistryError> {
        if entries.len() > MAX_STATE_ENTRIES {
            return Err(RegistryError::InvalidStateEntries);
        }
        let mut parsed = Vec::new();
        for (key, value) in entries {
            parsed.push(StateEntry::new(key, value)?);
        }
        self.initial_state = parsed;
        Ok(self)
    }

    pub fn with_migration(
        mut self,
        from_schema: u16,
        ops: Vec<MigrationOp>,
    ) -> Result<Self, RegistryError> {
        self.migration = Some(Migration::new(from_schema, ops)?);
        Ok(self)
    }
}

#[derive(Debug)]
pub struct ComponentSdk;

impl ComponentSdk {
    /// Build and sign a component, skill, or package manifest for `artifact`.
    pub fn build_signed(
        spec: &PackageSpec,
        artifact: &[u8],
        signing_key: &[u8; 32],
    ) -> Result<SignedPackage, RegistryError> {
        let manifest = Manifest {
            kind: spec.kind,
            name: spec.name.clone(),
            publisher: spec.publisher.clone(),
            version: spec.version,
            schema: spec.schema,
            summary: spec.summary.clone(),
            permissions: spec.permissions.clone(),
            initial_state: spec.initial_state.clone(),
            artifact_sha256: Sha256::digest(artifact),
            migration: spec.migration.clone(),
        };
        SignedPackage::new(manifest, artifact, signing_key)
    }
}
