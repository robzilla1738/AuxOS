//! Canonical signed package manifests and artifacts.
//!
//! A manifest is line-oriented UTF-8 in fixed field order. The signature is an
//! HMAC-SHA256 over the canonical body plus the scheme line, with a lowercase
//! hex signature as the final line. Parsing rejects non-canonical layouts.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::hmac_sha256;

use crate::error::RegistryError;
use crate::types::{
    MANIFEST_FORMAT, MAX_ARTIFACT_BYTES, MAX_MIGRATION_OPS, MAX_PERMISSIONS, MAX_STATE_ENTRIES,
    MAX_VERSION, Migration, MigrationOp, PackageKind, Permission, StateEntry, Version,
    constant_time_eq, hex_decode_32, hex_encode, parse_u16, validate_package_name,
    validate_publisher_name, validate_state_key, validate_state_value, validate_summary,
};

const SIGNATURE_SCHEME_LINE: &str = "signature_scheme=hmac-sha256";
const SIGNATURE_PREFIX: &[u8] = b"signature=";
const HEX_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub kind: PackageKind,
    pub name: String,
    pub publisher: String,
    pub version: Version,
    pub schema: u16,
    pub summary: String,
    pub permissions: Vec<Permission>,
    pub initial_state: Vec<StateEntry>,
    pub artifact_sha256: [u8; 32],
    pub migration: Option<Migration>,
}

impl Manifest {
    fn normalize(&mut self) -> Result<(), RegistryError> {
        validate_package_name(&self.name)?;
        validate_publisher_name(&self.publisher)?;
        if self.version.major > MAX_VERSION
            || self.version.minor > MAX_VERSION
            || self.version.patch > MAX_VERSION
        {
            return Err(RegistryError::InvalidVersion);
        }
        if self.schema == 0 {
            return Err(RegistryError::InvalidManifest);
        }
        validate_summary(&self.summary)?;
        if self.permissions.len() > MAX_PERMISSIONS {
            return Err(RegistryError::InvalidPermission);
        }
        self.permissions.sort();
        for pair in self.permissions.windows(2) {
            match pair {
                [left, right] if left == right => return Err(RegistryError::InvalidPermission),
                _ => {}
            }
        }
        if self.initial_state.len() > MAX_STATE_ENTRIES {
            return Err(RegistryError::InvalidStateEntries);
        }
        for entry in &self.initial_state {
            validate_state_key(&entry.key)?;
            validate_state_value(&entry.value)?;
        }
        self.initial_state
            .sort_by(|left, right| left.key.cmp(&right.key));
        for pair in self.initial_state.windows(2) {
            match pair {
                [left, right] if left.key == right.key => {
                    return Err(RegistryError::InvalidStateEntries);
                }
                _ => {}
            }
        }
        match &self.migration {
            None => {
                if self.schema > 1 {
                    return Err(RegistryError::InvalidMigration);
                }
            }
            Some(migration) => {
                if self.schema <= 1 || migration.from_schema != self.schema - 1 {
                    return Err(RegistryError::InvalidMigration);
                }
                if migration.ops.is_empty() || migration.ops.len() > MAX_MIGRATION_OPS {
                    return Err(RegistryError::InvalidMigration);
                }
                for op in &migration.ops {
                    validate_migration_op(op)?;
                }
            }
        }
        Ok(())
    }

    fn normalized(&self) -> Result<Self, RegistryError> {
        let mut cloned = self.clone();
        cloned.normalize()?;
        Ok(cloned)
    }

    /// Canonical body bytes (no signature lines), validated and sorted.
    pub fn canonical_body(&self) -> Result<Vec<u8>, RegistryError> {
        let normalized = self.normalized()?;
        Ok(normalized.encode_normalized().into_bytes())
    }

    fn encode_normalized(&self) -> String {
        let mut out = String::new();
        push_kv(&mut out, "format", MANIFEST_FORMAT);
        push_kv(&mut out, "kind", self.kind.as_str());
        push_kv(&mut out, "name", &self.name);
        push_kv(&mut out, "publisher", &self.publisher);
        push_kv(&mut out, "version", &self.version.to_string());
        push_kv(&mut out, "schema", &self.schema.to_string());
        push_kv(&mut out, "summary", &self.summary);
        push_kv(
            &mut out,
            "permissions",
            &encode_permissions(&self.permissions),
        );
        push_kv(
            &mut out,
            "initial_state",
            &encode_state_entries(&self.initial_state),
        );
        push_kv(
            &mut out,
            "artifact_sha256",
            &hex_encode(&self.artifact_sha256),
        );
        if let Some(migration) = &self.migration {
            push_kv(
                &mut out,
                "migration_from",
                &migration.from_schema.to_string(),
            );
            push_kv(
                &mut out,
                "migration_ops",
                &encode_migration_ops(&migration.ops),
            );
        }
        out
    }

    pub(crate) fn from_body(body: &[u8]) -> Result<Self, RegistryError> {
        let text = core::str::from_utf8(body).map_err(|_| RegistryError::InvalidManifest)?;
        if !text.ends_with('\n') {
            return Err(RegistryError::InvalidManifest);
        }
        let content = &text[..text.len() - 1];
        if content.is_empty() {
            return Err(RegistryError::InvalidManifest);
        }
        let mut format = None;
        let mut kind = None;
        let mut name = None;
        let mut publisher = None;
        let mut version = None;
        let mut schema = None;
        let mut summary = None;
        let mut permissions = None;
        let mut initial_state = None;
        let mut artifact_sha256 = None;
        let mut migration_from = None;
        let mut migration_ops = None;
        for line in content.split('\n') {
            if line.is_empty() {
                return Err(RegistryError::InvalidManifest);
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(RegistryError::InvalidManifest);
            };
            match key {
                "format" => {
                    if value != MANIFEST_FORMAT {
                        return Err(RegistryError::InvalidManifest);
                    }
                    set_once(&mut format, ())?;
                }
                "kind" => {
                    let parsed = PackageKind::parse(value).ok_or(RegistryError::InvalidManifest)?;
                    set_once(&mut kind, parsed)?;
                }
                "name" => set_once(&mut name, value.to_string())?,
                "publisher" => set_once(&mut publisher, value.to_string())?,
                "version" => set_once(&mut version, Version::parse(value)?)?,
                "schema" => set_once(&mut schema, parse_u16(value)?)?,
                "summary" => set_once(&mut summary, value.to_string())?,
                "permissions" => set_once(&mut permissions, decode_permissions(value)?)?,
                "initial_state" => set_once(&mut initial_state, decode_state_entries(value)?)?,
                "artifact_sha256" => {
                    let digest = hex_decode_32(value).ok_or(RegistryError::InvalidManifest)?;
                    set_once(&mut artifact_sha256, digest)?;
                }
                "migration_from" => set_once(&mut migration_from, parse_u16(value)?)?,
                "migration_ops" => {
                    set_once(&mut migration_ops, decode_migration_ops(value)?)?;
                }
                _ => return Err(RegistryError::InvalidManifest),
            }
        }
        let migration = match (migration_from, migration_ops) {
            (None, None) => None,
            (Some(from_schema), Some(ops)) => Some(Migration::new(from_schema, ops)?),
            _ => return Err(RegistryError::InvalidMigration),
        };
        let parsed = Self {
            kind: kind.ok_or(RegistryError::InvalidManifest)?,
            name: name.ok_or(RegistryError::InvalidManifest)?,
            publisher: publisher.ok_or(RegistryError::InvalidManifest)?,
            version: version.ok_or(RegistryError::InvalidManifest)?,
            schema: schema.ok_or(RegistryError::InvalidManifest)?,
            summary: summary.ok_or(RegistryError::InvalidManifest)?,
            permissions: permissions.ok_or(RegistryError::InvalidManifest)?,
            initial_state: initial_state.ok_or(RegistryError::InvalidManifest)?,
            artifact_sha256: artifact_sha256.ok_or(RegistryError::InvalidManifest)?,
            migration,
        };
        if format.is_none() {
            return Err(RegistryError::InvalidManifest);
        }
        let normalized = parsed.normalized()?;
        if normalized.encode_normalized().as_bytes() != body {
            return Err(RegistryError::NonCanonicalManifest);
        }
        Ok(normalized)
    }
}

fn validate_migration_op(op: &MigrationOp) -> Result<(), RegistryError> {
    match op {
        MigrationOp::Rename { from, to } => {
            validate_state_key(from).map_err(|_| RegistryError::InvalidMigration)?;
            validate_state_key(to).map_err(|_| RegistryError::InvalidMigration)?;
            if from == to {
                return Err(RegistryError::InvalidMigration);
            }
        }
        MigrationOp::Set { key, value } => {
            validate_state_key(key).map_err(|_| RegistryError::InvalidMigration)?;
            validate_state_value(value).map_err(|_| RegistryError::InvalidMigration)?;
        }
        MigrationOp::Remove { key } => {
            validate_state_key(key).map_err(|_| RegistryError::InvalidMigration)?;
        }
    }
    Ok(())
}

fn push_kv(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    out.push('\n');
}

fn encode_permissions(permissions: &[Permission]) -> String {
    let mut out = String::new();
    for (index, permission) in permissions.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(permission.as_str());
    }
    out
}

fn encode_state_entries(entries: &[StateEntry]) -> String {
    let mut out = String::new();
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            out.push(';');
        }
        out.push_str(&entry.key);
        out.push('=');
        out.push_str(&entry.value);
    }
    out
}

fn encode_migration_ops(ops: &[MigrationOp]) -> String {
    let mut out = String::new();
    for (index, op) in ops.iter().enumerate() {
        if index > 0 {
            out.push(';');
        }
        out.push_str(&op.encode());
    }
    out
}

fn decode_permissions(value: &str) -> Result<Vec<Permission>, RegistryError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut permissions = Vec::new();
    for token in value.split(',') {
        if permissions.len() >= MAX_PERMISSIONS {
            return Err(RegistryError::InvalidPermission);
        }
        permissions.push(Permission::parse(token)?);
    }
    Ok(permissions)
}

fn decode_state_entries(value: &str) -> Result<Vec<StateEntry>, RegistryError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for token in value.split(';') {
        if entries.len() >= MAX_STATE_ENTRIES {
            return Err(RegistryError::InvalidStateEntries);
        }
        let Some((key, entry_value)) = token.split_once('=') else {
            return Err(RegistryError::InvalidStateEntries);
        };
        entries.push(StateEntry::new(key, entry_value)?);
    }
    Ok(entries)
}

fn decode_migration_ops(value: &str) -> Result<Vec<MigrationOp>, RegistryError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut ops = Vec::new();
    for token in value.split(';') {
        if ops.len() >= MAX_MIGRATION_OPS {
            return Err(RegistryError::InvalidMigration);
        }
        ops.push(MigrationOp::parse(token)?);
    }
    Ok(ops)
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), RegistryError> {
    if slot.is_some() {
        return Err(RegistryError::InvalidManifest);
    }
    *slot = Some(value);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPackage {
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    artifact: Vec<u8>,
    signature: [u8; 32],
}

impl SignedPackage {
    /// Build a canonically signed package; the manifest digest must match `artifact`.
    pub fn new(
        manifest: Manifest,
        artifact: &[u8],
        signing_key: &[u8; 32],
    ) -> Result<Self, RegistryError> {
        check_artifact_size(artifact)?;
        let manifest = manifest.normalized()?;
        if manifest.artifact_sha256 != Sha256::digest(artifact) {
            return Err(RegistryError::ArtifactHashMismatch);
        }
        let body = manifest.encode_normalized();
        let mut signed_input = body.into_bytes();
        signed_input.extend_from_slice(SIGNATURE_SCHEME_LINE.as_bytes());
        signed_input.push(b'\n');
        let signature = hmac_sha256(signing_key, &signed_input);
        let mut manifest_bytes = signed_input;
        manifest_bytes.extend_from_slice(SIGNATURE_PREFIX);
        manifest_bytes.extend_from_slice(hex_encode(&signature).as_bytes());
        manifest_bytes.push(b'\n');
        Ok(Self {
            manifest,
            manifest_bytes,
            artifact: artifact.to_vec(),
            signature,
        })
    }

    /// Parse canonical signed manifest bytes and bind them to `artifact`.
    pub fn parse(manifest_bytes: &[u8], artifact: &[u8]) -> Result<Self, RegistryError> {
        check_artifact_size(artifact)?;
        let text =
            core::str::from_utf8(manifest_bytes).map_err(|_| RegistryError::InvalidManifest)?;
        if !text.ends_with('\n') {
            return Err(RegistryError::InvalidManifest);
        }
        let content = &text[..text.len() - 1];
        let mut lines: Vec<&str> = content.split('\n').collect();
        if lines.len() < 4 {
            return Err(RegistryError::InvalidManifest);
        }
        let Some(signature_line) = lines.pop() else {
            return Err(RegistryError::InvalidManifest);
        };
        let Some(scheme_line) = lines.pop() else {
            return Err(RegistryError::InvalidManifest);
        };
        if scheme_line != SIGNATURE_SCHEME_LINE {
            return Err(RegistryError::InvalidManifest);
        }
        let Some(signature_hex) = signature_line.strip_prefix("signature=") else {
            return Err(RegistryError::InvalidManifest);
        };
        let signature = hex_decode_32(signature_hex).ok_or(RegistryError::InvalidManifest)?;
        if signature_hex.len() != HEX_SIGNATURE_LEN {
            return Err(RegistryError::InvalidManifest);
        }
        let mut body = lines.join("\n");
        body.push('\n');
        let manifest = Manifest::from_body(body.as_bytes())?;
        if manifest.artifact_sha256 != Sha256::digest(artifact) {
            return Err(RegistryError::ArtifactHashMismatch);
        }
        Ok(Self {
            manifest,
            manifest_bytes: manifest_bytes.to_vec(),
            artifact: artifact.to_vec(),
            signature,
        })
    }

    /// Verify the signature against a publisher test/production signing key.
    pub fn verify_signature(&self, signing_key: &[u8; 32]) -> Result<(), RegistryError> {
        let start = signed_input_len(&self.manifest_bytes).ok_or(RegistryError::InvalidManifest)?;
        let expected = hmac_sha256(signing_key, &self.manifest_bytes[..start]);
        if constant_time_eq(&expected, &self.signature) {
            Ok(())
        } else {
            Err(RegistryError::SignatureInvalid)
        }
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    pub fn artifact(&self) -> &[u8] {
        &self.artifact
    }

    pub fn signature(&self) -> &[u8; 32] {
        &self.signature
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.manifest_bytes)
    }

    pub fn artifact_sha256(&self) -> [u8; 32] {
        self.manifest.artifact_sha256
    }
}

fn check_artifact_size(artifact: &[u8]) -> Result<(), RegistryError> {
    if artifact.is_empty() {
        return Err(RegistryError::EmptyArtifact);
    }
    if artifact.len() > MAX_ARTIFACT_BYTES {
        return Err(RegistryError::ArtifactTooLarge);
    }
    Ok(())
}

fn signed_input_len(manifest_bytes: &[u8]) -> Option<usize> {
    if manifest_bytes.last() != Some(&b'\n') {
        return None;
    }
    let suffix_len = SIGNATURE_PREFIX.len() + HEX_SIGNATURE_LEN + 1;
    let start = manifest_bytes.len().checked_sub(suffix_len)?;
    if manifest_bytes.get(start..start + SIGNATURE_PREFIX.len()) == Some(SIGNATURE_PREFIX) {
        Some(start)
    } else {
        None
    }
}
