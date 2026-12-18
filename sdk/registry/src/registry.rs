//! Deterministic signed package registry with publisher/key revocation and audit log.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use auxos_boot_handoff::sha256::Sha256;

use crate::error::RegistryError;
use crate::manifest::{Manifest, SignedPackage};
use crate::types::{Version, validate_publisher_name, validate_reason};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RevocationDetail {
    sequence: u32,
    reason: String,
}

#[derive(Clone, PartialEq, Eq)]
struct PublisherKey {
    key: [u8; 32],
    revoked: Option<RevocationDetail>,
}

impl fmt::Debug for PublisherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublisherKey")
            .field("key", &"redacted")
            .field("revoked", &self.revoked)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublisherRecord {
    keys: BTreeMap<u32, PublisherKey>,
    revoked: Option<RevocationDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationTarget {
    Publisher,
    SigningKey(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationRecord {
    pub sequence: u32,
    pub publisher: String,
    pub target: RevocationTarget,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    package: SignedPackage,
    signing_key_id: u32,
    published_order: u32,
}

impl Release {
    pub fn manifest(&self) -> &Manifest {
        self.package.manifest()
    }

    pub fn package(&self) -> &SignedPackage {
        &self.package
    }

    pub fn signing_key_id(&self) -> u32 {
        self.signing_key_id
    }

    pub fn published_order(&self) -> u32 {
        self.published_order
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        self.package.manifest_digest()
    }

    pub fn artifact_sha256(&self) -> [u8; 32] {
        self.package.artifact_sha256()
    }

    pub fn artifact(&self) -> &[u8] {
        self.package.artifact()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRef {
    pub name: String,
    pub publisher: String,
    pub version: Version,
    pub manifest_digest: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    publishers: BTreeMap<String, PublisherRecord>,
    packages: BTreeMap<String, Vec<Release>>,
    revocation_log: Vec<RevocationRecord>,
    publish_order: u32,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_publisher(
        &mut self,
        publisher: &str,
        key: &[u8; 32],
    ) -> Result<u32, RegistryError> {
        validate_publisher_name(publisher)?;
        if self.publishers.contains_key(publisher) {
            return Err(RegistryError::PublisherAlreadyRegistered);
        }
        let key_id = signing_key_id(key);
        let mut keys = BTreeMap::new();
        let _previous = keys.insert(
            key_id,
            PublisherKey {
                key: *key,
                revoked: None,
            },
        );
        let _previous = self.publishers.insert(
            publisher.to_string(),
            PublisherRecord {
                keys,
                revoked: None,
            },
        );
        Ok(key_id)
    }

    pub fn add_publisher_key(
        &mut self,
        publisher: &str,
        key: &[u8; 32],
    ) -> Result<u32, RegistryError> {
        validate_publisher_name(publisher)?;
        let Some(record) = self.publishers.get_mut(publisher) else {
            return Err(RegistryError::UnknownPublisher);
        };
        if record.revoked.is_some() {
            return Err(RegistryError::PublisherRevoked);
        }
        let key_id = signing_key_id(key);
        if record.keys.contains_key(&key_id) {
            return Err(RegistryError::KeyExists);
        }
        let _previous = record.keys.insert(
            key_id,
            PublisherKey {
                key: *key,
                revoked: None,
            },
        );
        Ok(key_id)
    }

    pub fn publish(&mut self, signed: SignedPackage) -> Result<ReleaseRef, RegistryError> {
        let manifest = signed.manifest();
        let name = manifest.name.clone();
        let publisher_name = manifest.publisher.clone();
        let version = manifest.version;
        let schema = manifest.schema;
        let Some(publisher) = self.publishers.get(&publisher_name) else {
            return Err(RegistryError::UnknownPublisher);
        };
        if publisher.revoked.is_some() {
            return Err(RegistryError::PublisherRevoked);
        }
        let signing_key_id = verify_with_publisher(publisher, &signed)?;
        if Sha256::digest(signed.artifact()) != manifest.artifact_sha256 {
            return Err(RegistryError::ArtifactHashMismatch);
        }
        if let Some(releases) = self.packages.get(&name) {
            let Some(first) = releases.first() else {
                return Err(RegistryError::InvalidManifest);
            };
            if first.manifest().publisher != publisher_name {
                return Err(RegistryError::PackageOwnedByOther);
            }
            if first.manifest().kind != manifest.kind {
                return Err(RegistryError::KindMismatch);
            }
            let Some(last) = releases.last() else {
                return Err(RegistryError::InvalidManifest);
            };
            match version.cmp(&last.manifest().version) {
                Ordering::Equal => return Err(RegistryError::DuplicateVersion),
                Ordering::Less => return Err(RegistryError::VersionNotIncreasing),
                Ordering::Greater => {}
            }
            let previous_schema = last.manifest().schema;
            if schema < previous_schema {
                return Err(RegistryError::SchemaDowngrade);
            }
            if schema > previous_schema && schema != previous_schema.saturating_add(1) {
                return Err(RegistryError::SchemaJumpRefused);
            }
        } else if schema != 1 {
            return Err(RegistryError::InvalidInitialSchema);
        }
        let next_order = self
            .publish_order
            .checked_add(1)
            .ok_or(RegistryError::CapacityExceeded)?;
        let manifest_digest = signed.manifest_digest();
        let release = Release {
            package: signed,
            signing_key_id,
            published_order: next_order,
        };
        self.publish_order = next_order;
        self.packages.entry(name.clone()).or_default().push(release);
        Ok(ReleaseRef {
            name,
            publisher: publisher_name,
            version,
            manifest_digest,
        })
    }

    /// Verify that a caller-supplied package matches an accepted release and is still usable.
    pub fn verify_for_use(&self, signed: &SignedPackage) -> Result<&Release, RegistryError> {
        let manifest = signed.manifest();
        let Some(releases) = self.packages.get(&manifest.name) else {
            return Err(RegistryError::ReleaseNotFound);
        };
        let Some(release) = releases
            .iter()
            .find(|release| release.manifest().version == manifest.version)
        else {
            return Err(RegistryError::ReleaseNotFound);
        };
        if release.manifest_digest() != signed.manifest_digest()
            || release.artifact_sha256() != signed.artifact_sha256()
        {
            return Err(RegistryError::ReleaseDigestMismatch);
        }
        let Some(publisher) = self.publishers.get(&manifest.publisher) else {
            return Err(RegistryError::UnknownPublisher);
        };
        if publisher.revoked.is_some() {
            return Err(RegistryError::PublisherRevoked);
        }
        let Some(key) = publisher.keys.get(&release.signing_key_id) else {
            return Err(RegistryError::KeyNotFound);
        };
        if key.revoked.is_some() {
            return Err(RegistryError::SigningKeyRevoked);
        }
        signed.verify_signature(&key.key)?;
        Ok(release)
    }

    pub fn release(&self, name: &str, version: &Version) -> Option<&Release> {
        self.packages.get(name).and_then(|releases| {
            releases
                .iter()
                .find(|release| release.manifest().version == *version)
        })
    }

    pub fn latest_release(&self, name: &str) -> Option<&Release> {
        self.packages.get(name).and_then(|releases| releases.last())
    }

    pub fn releases(&self, name: &str) -> Option<&[Release]> {
        self.packages.get(name).map(Vec::as_slice)
    }

    pub fn package_names(&self) -> Vec<String> {
        self.packages.keys().cloned().collect()
    }

    pub fn revoke_publisher(
        &mut self,
        publisher: &str,
        reason: &str,
    ) -> Result<RevocationRecord, RegistryError> {
        validate_publisher_name(publisher)?;
        validate_reason(reason)?;
        let sequence = self.next_revocation_sequence()?;
        {
            let Some(record) = self.publishers.get_mut(publisher) else {
                return Err(RegistryError::UnknownPublisher);
            };
            if record.revoked.is_some() {
                return Err(RegistryError::AlreadyRevoked);
            }
            record.revoked = Some(RevocationDetail {
                sequence,
                reason: reason.to_string(),
            });
        }
        let record = RevocationRecord {
            sequence,
            publisher: publisher.to_string(),
            target: RevocationTarget::Publisher,
            reason: reason.to_string(),
        };
        self.revocation_log.push(record.clone());
        Ok(record)
    }

    pub fn revoke_key(
        &mut self,
        publisher: &str,
        key_id: u32,
        reason: &str,
    ) -> Result<RevocationRecord, RegistryError> {
        validate_publisher_name(publisher)?;
        validate_reason(reason)?;
        let sequence = self.next_revocation_sequence()?;
        {
            let Some(record) = self.publishers.get(publisher) else {
                return Err(RegistryError::UnknownPublisher);
            };
            if record.revoked.is_some() {
                return Err(RegistryError::AlreadyRevoked);
            }
            let Some(key) = record.keys.get(&key_id) else {
                return Err(RegistryError::KeyNotFound);
            };
            if key.revoked.is_some() {
                return Err(RegistryError::AlreadyRevoked);
            }
            let active_keys = record
                .keys
                .values()
                .filter(|entry| entry.revoked.is_none())
                .count();
            if active_keys <= 1 {
                return Err(RegistryError::LastSigningKey);
            }
        }
        let Some(record) = self.publishers.get_mut(publisher) else {
            return Err(RegistryError::UnknownPublisher);
        };
        let Some(key) = record.keys.get_mut(&key_id) else {
            return Err(RegistryError::KeyNotFound);
        };
        key.revoked = Some(RevocationDetail {
            sequence,
            reason: reason.to_string(),
        });
        let record = RevocationRecord {
            sequence,
            publisher: publisher.to_string(),
            target: RevocationTarget::SigningKey(key_id),
            reason: reason.to_string(),
        };
        self.revocation_log.push(record.clone());
        Ok(record)
    }

    pub fn revocation_log(&self) -> &[RevocationRecord] {
        &self.revocation_log
    }

    pub fn is_publisher_revoked(&self, publisher: &str) -> bool {
        self.publishers
            .get(publisher)
            .is_some_and(|record| record.revoked.is_some())
    }

    pub fn is_signing_key_revoked(&self, publisher: &str, key_id: u32) -> bool {
        self.publishers
            .get(publisher)
            .and_then(|record| record.keys.get(&key_id))
            .is_some_and(|key| key.revoked.is_some())
    }

    fn next_revocation_sequence(&self) -> Result<u32, RegistryError> {
        let next = self
            .revocation_log
            .len()
            .checked_add(1)
            .ok_or(RegistryError::CapacityExceeded)?;
        u32::try_from(next).map_err(|_| RegistryError::CapacityExceeded)
    }
}

fn verify_with_publisher(
    publisher: &PublisherRecord,
    signed: &SignedPackage,
) -> Result<u32, RegistryError> {
    let mut matched_revoked = false;
    for (key_id, key) in &publisher.keys {
        match signed.verify_signature(&key.key) {
            Ok(()) => {
                if key.revoked.is_some() {
                    matched_revoked = true;
                } else {
                    return Ok(*key_id);
                }
            }
            Err(RegistryError::SignatureInvalid) => {}
            Err(error) => return Err(error),
        }
    }
    if matched_revoked {
        Err(RegistryError::SigningKeyRevoked)
    } else {
        Err(RegistryError::SignatureInvalid)
    }
}

fn signing_key_id(key: &[u8; 32]) -> u32 {
    let digest = Sha256::digest(key);
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if value == 0 { 1 } else { value }
}
