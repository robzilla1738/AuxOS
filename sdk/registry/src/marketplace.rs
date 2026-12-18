//! Agent skill and component marketplace catalog/search over active registry releases.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::registry::Registry;
use crate::types::{PackageKind, Permission, Version};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketplaceListing {
    pub name: String,
    pub kind: PackageKind,
    pub publisher: String,
    pub version: Version,
    pub schema: u16,
    pub summary: String,
    pub permissions: Vec<Permission>,
    pub signing_key_id: u32,
    pub manifest_digest: [u8; 32],
}

#[derive(Debug)]
pub struct Marketplace;

impl Marketplace {
    /// All latest releases whose publisher and signing key are still active.
    pub fn listings(registry: &Registry) -> Vec<MarketplaceListing> {
        let mut listings = Vec::new();
        for name in registry.package_names() {
            let Some(release) = registry.latest_release(&name) else {
                continue;
            };
            let manifest = release.manifest();
            if registry.is_publisher_revoked(&manifest.publisher) {
                continue;
            }
            if registry.is_signing_key_revoked(&manifest.publisher, release.signing_key_id()) {
                continue;
            }
            listings.push(MarketplaceListing {
                name: manifest.name.clone(),
                kind: manifest.kind,
                publisher: manifest.publisher.clone(),
                version: manifest.version,
                schema: manifest.schema,
                summary: manifest.summary.clone(),
                permissions: manifest.permissions.clone(),
                signing_key_id: release.signing_key_id(),
                manifest_digest: release.manifest_digest(),
            });
        }
        listings
    }

    /// Deterministic case-insensitive search over name/summary/publisher with optional kind.
    pub fn search(
        registry: &Registry,
        kind: Option<PackageKind>,
        query: &str,
    ) -> Vec<MarketplaceListing> {
        let needle = query.to_ascii_lowercase();
        let mut matches = Vec::new();
        for listing in Self::listings(registry) {
            if kind.is_some_and(|expected_kind| listing.kind != expected_kind) {
                continue;
            }
            let matches_query = needle.is_empty()
                || listing.name.to_ascii_lowercase().contains(&needle)
                || listing.summary.to_ascii_lowercase().contains(&needle)
                || listing.publisher.to_ascii_lowercase().contains(&needle);
            if matches_query {
                matches.push(listing);
            }
        }
        matches
    }

    pub fn skill_listings(registry: &Registry) -> Vec<MarketplaceListing> {
        Self::search(registry, Some(PackageKind::Skill), "")
    }
}

impl MarketplaceListing {
    pub fn permission_names(&self) -> Vec<String> {
        self.permissions
            .iter()
            .map(|permission| permission.as_str().to_string())
            .collect()
    }
}
