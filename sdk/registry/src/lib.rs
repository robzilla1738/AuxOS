//! AuxOS Release 4 package registry, component SDK, agent skill marketplace, developer
//! simulator, and conformance kit (`REGISTRY`).
//!
//! Provides signed canonical component/skill/package manifests, publisher and signing-key
//! revocation with an audit log, explicit permission-diff grants bound to consumer and
//! manifest digest, transactional install/update/schema migration with per-consumer state,
//! a marketplace catalog, a deterministic developer simulator, and an executable
//! conformance kit. No external crates; deterministic offline operation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod conformance;
pub mod consumer;
pub mod error;
pub mod manifest;
pub mod marketplace;
pub mod registry;
pub mod sdk;
pub mod simulator;
pub mod types;

pub use conformance::{ConformanceCheck, ConformanceFixture, ConformanceKit, ConformanceReport};
pub use consumer::{Consumer, InstallReceipt, InstalledPackage, PermissionGrant, UpdateReceipt};
pub use error::RegistryError;
pub use manifest::{Manifest, SignedPackage};
pub use marketplace::{Marketplace, MarketplaceListing};
pub use registry::{Registry, Release, ReleaseRef, RevocationRecord, RevocationTarget};
pub use sdk::{ComponentSdk, PackageSpec};
pub use simulator::{DeveloperSimulator, SimulationEvent, SimulationFixture, SimulatorReport};
pub use types::{
    MANIFEST_FORMAT, MAX_ARTIFACT_BYTES, MAX_CONSUMER_ID_LEN, MAX_MIGRATION_OPS,
    MAX_PACKAGE_NAME_LEN, MAX_PERMISSION_LEN, MAX_PERMISSIONS, MAX_PUBLISHER_NAME_LEN,
    MAX_REASON_LEN, MAX_STATE_ENTRIES, MAX_STATE_KEY_LEN, MAX_STATE_VALUE_LEN, MAX_SUMMARY_LEN,
    MAX_VERSION, Migration, MigrationOp, PackageKind, Permission, PermissionDiff, StateEntry,
    Version, sha256_digest, state_digest,
};
