//! Structured failures for the AuxOS registry, SDK, marketplace, and consumers.
//!
//! Every failed operation is transactional: validation happens before mutation and
//! errors leave registry/consumer state unchanged.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    InvalidPackageName,
    InvalidPublisherName,
    InvalidConsumerId,
    InvalidVersion,
    InvalidPermission,
    InvalidSummary,
    InvalidStateKey,
    InvalidStateValue,
    InvalidStateEntries,
    InvalidMigration,
    InvalidManifest,
    NonCanonicalManifest,
    SignatureInvalid,
    UnknownPublisher,
    PublisherAlreadyRegistered,
    PublisherRevoked,
    SigningKeyRevoked,
    KeyExists,
    KeyNotFound,
    LastSigningKey,
    AlreadyRevoked,
    InvalidReason,
    DuplicateVersion,
    VersionNotIncreasing,
    SchemaDowngrade,
    SchemaJumpRefused,
    InvalidInitialSchema,
    PackageOwnedByOther,
    ReleaseNotFound,
    ReleaseDigestMismatch,
    ArtifactTooLarge,
    EmptyArtifact,
    ArtifactHashMismatch,
    GrantUndeclaredPermission,
    GrantRequired,
    GrantBindingMismatch,
    AlreadyInstalled,
    NotInstalled,
    PublisherMismatch,
    KindMismatch,
    MigrationRequired,
    MigrationUnsupported,
    MigrationSourceMissing,
    MigrationTargetExists,
    StateLimitReached,
    CapacityExceeded,
}

impl RegistryError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPackageName => "invalid_package_name",
            Self::InvalidPublisherName => "invalid_publisher_name",
            Self::InvalidConsumerId => "invalid_consumer_id",
            Self::InvalidVersion => "invalid_version",
            Self::InvalidPermission => "invalid_permission",
            Self::InvalidSummary => "invalid_summary",
            Self::InvalidStateKey => "invalid_state_key",
            Self::InvalidStateValue => "invalid_state_value",
            Self::InvalidStateEntries => "invalid_state_entries",
            Self::InvalidMigration => "invalid_migration",
            Self::InvalidManifest => "invalid_manifest",
            Self::NonCanonicalManifest => "non_canonical_manifest",
            Self::SignatureInvalid => "signature_invalid",
            Self::UnknownPublisher => "unknown_publisher",
            Self::PublisherAlreadyRegistered => "publisher_already_registered",
            Self::PublisherRevoked => "publisher_revoked",
            Self::SigningKeyRevoked => "signing_key_revoked",
            Self::KeyExists => "key_exists",
            Self::KeyNotFound => "key_not_found",
            Self::LastSigningKey => "last_signing_key",
            Self::AlreadyRevoked => "already_revoked",
            Self::InvalidReason => "invalid_reason",
            Self::DuplicateVersion => "duplicate_version",
            Self::VersionNotIncreasing => "version_not_increasing",
            Self::SchemaDowngrade => "schema_downgrade",
            Self::SchemaJumpRefused => "schema_jump_refused",
            Self::InvalidInitialSchema => "invalid_initial_schema",
            Self::PackageOwnedByOther => "package_owned_by_other",
            Self::ReleaseNotFound => "release_not_found",
            Self::ReleaseDigestMismatch => "release_digest_mismatch",
            Self::ArtifactTooLarge => "artifact_too_large",
            Self::EmptyArtifact => "empty_artifact",
            Self::ArtifactHashMismatch => "artifact_hash_mismatch",
            Self::GrantUndeclaredPermission => "grant_undeclared_permission",
            Self::GrantRequired => "grant_required",
            Self::GrantBindingMismatch => "grant_binding_mismatch",
            Self::AlreadyInstalled => "already_installed",
            Self::NotInstalled => "not_installed",
            Self::PublisherMismatch => "publisher_mismatch",
            Self::KindMismatch => "kind_mismatch",
            Self::MigrationRequired => "migration_required",
            Self::MigrationUnsupported => "migration_unsupported",
            Self::MigrationSourceMissing => "migration_source_missing",
            Self::MigrationTargetExists => "migration_target_exists",
            Self::StateLimitReached => "state_limit_reached",
            Self::CapacityExceeded => "capacity_exceeded",
        }
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
