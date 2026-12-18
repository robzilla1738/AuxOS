//! AuxOS verified update service (`UPDATE`, Release 1).
//!
//! Provides verified boot decisions, signed component metadata verification, immutable
//! A/B staging and activation over `services/block`, freshness and rollback rules,
//! schema checkpoints, signing-key rotation/revocation, and offline recovery without
//! network access. The crate is fixed-capacity, `no_std`, and contains no unsafe code.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::{BlockDevice, BlockError, BlockService, format_scratch};
use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::hmac_sha256;

mod codec;

pub type KeyId = u32;
pub type ComponentId = u16;

pub const STATE_ENTRY_ID: u64 = 1;
pub const SLOT_A_COMPONENT_BASE_ID: u64 = 10;
pub const SLOT_B_COMPONENT_BASE_ID: u64 = 20;
pub const MAX_COMPONENTS: usize = 2;
pub const MAX_COMPONENT_BYTES: usize = 2048;
pub const MAX_KEYRING_KEYS: usize = 4;
pub const MAX_STATE_BYTES: usize = 1024;
pub const METADATA_BYTES: usize = 160;
pub const STATE_SCHEMA_VERSION: u32 = 1;
pub const METADATA_FORMAT_VERSION: u32 = 1;
pub const SUPPORTED_BOOT_ABI: u32 = 1;
pub const MIN_SUPPORTED_SCHEMA: u32 = 1;
pub const MAX_SUPPORTED_SCHEMA: u32 = 4;

const STATE_MAGIC: [u8; 8] = *b"AUXUPD01";
const METADATA_MAGIC: [u8; 8] = *b"AUXMET01";
const SIGNING_DOMAIN: &[u8] = b"AUXOS-UPDATE-METADATA-V1";

/// Physical A/B slot selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub const fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// Persisted state of one immutable A/B slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotStatus {
    Empty,
    Staged,
    Active,
    Previous,
}

/// Trust state of a verification key record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Active,
    Retired,
    Revoked,
}

/// Verification key record in the persisted keyring.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyRecord {
    pub id: KeyId,
    pub state: KeyState,
    pub valid_from: u64,
    pub valid_until: u64,
    pub key: [u8; 32],
}

impl KeyRecord {
    pub const fn active(id: KeyId, key: [u8; 32], valid_from: u64, valid_until: u64) -> Self {
        Self {
            id,
            state: KeyState::Active,
            valid_from,
            valid_until,
            key,
        }
    }

    pub const fn retired(id: KeyId, key: [u8; 32], valid_from: u64, valid_until: u64) -> Self {
        Self {
            id,
            state: KeyState::Retired,
            valid_from,
            valid_until,
            key,
        }
    }

    pub const fn revoked(id: KeyId, key: [u8; 32], valid_from: u64, valid_until: u64) -> Self {
        Self {
            id,
            state: KeyState::Revoked,
            valid_from,
            valid_until,
            key,
        }
    }

    pub(crate) const fn empty() -> Self {
        Self {
            id: 0,
            state: KeyState::Active,
            valid_from: 0,
            valid_until: 0,
            key: [0u8; 32],
        }
    }
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRecord")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

/// One signed component descriptor carried in release metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentDescriptor {
    pub id: ComponentId,
    pub version: u64,
    pub length: u32,
    pub sha256: [u8; 32],
}

impl ComponentDescriptor {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            version: 0,
            length: 0,
            sha256: [0u8; 32],
        }
    }

    pub const fn new(id: ComponentId, version: u64, length: u32, sha256: [u8; 32]) -> Self {
        Self {
            id,
            version,
            length,
            sha256,
        }
    }
}

/// Canonical signed release metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseMetadata {
    pub version: u64,
    pub metadata_serial: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub key_id: KeyId,
    pub boot_abi: u32,
    pub schema_version: u32,
    pub min_schema: u32,
    pub max_schema: u32,
    pub component_count: u8,
    pub components: [ComponentDescriptor; MAX_COMPONENTS],
}

impl ReleaseMetadata {
    pub(crate) const fn empty() -> Self {
        Self {
            version: 0,
            metadata_serial: 0,
            issued_at: 0,
            expires_at: 0,
            key_id: 0,
            boot_abi: 0,
            schema_version: 0,
            min_schema: 0,
            max_schema: 0,
            component_count: 0,
            components: [ComponentDescriptor::empty(); MAX_COMPONENTS],
        }
    }
}

/// Metadata plus its detached HMAC-SHA256 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedRelease {
    pub metadata: ReleaseMetadata,
    pub signature: [u8; 32],
}

/// Durable user-data schema checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaCheckpoint {
    pub schema_version: u32,
    pub serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    Device(BlockError),
    NotFormatted,
    CorruptState,
    UnsupportedStateSchema,
    UnsupportedMetadataFormat,
    CorruptMetadata,
    UnsupportedBootAbi,
    UnsupportedSchema,
    InvalidKey,
    DuplicateKeyId,
    KeyringFull,
    SigningKeyNotFound,
    SigningKeyRetired,
    SigningKeyRevoked,
    SigningKeyNotYetValid,
    SigningKeyExpired,
    InvalidSignature,
    MetadataExpired,
    MetadataFromFuture,
    StaleMetadata,
    RollbackRejected,
    IncompatibleRollback,
    IncompatibleSchema,
    CorruptPayload,
    InvalidPayloadCount,
    ComponentTooLarge,
    DuplicateComponent,
    BufferTooSmall,
    NoStagedUpdate,
    NoPreviousSlot,
    NoActiveRelease,
    CheckpointRegression,
    ClockRegression,
    SerialExhausted,
    GenerationExhausted,
    InvalidArgument,
}

impl UpdateError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device(_) => "device",
            Self::NotFormatted => "not_formatted",
            Self::CorruptState => "corrupt_state",
            Self::UnsupportedStateSchema => "unsupported_state_schema",
            Self::UnsupportedMetadataFormat => "unsupported_metadata_format",
            Self::CorruptMetadata => "corrupt_metadata",
            Self::UnsupportedBootAbi => "unsupported_boot_abi",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::InvalidKey => "invalid_key",
            Self::DuplicateKeyId => "duplicate_key_id",
            Self::KeyringFull => "keyring_full",
            Self::SigningKeyNotFound => "signing_key_not_found",
            Self::SigningKeyRetired => "signing_key_retired",
            Self::SigningKeyRevoked => "signing_key_revoked",
            Self::SigningKeyNotYetValid => "signing_key_not_yet_valid",
            Self::SigningKeyExpired => "signing_key_expired",
            Self::InvalidSignature => "invalid_signature",
            Self::MetadataExpired => "metadata_expired",
            Self::MetadataFromFuture => "metadata_from_future",
            Self::StaleMetadata => "stale_metadata",
            Self::RollbackRejected => "rollback_rejected",
            Self::IncompatibleRollback => "incompatible_rollback",
            Self::IncompatibleSchema => "incompatible_schema",
            Self::CorruptPayload => "corrupt_payload",
            Self::InvalidPayloadCount => "invalid_payload_count",
            Self::ComponentTooLarge => "component_too_large",
            Self::DuplicateComponent => "duplicate_component",
            Self::BufferTooSmall => "buffer_too_small",
            Self::NoStagedUpdate => "no_staged_update",
            Self::NoPreviousSlot => "no_previous_slot",
            Self::NoActiveRelease => "no_active_release",
            Self::CheckpointRegression => "checkpoint_regression",
            Self::ClockRegression => "clock_regression",
            Self::SerialExhausted => "serial_exhausted",
            Self::GenerationExhausted => "generation_exhausted",
            Self::InvalidArgument => "invalid_argument",
        }
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Device(error) => write!(f, "device_{error}"),
            other => f.write_str(other.as_str()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageReceipt {
    pub slot: Slot,
    pub version: u64,
    pub metadata_serial: u64,
    pub generation: u64,
    pub components: u8,
    pub bytes_written: u32,
    pub resumed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationReceipt {
    pub slot: Slot,
    pub version: u64,
    pub previous_slot: Option<Slot>,
    pub previous_version: Option<u64>,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackReceipt {
    pub from_slot: Slot,
    pub from_version: u64,
    pub to_slot: Slot,
    pub to_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRotationReceipt {
    pub new_key_id: KeyId,
    pub retired_keys: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    BootActive {
        slot: Slot,
        version: u64,
        components: u8,
    },
    BootFallback {
        slot: Slot,
        version: u64,
        components: u8,
        failed_slot: Slot,
        failure: UpdateError,
    },
    Recovery {
        failed_slot: Option<Slot>,
        failure: UpdateError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    ActiveVerified {
        slot: Slot,
        version: u64,
    },
    FellBack {
        slot: Slot,
        version: u64,
        from_slot: Slot,
        failed_version: u64,
        reason: UpdateError,
    },
    RecoveryRequired {
        reason: UpdateError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReceipt {
    pub outcome: RecoveryOutcome,
    pub discarded_staged: bool,
    pub cleared_invalid_slot: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotRecord {
    status: SlotStatus,
    generation: u64,
    staged_at: u64,
    activated_at: u64,
    metadata: ReleaseMetadata,
    signature: [u8; 32],
}

impl SlotRecord {
    const fn empty() -> Self {
        Self {
            status: SlotStatus::Empty,
            generation: 0,
            staged_at: 0,
            activated_at: 0,
            metadata: ReleaseMetadata::empty(),
            signature: [0u8; 32],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UpdateState {
    slots: [SlotRecord; 2],
    keys: [KeyRecord; MAX_KEYRING_KEYS],
    key_count: u8,
    highest_activated_version: u64,
    highest_metadata_serial: u64,
    highest_slot_generation: u64,
    checkpoint: SchemaCheckpoint,
}

impl UpdateState {
    fn new(initial_keys: &[KeyRecord]) -> Result<Self, UpdateError> {
        if initial_keys.is_empty() || initial_keys.len() > MAX_KEYRING_KEYS {
            return Err(UpdateError::InvalidArgument);
        }
        let mut keys = [KeyRecord::empty(); MAX_KEYRING_KEYS];
        let mut index = 0usize;
        let mut have_active = false;
        while index < initial_keys.len() {
            let key = initial_keys[index];
            validate_key_record(&key)?;
            if key.state == KeyState::Active {
                have_active = true;
            }
            let mut previous = 0usize;
            while previous < index {
                if initial_keys[previous].id == key.id {
                    return Err(UpdateError::DuplicateKeyId);
                }
                previous += 1;
            }
            keys[index] = key;
            index += 1;
        }
        if !have_active {
            return Err(UpdateError::InvalidKey);
        }
        let state = Self {
            slots: [SlotRecord::empty(); 2],
            keys,
            key_count: u8::try_from(initial_keys.len())
                .map_err(|_| UpdateError::InvalidArgument)?,
            highest_activated_version: 0,
            highest_metadata_serial: 0,
            highest_slot_generation: 0,
            checkpoint: SchemaCheckpoint {
                schema_version: MIN_SUPPORTED_SCHEMA,
                serial: 0,
            },
        };
        validate_state(&state)?;
        Ok(state)
    }

    fn active_index(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < 2 {
            if self.slots[index].status == SlotStatus::Active {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn previous_index(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < 2 {
            if self.slots[index].status == SlotStatus::Previous {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn staged_index(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < 2 {
            if self.slots[index].status == SlotStatus::Staged {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn key_index(&self, key_id: KeyId) -> Option<usize> {
        let count = usize::from(self.key_count);
        let mut index = 0usize;
        while index < count {
            if self.keys[index].id == key_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn key(&self, key_id: KeyId) -> Option<&KeyRecord> {
        self.key_index(key_id).map(|index| &self.keys[index])
    }
}

fn slot_from_index(index: usize) -> Result<Slot, UpdateError> {
    match index {
        0 => Ok(Slot::A),
        1 => Ok(Slot::B),
        _ => Err(UpdateError::CorruptState),
    }
}

fn component_is_empty(component: &ComponentDescriptor) -> bool {
    component.id == 0
        && component.version == 0
        && component.length == 0
        && component.sha256 == [0u8; 32]
}

fn metadata_is_empty(metadata: &ReleaseMetadata) -> bool {
    if metadata.version != 0
        || metadata.metadata_serial != 0
        || metadata.issued_at != 0
        || metadata.expires_at != 0
        || metadata.key_id != 0
        || metadata.boot_abi != 0
        || metadata.schema_version != 0
        || metadata.min_schema != 0
        || metadata.max_schema != 0
        || metadata.component_count != 0
    {
        return false;
    }
    let mut index = 0usize;
    while index < MAX_COMPONENTS {
        if !component_is_empty(&metadata.components[index]) {
            return false;
        }
        index += 1;
    }
    true
}

pub(crate) fn validate_metadata_structural(metadata: &ReleaseMetadata) -> Result<(), UpdateError> {
    if metadata.version == 0
        || metadata.metadata_serial == 0
        || metadata.issued_at >= metadata.expires_at
        || metadata.key_id == 0
    {
        return Err(UpdateError::CorruptMetadata);
    }
    if metadata.min_schema > metadata.schema_version
        || metadata.schema_version > metadata.max_schema
    {
        return Err(UpdateError::CorruptMetadata);
    }
    let count = usize::from(metadata.component_count);
    if count == 0 || count > MAX_COMPONENTS {
        return Err(UpdateError::CorruptMetadata);
    }
    let mut index = 0usize;
    while index < MAX_COMPONENTS {
        if index < count {
            let component = metadata.components[index];
            if component.version == 0 || component.length == 0 {
                return Err(UpdateError::CorruptMetadata);
            }
            let length =
                usize::try_from(component.length).map_err(|_| UpdateError::ComponentTooLarge)?;
            if length > MAX_COMPONENT_BYTES {
                return Err(UpdateError::ComponentTooLarge);
            }
            let mut previous = 0usize;
            while previous < index {
                if metadata.components[previous].id == component.id {
                    return Err(UpdateError::DuplicateComponent);
                }
                previous += 1;
            }
        } else if !component_is_empty(&metadata.components[index]) {
            return Err(UpdateError::CorruptMetadata);
        }
        index += 1;
    }
    Ok(())
}

fn validate_metadata_policy(metadata: &ReleaseMetadata) -> Result<(), UpdateError> {
    validate_metadata_structural(metadata)?;
    if metadata.boot_abi != SUPPORTED_BOOT_ABI {
        return Err(UpdateError::UnsupportedBootAbi);
    }
    if !(MIN_SUPPORTED_SCHEMA..=MAX_SUPPORTED_SCHEMA).contains(&metadata.schema_version)
        || !(MIN_SUPPORTED_SCHEMA..=MAX_SUPPORTED_SCHEMA).contains(&metadata.min_schema)
        || !(MIN_SUPPORTED_SCHEMA..=MAX_SUPPORTED_SCHEMA).contains(&metadata.max_schema)
    {
        return Err(UpdateError::UnsupportedSchema);
    }
    Ok(())
}

fn validate_key_record(key: &KeyRecord) -> Result<(), UpdateError> {
    if key.id == 0 || key.valid_from >= key.valid_until {
        return Err(UpdateError::InvalidKey);
    }
    if !key.key.iter().any(|byte| *byte != 0) {
        return Err(UpdateError::InvalidKey);
    }
    Ok(())
}

pub(crate) fn validate_state(state: &UpdateState) -> Result<(), UpdateError> {
    let key_count = usize::from(state.key_count);
    if key_count == 0 || key_count > MAX_KEYRING_KEYS {
        return Err(UpdateError::CorruptState);
    }
    let mut index = 0usize;
    while index < MAX_KEYRING_KEYS {
        let key = state.keys[index];
        if index < key_count {
            if validate_key_record(&key).is_err() {
                return Err(UpdateError::CorruptState);
            }
            let mut previous = 0usize;
            while previous < index {
                if state.keys[previous].id == key.id {
                    return Err(UpdateError::CorruptState);
                }
                previous += 1;
            }
        } else if key.id != 0
            || key.state != KeyState::Active
            || key.valid_from != 0
            || key.valid_until != 0
            || key.key != [0u8; 32]
        {
            return Err(UpdateError::CorruptState);
        }
        index += 1;
    }
    if !(MIN_SUPPORTED_SCHEMA..=MAX_SUPPORTED_SCHEMA).contains(&state.checkpoint.schema_version) {
        return Err(UpdateError::CorruptState);
    }

    let mut active_count = 0usize;
    let mut previous_count = 0usize;
    let mut staged_count = 0usize;
    let mut active_metadata = ReleaseMetadata::empty();
    let mut non_empty_generations = [0u64; 2];
    let mut non_empty_count = 0usize;
    index = 0;
    while index < 2 {
        let slot = state.slots[index];
        if slot.status == SlotStatus::Empty {
            if slot.generation != 0
                || slot.staged_at != 0
                || slot.activated_at != 0
                || slot.signature != [0u8; 32]
                || !metadata_is_empty(&slot.metadata)
            {
                return Err(UpdateError::CorruptState);
            }
        } else {
            if slot.generation == 0 || slot.generation > state.highest_slot_generation {
                return Err(UpdateError::CorruptState);
            }
            if validate_metadata_structural(&slot.metadata).is_err() {
                return Err(UpdateError::CorruptState);
            }
            if state.key_index(slot.metadata.key_id).is_none() {
                return Err(UpdateError::CorruptState);
            }
            if slot.metadata.metadata_serial > state.highest_metadata_serial {
                return Err(UpdateError::CorruptState);
            }
            match slot.status {
                SlotStatus::Staged => {
                    if slot.activated_at != 0 {
                        return Err(UpdateError::CorruptState);
                    }
                    staged_count += 1;
                }
                SlotStatus::Active | SlotStatus::Previous => {
                    if slot.activated_at < slot.staged_at {
                        return Err(UpdateError::CorruptState);
                    }
                    if slot.metadata.version > state.highest_activated_version {
                        return Err(UpdateError::CorruptState);
                    }
                    if slot.status == SlotStatus::Active {
                        active_count += 1;
                        active_metadata = slot.metadata;
                    } else {
                        previous_count += 1;
                    }
                }
                SlotStatus::Empty => return Err(UpdateError::CorruptState),
            }
            let mut duplicate_generation = false;
            let mut previous = 0usize;
            while previous < non_empty_count {
                if non_empty_generations[previous] == slot.generation {
                    duplicate_generation = true;
                }
                previous += 1;
            }
            if duplicate_generation {
                return Err(UpdateError::CorruptState);
            }
            non_empty_generations[non_empty_count] = slot.generation;
            non_empty_count += 1;
        }
        index += 1;
    }
    if active_count > 1 || previous_count > 1 || staged_count > 1 {
        return Err(UpdateError::CorruptState);
    }
    if active_count == 0 {
        if previous_count != 0
            || state.highest_activated_version != 0
            || state.checkpoint.schema_version != MIN_SUPPORTED_SCHEMA
            || state.checkpoint.serial != 0
        {
            return Err(UpdateError::CorruptState);
        }
    } else {
        if staged_count != 0 && previous_count != 0 {
            return Err(UpdateError::CorruptState);
        }
        if state.checkpoint.schema_version < active_metadata.min_schema
            || state.checkpoint.schema_version > active_metadata.max_schema
        {
            return Err(UpdateError::CorruptState);
        }
        if state.highest_activated_version < active_metadata.version {
            return Err(UpdateError::CorruptState);
        }
    }
    Ok(())
}

fn verify_payload_digests(
    metadata: &ReleaseMetadata,
    payloads: &[&[u8]],
) -> Result<(), UpdateError> {
    let count = usize::from(metadata.component_count);
    if payloads.len() != count {
        return Err(UpdateError::InvalidPayloadCount);
    }
    let mut index = 0usize;
    while index < count {
        let component = metadata.components[index];
        let payload = payloads[index];
        if payload.len()
            != usize::try_from(component.length).map_err(|_| UpdateError::CorruptPayload)?
        {
            return Err(UpdateError::CorruptPayload);
        }
        if Sha256::digest(payload) != component.sha256 {
            return Err(UpdateError::CorruptPayload);
        }
        index += 1;
    }
    Ok(())
}

/// Verify component payload count, lengths, and SHA-256 digests against signed metadata.
pub fn verify_release_payloads(
    metadata: &ReleaseMetadata,
    payloads: &[&[u8]],
) -> Result<(), UpdateError> {
    validate_metadata_structural(metadata)?;
    verify_payload_digests(metadata, payloads)
}

fn signature_bytes(metadata: &ReleaseMetadata) -> Result<[u8; METADATA_BYTES], UpdateError> {
    codec::encode_metadata(metadata)
}

fn compute_signature(
    secret: &[u8; 32],
    metadata: &ReleaseMetadata,
) -> Result<[u8; 32], UpdateError> {
    if !secret.iter().any(|byte| *byte != 0) {
        return Err(UpdateError::InvalidKey);
    }
    let metadata_bytes = signature_bytes(metadata)?;
    let mut input = [0u8; SIGNING_DOMAIN.len() + METADATA_BYTES];
    input[..SIGNING_DOMAIN.len()].copy_from_slice(SIGNING_DOMAIN);
    input[SIGNING_DOMAIN.len()..].copy_from_slice(&metadata_bytes);
    Ok(hmac_sha256(secret, &input))
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    let mut index = 0usize;
    while index < 32 {
        difference |= left[index] ^ right[index];
        index += 1;
    }
    difference == 0
}

/// Sign canonical release metadata with a test/release signing key.
pub fn sign_release(
    secret: &[u8; 32],
    metadata: ReleaseMetadata,
) -> Result<SignedRelease, UpdateError> {
    validate_metadata_structural(&metadata)?;
    let signature = compute_signature(secret, &metadata)?;
    Ok(SignedRelease {
        metadata,
        signature,
    })
}

fn verify_signature(
    metadata: &ReleaseMetadata,
    signature: &[u8; 32],
    key_bytes: &[u8; 32],
) -> Result<(), UpdateError> {
    let expected =
        compute_signature(key_bytes, metadata).map_err(|_| UpdateError::CorruptMetadata)?;
    if constant_time_eq(&expected, signature) {
        Ok(())
    } else {
        Err(UpdateError::InvalidSignature)
    }
}

fn component_entry_id(slot: Slot, index: usize) -> Result<u64, UpdateError> {
    if index >= MAX_COMPONENTS {
        return Err(UpdateError::InvalidArgument);
    }
    let base = match slot {
        Slot::A => SLOT_A_COMPONENT_BASE_ID,
        Slot::B => SLOT_B_COMPONENT_BASE_ID,
    };
    base.checked_add(index as u64)
        .ok_or(UpdateError::InvalidArgument)
}

fn map_payload_read(error: BlockError) -> UpdateError {
    match error {
        BlockError::CorruptMedia | BlockError::NotFound | BlockError::BufferTooSmall => {
            UpdateError::CorruptPayload
        }
        other => UpdateError::Device(other),
    }
}

/// Update service over a block device. All mutations publish complete checksummed state.
pub struct UpdateService<S: BlockDevice> {
    block: BlockService<S>,
    state: UpdateState,
}

impl<S: BlockDevice> fmt::Debug for UpdateService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateService")
            .field("active_slot", &self.active_slot())
            .field("previous_slot", &self.previous_slot())
            .field("staged_slot", &self.staged_slot())
            .field("checkpoint", &self.state.checkpoint)
            .finish()
    }
}

impl<S: BlockDevice> UpdateService<S> {
    /// Format a fresh update volume with initial verification keys and publish empty state.
    pub fn format(device: S, initial_keys: &[KeyRecord]) -> Result<Self, UpdateError> {
        let state = UpdateState::new(initial_keys)?;
        let mut device = device;
        let _ = format_scratch(&mut device).map_err(UpdateError::Device)?;
        let block = BlockService::open(device).map_err(UpdateError::Device)?;
        let mut service = Self { block, state };
        service.commit(state)?;
        Ok(service)
    }

    /// Open an existing formatted update volume and validate its checksummed state.
    pub fn open(device: S) -> Result<Self, UpdateError> {
        let block = BlockService::open(device).map_err(|error| match error {
            BlockError::Unformatted => UpdateError::NotFormatted,
            BlockError::CorruptMedia => UpdateError::CorruptState,
            other => UpdateError::Device(other),
        })?;
        let Some(entry) = block.root().manifest.entry(STATE_ENTRY_ID) else {
            return Err(UpdateError::NotFormatted);
        };
        let entry_length = usize::try_from(entry.length).map_err(|_| UpdateError::CorruptState)?;
        if entry_length > MAX_STATE_BYTES {
            return Err(UpdateError::CorruptState);
        }
        let mut buffer = [0u8; MAX_STATE_BYTES];
        let read = block
            .read_entry(STATE_ENTRY_ID, &mut buffer)
            .map_err(|error| match error {
                BlockError::CorruptMedia => UpdateError::CorruptState,
                other => UpdateError::Device(other),
            })?;
        let state = codec::decode_state(&buffer[..read])?;
        Ok(Self { block, state })
    }

    pub fn into_device(self) -> S {
        self.block.into_device()
    }

    pub fn device(&self) -> &S {
        self.block.device()
    }

    pub fn device_mut(&mut self) -> &mut S {
        self.block.device_mut()
    }

    pub fn active_slot(&self) -> Option<Slot> {
        self.state
            .active_index()
            .and_then(|index| slot_from_index(index).ok())
    }

    pub fn previous_slot(&self) -> Option<Slot> {
        self.state
            .previous_index()
            .and_then(|index| slot_from_index(index).ok())
    }

    pub fn staged_slot(&self) -> Option<Slot> {
        self.state
            .staged_index()
            .and_then(|index| slot_from_index(index).ok())
    }

    pub fn active_version(&self) -> Option<u64> {
        self.state
            .active_index()
            .map(|index| self.state.slots[index].metadata.version)
    }

    pub fn previous_version(&self) -> Option<u64> {
        self.state
            .previous_index()
            .map(|index| self.state.slots[index].metadata.version)
    }

    pub fn active_metadata(&self) -> Option<ReleaseMetadata> {
        self.state
            .active_index()
            .map(|index| self.state.slots[index].metadata)
    }

    pub fn previous_metadata(&self) -> Option<ReleaseMetadata> {
        self.state
            .previous_index()
            .map(|index| self.state.slots[index].metadata)
    }

    pub fn slot_status(&self, slot: Slot) -> SlotStatus {
        self.state.slots[slot.index()].status
    }

    pub fn checkpoint(&self) -> SchemaCheckpoint {
        self.state.checkpoint
    }

    pub fn highest_activated_version(&self) -> u64 {
        self.state.highest_activated_version
    }

    pub fn highest_metadata_serial(&self) -> u64 {
        self.state.highest_metadata_serial
    }

    pub fn key_count(&self) -> usize {
        usize::from(self.state.key_count)
    }

    pub fn key_state(&self, key_id: KeyId) -> Option<KeyState> {
        self.state.key(key_id).map(|record| record.state)
    }

    fn commit(&mut self, next: UpdateState) -> Result<(), UpdateError> {
        validate_state(&next)?;
        let mut buffer = [0u8; MAX_STATE_BYTES];
        let length = codec::encode_state(&next, &mut buffer)?;
        let _ = self
            .block
            .publish_entry(STATE_ENTRY_ID, &buffer[..length])
            .map_err(UpdateError::Device)?;
        self.state = next;
        Ok(())
    }

    fn verify_signature_and_key_install(
        &self,
        metadata: &ReleaseMetadata,
        signature: &[u8; 32],
        now: u64,
    ) -> Result<(), UpdateError> {
        let key = self
            .state
            .key(metadata.key_id)
            .ok_or(UpdateError::SigningKeyNotFound)?;
        verify_signature(metadata, signature, &key.key)?;
        match key.state {
            KeyState::Revoked => return Err(UpdateError::SigningKeyRevoked),
            KeyState::Retired => return Err(UpdateError::SigningKeyRetired),
            KeyState::Active => {}
        }
        if now < key.valid_from || metadata.issued_at < key.valid_from {
            return Err(UpdateError::SigningKeyNotYetValid);
        }
        if now >= key.valid_until || metadata.issued_at >= key.valid_until {
            return Err(UpdateError::SigningKeyExpired);
        }
        if metadata.issued_at > now {
            return Err(UpdateError::MetadataFromFuture);
        }
        if now >= metadata.expires_at {
            return Err(UpdateError::MetadataExpired);
        }
        Ok(())
    }

    fn verify_signature_and_key_boot(
        &self,
        metadata: &ReleaseMetadata,
        signature: &[u8; 32],
    ) -> Result<(), UpdateError> {
        let key = self
            .state
            .key(metadata.key_id)
            .ok_or(UpdateError::SigningKeyNotFound)?;
        verify_signature(metadata, signature, &key.key)?;
        match key.state {
            KeyState::Revoked => return Err(UpdateError::SigningKeyRevoked),
            KeyState::Active | KeyState::Retired => {}
        }
        if metadata.issued_at < key.valid_from {
            return Err(UpdateError::SigningKeyNotYetValid);
        }
        if metadata.issued_at >= key.valid_until {
            return Err(UpdateError::SigningKeyExpired);
        }
        Ok(())
    }

    fn check_schema_checkpoint(&self, metadata: &ReleaseMetadata) -> Result<(), UpdateError> {
        if !(metadata.min_schema..=metadata.max_schema)
            .contains(&self.state.checkpoint.schema_version)
        {
            return Err(UpdateError::IncompatibleSchema);
        }
        Ok(())
    }

    fn verify_slot_payloads(
        &self,
        slot: Slot,
        metadata: &ReleaseMetadata,
    ) -> Result<(), UpdateError> {
        let count = usize::from(metadata.component_count);
        if count == 0 || count > MAX_COMPONENTS {
            return Err(UpdateError::CorruptMetadata);
        }
        let mut buffer = [0u8; MAX_COMPONENT_BYTES];
        let mut index = 0usize;
        while index < count {
            let component = metadata.components[index];
            let expected_len =
                usize::try_from(component.length).map_err(|_| UpdateError::CorruptPayload)?;
            if expected_len > MAX_COMPONENT_BYTES {
                return Err(UpdateError::ComponentTooLarge);
            }
            let entry_id = component_entry_id(slot, index)?;
            let read = self
                .block
                .read_entry(entry_id, &mut buffer)
                .map_err(map_payload_read)?;
            if read != expected_len {
                return Err(UpdateError::CorruptPayload);
            }
            if Sha256::digest(&buffer[..read]) != component.sha256 {
                return Err(UpdateError::CorruptPayload);
            }
            index += 1;
        }
        Ok(())
    }

    fn verify_slot_boot(&self, slot: Slot) -> Result<(), UpdateError> {
        let record = self.state.slots[slot.index()];
        if record.status != SlotStatus::Active && record.status != SlotStatus::Previous {
            return Err(UpdateError::NoActiveRelease);
        }
        validate_metadata_policy(&record.metadata)?;
        if record.metadata.version > self.state.highest_activated_version {
            return Err(UpdateError::CorruptState);
        }
        self.verify_signature_and_key_boot(&record.metadata, &record.signature)?;
        self.check_schema_checkpoint(&record.metadata)?;
        self.verify_slot_payloads(slot, &record.metadata)?;
        Ok(())
    }

    /// Check whether one slot payload entry currently matches its signed descriptor.
    /// Missing, truncated, or checksum-corrupt entries are reported as invalid rather
    /// than as device errors; real block-device failures still propagate.
    fn slot_payload_entry_valid(
        &self,
        slot: Slot,
        metadata: &ReleaseMetadata,
        index: usize,
    ) -> Result<bool, UpdateError> {
        let component = metadata.components[index];
        let expected_len =
            usize::try_from(component.length).map_err(|_| UpdateError::CorruptPayload)?;
        if expected_len > MAX_COMPONENT_BYTES {
            return Ok(false);
        }
        let mut buffer = [0u8; MAX_COMPONENT_BYTES];
        let entry_id = component_entry_id(slot, index)?;
        match self.block.read_entry(entry_id, &mut buffer) {
            Ok(read) => {
                Ok(read == expected_len && Sha256::digest(&buffer[..read]) == component.sha256)
            }
            Err(error) => match map_payload_read(error) {
                UpdateError::CorruptPayload => Ok(false),
                other => Err(other),
            },
        }
    }

    fn invalid_slot_payload_entries(
        &self,
        slot: Slot,
        metadata: &ReleaseMetadata,
    ) -> Result<[bool; MAX_COMPONENTS], UpdateError> {
        let count = usize::from(metadata.component_count);
        if count == 0 || count > MAX_COMPONENTS {
            return Err(UpdateError::CorruptMetadata);
        }
        let mut invalid = [false; MAX_COMPONENTS];
        let mut index = 0usize;
        while index < count {
            invalid[index] = !self.slot_payload_entry_valid(slot, metadata, index)?;
            index += 1;
        }
        Ok(invalid)
    }

    fn clear_slot_entries(
        &mut self,
        slot: Slot,
        metadata: &ReleaseMetadata,
    ) -> Result<(), UpdateError> {
        let invalid = self.invalid_slot_payload_entries(slot, metadata)?;
        let count = usize::from(metadata.component_count);
        // Copy-on-write publication verifies every other copied entry. Replacing an
        // invalid entry first avoids copying that corruption; clearing valid entries
        // afterwards is safe because the manifest no longer references corrupt data.
        // If more than one component entry is corrupt, publication still fails closed
        // on the copied corrupt entry because the block layer cannot batch-clear ids.
        let mut pass = 0usize;
        while pass < 2 {
            let mut index = 0usize;
            while index < count {
                let clear_now = if pass == 0 {
                    invalid[index]
                } else {
                    !invalid[index]
                };
                if clear_now {
                    let entry_id = component_entry_id(slot, index)?;
                    let _ = self
                        .block
                        .publish_entry(entry_id, b"")
                        .map_err(UpdateError::Device)?;
                }
                index += 1;
            }
            pass += 1;
        }
        Ok(())
    }

    /// Clear only invalid payload entries so discarding corrupt staged state does
    /// not fail by copying an invalid entry during copy-on-write publication.
    fn clear_invalid_slot_entries(
        &mut self,
        slot: Slot,
        metadata: &ReleaseMetadata,
    ) -> Result<(), UpdateError> {
        let invalid = self.invalid_slot_payload_entries(slot, metadata)?;
        let count = usize::from(metadata.component_count);
        let mut index = 0usize;
        while index < count {
            if invalid[index] {
                let entry_id = component_entry_id(slot, index)?;
                let _ = self
                    .block
                    .publish_entry(entry_id, b"")
                    .map_err(UpdateError::Device)?;
            }
            index += 1;
        }
        Ok(())
    }

    /// Verify a signed release, stage metadata and payloads into the inactive slot.
    ///
    /// Rejected metadata or payloads never publish staging state and never disturb the
    /// active slot. Repeating the exact staging request after an interruption resumes
    /// writing the payload entries of the already-staged metadata.
    pub fn stage_release(
        &mut self,
        signed: &SignedRelease,
        payloads: &[&[u8]],
        now: u64,
    ) -> Result<StageReceipt, UpdateError> {
        let metadata = &signed.metadata;
        validate_metadata_policy(metadata)?;
        self.verify_signature_and_key_install(metadata, &signed.signature, now)?;

        let inactive = match self.active_slot() {
            Some(active) => active.other(),
            None => Slot::A,
        };
        let existing = self.state.slots[inactive.index()];
        let resume = existing.status == SlotStatus::Staged
            && existing.metadata == *metadata
            && existing.signature == signed.signature;
        if resume {
            if existing.metadata.metadata_serial != self.state.highest_metadata_serial {
                return Err(UpdateError::StaleMetadata);
            }
        } else if metadata.metadata_serial <= self.state.highest_metadata_serial {
            return Err(UpdateError::StaleMetadata);
        }
        if metadata.version <= self.state.highest_activated_version {
            return Err(UpdateError::RollbackRejected);
        }
        self.check_schema_checkpoint(metadata)?;
        verify_payload_digests(metadata, payloads)?;

        let (generation, receipt_serial) = if resume {
            (existing.generation, existing.metadata.metadata_serial)
        } else {
            let next_generation = self
                .state
                .highest_slot_generation
                .checked_add(1)
                .ok_or(UpdateError::GenerationExhausted)?;
            let mut next = self.state;
            next.highest_slot_generation = next_generation;
            next.highest_metadata_serial = metadata.metadata_serial;
            next.slots[inactive.index()] = SlotRecord {
                status: SlotStatus::Staged,
                generation: next_generation,
                staged_at: now,
                activated_at: 0,
                metadata: *metadata,
                signature: signed.signature,
            };
            self.commit(next)?;
            (next_generation, metadata.metadata_serial)
        };

        let mut bytes_written = 0u32;
        let count = usize::from(metadata.component_count);
        let mut index = 0usize;
        while index < count {
            let entry_id = component_entry_id(inactive, index)?;
            let payload = payloads[index];
            let _ = self
                .block
                .publish_entry(entry_id, payload)
                .map_err(UpdateError::Device)?;
            let payload_len =
                u32::try_from(payload.len()).map_err(|_| UpdateError::ComponentTooLarge)?;
            bytes_written = bytes_written
                .checked_add(payload_len)
                .ok_or(UpdateError::ComponentTooLarge)?;
            index += 1;
        }
        Ok(StageReceipt {
            slot: inactive,
            version: metadata.version,
            metadata_serial: receipt_serial,
            generation,
            components: metadata.component_count,
            bytes_written,
            resumed: resume,
        })
    }

    /// Re-verify the staged release and atomically flip it to Active.
    pub fn activate_staged(&mut self, now: u64) -> Result<ActivationReceipt, UpdateError> {
        let staged_index = self
            .state
            .staged_index()
            .ok_or(UpdateError::NoStagedUpdate)?;
        let slot = slot_from_index(staged_index)?;
        let record = self.state.slots[staged_index];
        validate_metadata_policy(&record.metadata)?;
        self.verify_signature_and_key_install(&record.metadata, &record.signature, now)?;
        if record.metadata.metadata_serial != self.state.highest_metadata_serial {
            return Err(UpdateError::StaleMetadata);
        }
        if record.metadata.version <= self.state.highest_activated_version {
            return Err(UpdateError::RollbackRejected);
        }
        if now < record.staged_at {
            return Err(UpdateError::ClockRegression);
        }
        self.check_schema_checkpoint(&record.metadata)?;
        self.verify_slot_payloads(slot, &record.metadata)?;

        let active_previous = self.state.active_index();
        let previous_version =
            active_previous.map(|index| self.state.slots[index].metadata.version);
        let previous_slot = match active_previous {
            Some(index) => Some(slot_from_index(index)?),
            None => None,
        };
        let mut next = self.state;
        if let Some(index) = active_previous {
            next.slots[index].status = SlotStatus::Previous;
        }
        next.slots[staged_index].status = SlotStatus::Active;
        next.slots[staged_index].activated_at = now;
        next.highest_activated_version = record.metadata.version;
        self.commit(next)?;
        Ok(ActivationReceipt {
            slot,
            version: record.metadata.version,
            previous_slot,
            previous_version,
            generation: record.generation,
        })
    }

    /// Roll back to the previous slot only when it is lower-versioned, trusted, intact,
    /// and compatible with the durable schema checkpoint.
    pub fn rollback_to_previous(&mut self, now: u64) -> Result<RollbackReceipt, UpdateError> {
        let previous_index = self
            .state
            .previous_index()
            .ok_or(UpdateError::NoPreviousSlot)?;
        let active_index = self
            .state
            .active_index()
            .ok_or(UpdateError::NoActiveRelease)?;
        let previous_slot = slot_from_index(previous_index)?;
        let active_slot = slot_from_index(active_index)?;
        let previous_record = self.state.slots[previous_index];
        let active_record = self.state.slots[active_index];
        if previous_record.metadata.version >= active_record.metadata.version {
            return Err(UpdateError::RollbackRejected);
        }
        validate_metadata_policy(&previous_record.metadata)?;
        self.verify_signature_and_key_boot(&previous_record.metadata, &previous_record.signature)?;
        self.check_schema_checkpoint(&previous_record.metadata)
            .map_err(|_| UpdateError::IncompatibleRollback)?;
        self.verify_slot_payloads(previous_slot, &previous_record.metadata)?;
        if now < previous_record.staged_at {
            return Err(UpdateError::ClockRegression);
        }
        let mut next = self.state;
        next.slots[previous_index].status = SlotStatus::Active;
        next.slots[previous_index].activated_at = now;
        next.slots[active_index].status = SlotStatus::Previous;
        self.commit(next)?;
        Ok(RollbackReceipt {
            from_slot: active_slot,
            from_version: active_record.metadata.version,
            to_slot: previous_slot,
            to_version: previous_record.metadata.version,
        })
    }

    /// Advance the durable user-data schema checkpoint under the verified active release.
    pub fn commit_schema_checkpoint(
        &mut self,
        new_schema: u32,
    ) -> Result<SchemaCheckpoint, UpdateError> {
        let active_index = self
            .state
            .active_index()
            .ok_or(UpdateError::NoActiveRelease)?;
        let active_slot = slot_from_index(active_index)?;
        let record = self.state.slots[active_index];
        validate_metadata_policy(&record.metadata)?;
        self.verify_signature_and_key_boot(&record.metadata, &record.signature)?;
        self.verify_slot_payloads(active_slot, &record.metadata)?;
        if new_schema < self.state.checkpoint.schema_version {
            return Err(UpdateError::CheckpointRegression);
        }
        if !(MIN_SUPPORTED_SCHEMA..=MAX_SUPPORTED_SCHEMA).contains(&new_schema) {
            return Err(UpdateError::UnsupportedSchema);
        }
        if !(record.metadata.min_schema..=record.metadata.schema_version).contains(&new_schema) {
            return Err(UpdateError::IncompatibleSchema);
        }
        if new_schema == self.state.checkpoint.schema_version {
            return Ok(self.state.checkpoint);
        }
        let serial = self
            .state
            .checkpoint
            .serial
            .checked_add(1)
            .ok_or(UpdateError::SerialExhausted)?;
        let mut next = self.state;
        next.checkpoint = SchemaCheckpoint {
            schema_version: new_schema,
            serial,
        };
        self.commit(next)?;
        Ok(next.checkpoint)
    }

    /// Rotate to a new Active signing key, retiring all prior Active keys at `retire_at`.
    pub fn rotate_signing_key(
        &mut self,
        now: u64,
        new_key: KeyRecord,
        retire_at: u64,
    ) -> Result<KeyRotationReceipt, UpdateError> {
        validate_key_record(&new_key)?;
        if new_key.state != KeyState::Active {
            return Err(UpdateError::InvalidKey);
        }
        if new_key.valid_from > now || now >= new_key.valid_until {
            return Err(UpdateError::InvalidKey);
        }
        if retire_at <= now {
            return Err(UpdateError::InvalidArgument);
        }
        if self.state.key_index(new_key.id).is_some() {
            return Err(UpdateError::DuplicateKeyId);
        }
        let new_index = usize::from(self.state.key_count);
        if new_index >= MAX_KEYRING_KEYS {
            return Err(UpdateError::KeyringFull);
        }
        let mut next = self.state;
        let mut retired = 0u8;
        let mut index = 0usize;
        while index < new_index {
            if next.keys[index].state == KeyState::Active {
                if retire_at <= next.keys[index].valid_from {
                    return Err(UpdateError::InvalidArgument);
                }
                next.keys[index].state = KeyState::Retired;
                if next.keys[index].valid_until > retire_at {
                    next.keys[index].valid_until = retire_at;
                }
                retired = retired.checked_add(1).ok_or(UpdateError::InvalidArgument)?;
            }
            index += 1;
        }
        if next.keys[new_index].id != 0 || next.keys[new_index].key != [0u8; 32] {
            return Err(UpdateError::CorruptState);
        }
        next.keys[new_index] = new_key;
        next.key_count = u8::try_from(new_index + 1).map_err(|_| UpdateError::InvalidArgument)?;
        self.commit(next)?;
        Ok(KeyRotationReceipt {
            new_key_id: new_key.id,
            retired_keys: retired,
        })
    }

    /// Revoke a signing key; revoked keys never verify boot, rollback, or new installs.
    pub fn revoke_signing_key(&mut self, key_id: KeyId) -> Result<(), UpdateError> {
        let index = self
            .state
            .key_index(key_id)
            .ok_or(UpdateError::SigningKeyNotFound)?;
        if self.state.keys[index].state == KeyState::Revoked {
            return Ok(());
        }
        let mut next = self.state;
        next.keys[index].state = KeyState::Revoked;
        self.commit(next)
    }

    /// Verify the active slot (or a trusted compatible previous slot) for boot.
    pub fn verified_boot(&self) -> Result<BootDecision, UpdateError> {
        let Some(active_index) = self.state.active_index() else {
            return Ok(BootDecision::Recovery {
                failed_slot: None,
                failure: UpdateError::NoActiveRelease,
            });
        };
        let active_slot = slot_from_index(active_index)?;
        let active_metadata = self.state.slots[active_index].metadata;
        match self.verify_slot_boot(active_slot) {
            Ok(()) => Ok(BootDecision::BootActive {
                slot: active_slot,
                version: active_metadata.version,
                components: active_metadata.component_count,
            }),
            Err(failure) => {
                if matches!(failure, UpdateError::Device(_)) {
                    return Err(failure);
                }
                if let Some(previous_index) = self.state.previous_index() {
                    let previous_slot = slot_from_index(previous_index)?;
                    let previous_metadata = self.state.slots[previous_index].metadata;
                    match self.verify_slot_boot(previous_slot) {
                        Ok(()) => Ok(BootDecision::BootFallback {
                            slot: previous_slot,
                            version: previous_metadata.version,
                            components: previous_metadata.component_count,
                            failed_slot: active_slot,
                            failure,
                        }),
                        Err(previous_failure) => {
                            if matches!(previous_failure, UpdateError::Device(_)) {
                                return Err(previous_failure);
                            }
                            Ok(BootDecision::Recovery {
                                failed_slot: Some(active_slot),
                                failure,
                            })
                        }
                    }
                } else {
                    Ok(BootDecision::Recovery {
                        failed_slot: Some(active_slot),
                        failure,
                    })
                }
            }
        }
    }

    /// Recover locally without network: discard unactivated staging, verify active, or
    /// fall back to a trusted schema-compatible previous slot and persist the choice.
    pub fn offline_recover(&mut self) -> Result<RecoveryReceipt, UpdateError> {
        let mut discarded_staged = false;
        let mut cleared_staged = self.state;
        let mut index = 0usize;
        while index < 2 {
            if cleared_staged.slots[index].status == SlotStatus::Staged {
                let slot = slot_from_index(index)?;
                let metadata = cleared_staged.slots[index].metadata;
                self.clear_invalid_slot_entries(slot, &metadata)?;
                cleared_staged.slots[index] = SlotRecord::empty();
                discarded_staged = true;
            }
            index += 1;
        }

        let Some(active_index) = self.state.active_index() else {
            if discarded_staged {
                self.commit(cleared_staged)?;
            }
            return Ok(RecoveryReceipt {
                outcome: RecoveryOutcome::RecoveryRequired {
                    reason: UpdateError::NoActiveRelease,
                },
                discarded_staged,
                cleared_invalid_slot: false,
            });
        };
        let active_slot = slot_from_index(active_index)?;
        let active_record = self.state.slots[active_index];
        match self.verify_slot_boot(active_slot) {
            Ok(()) => {
                if discarded_staged {
                    self.commit(cleared_staged)?;
                }
                Ok(RecoveryReceipt {
                    outcome: RecoveryOutcome::ActiveVerified {
                        slot: active_slot,
                        version: active_record.metadata.version,
                    },
                    discarded_staged,
                    cleared_invalid_slot: false,
                })
            }
            Err(failure) => {
                if matches!(failure, UpdateError::Device(_)) {
                    return Err(failure);
                }
                if let Some(previous_index) = self.state.previous_index() {
                    let previous_slot = slot_from_index(previous_index)?;
                    let previous_record = self.state.slots[previous_index];
                    match self.verify_slot_boot(previous_slot) {
                        Ok(()) => {
                            let cleared_invalid_slot =
                                matches!(failure, UpdateError::CorruptPayload);
                            if cleared_invalid_slot {
                                self.clear_slot_entries(active_slot, &active_record.metadata)?;
                            }
                            let mut next = cleared_staged;
                            next.slots[previous_index].status = SlotStatus::Active;
                            next.slots[active_index] = SlotRecord::empty();
                            self.commit(next)?;
                            Ok(RecoveryReceipt {
                                outcome: RecoveryOutcome::FellBack {
                                    slot: previous_slot,
                                    version: previous_record.metadata.version,
                                    from_slot: active_slot,
                                    failed_version: active_record.metadata.version,
                                    reason: failure,
                                },
                                discarded_staged,
                                cleared_invalid_slot,
                            })
                        }
                        Err(previous_failure) => {
                            if matches!(previous_failure, UpdateError::Device(_)) {
                                return Err(previous_failure);
                            }
                            if discarded_staged {
                                self.commit(cleared_staged)?;
                            }
                            Ok(RecoveryReceipt {
                                outcome: RecoveryOutcome::RecoveryRequired { reason: failure },
                                discarded_staged,
                                cleared_invalid_slot: false,
                            })
                        }
                    }
                } else {
                    if discarded_staged {
                        self.commit(cleared_staged)?;
                    }
                    Ok(RecoveryReceipt {
                        outcome: RecoveryOutcome::RecoveryRequired { reason: failure },
                        discarded_staged,
                        cleared_invalid_slot: false,
                    })
                }
            }
        }
    }

    /// Read a signed component only after verifying its slot signature under boot key rules.
    pub fn read_verified_component(
        &self,
        slot: Slot,
        component_index: usize,
        out: &mut [u8],
    ) -> Result<usize, UpdateError> {
        let record = self.state.slots[slot.index()];
        if record.status == SlotStatus::Empty {
            return Err(UpdateError::NoActiveRelease);
        }
        validate_metadata_policy(&record.metadata)?;
        self.verify_signature_and_key_boot(&record.metadata, &record.signature)?;
        let count = usize::from(record.metadata.component_count);
        if component_index >= count {
            return Err(UpdateError::InvalidArgument);
        }
        let component = record.metadata.components[component_index];
        let expected_len =
            usize::try_from(component.length).map_err(|_| UpdateError::CorruptPayload)?;
        if expected_len > MAX_COMPONENT_BYTES {
            return Err(UpdateError::ComponentTooLarge);
        }
        if out.len() < expected_len {
            return Err(UpdateError::BufferTooSmall);
        }
        let entry_id = component_entry_id(slot, component_index)?;
        let read = self
            .block
            .read_entry(entry_id, out)
            .map_err(map_payload_read)?;
        if read != expected_len {
            return Err(UpdateError::CorruptPayload);
        }
        if Sha256::digest(&out[..read]) != component.sha256 {
            return Err(UpdateError::CorruptPayload);
        }
        Ok(read)
    }
}
