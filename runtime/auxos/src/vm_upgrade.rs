//! Deterministic A/B update, rollback, and verified-boot selection model (V2).
//!
//! The model is `no_std` + `alloc`, contains no unsafe code, and uses checked
//! arithmetic and bounded parsing so malformed or hostile records never panic.
//! It tracks two boot slots (A/B), a staged update, a trial boot budget, an
//! anti-downgrade floor, and a recovery flag with reason.
//!
//! Record layout (fixed [`RECORD_LEN`] = 228 bytes, all integers little-endian):
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic `AUXUPG1\0` |
//! | 8 | 1 | active slot: 0 = A, 1 = B |
//! | 9 | 1 | pending slot: 0 = A, 1 = B, 2 = none |
//! | 10 | 1 | recovery flag: 0 or 1 |
//! | 11 | 1 | recovery reason code (0 when no recovery) |
//! | 12 | 1 | last boot success: 0 or 1 |
//! | 13 | 3 | reserved, must be zero |
//! | 16 | 8 | anti-downgrade floor version (`u64`) |
//! | 24 | 4 | boot attempts counter (`u32`) |
//! | 28 | 4 | reserved, must be zero |
//! | 32 | 96 | slot A metadata |
//! | 128 | 96 | slot B metadata |
//! | 224 | 4 | IEEE CRC-32 over bytes 0..224 (`u32`) |
//!
//! Slot metadata (96 bytes, relative to the slot base):
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 1 | present flag: 0 or 1 |
//! | 1 | 1 | boot state: 0 = Healthy, 1 = Trial, 2 = Confirmed |
//! | 2 | 2 | reserved, must be zero |
//! | 4 | 4 | trial remaining boots (`u32`, nonzero only for Trial) |
//! | 8 | 8 | version (`u64`) |
//! | 16 | 8 | per-slot generation (`u64`) |
//! | 24 | 8 | created timestamp in milliseconds (`u64`) |
//! | 32 | 32 | kernel hash |
//! | 64 | 32 | loader hash |

use alloc::vec::Vec;
use core::fmt;

/// Length of a fixed image hash in bytes.
pub const HASH_LEN: usize = 32;

/// Number of trial boots granted to a freshly staged update.
pub const TRIAL_BOOT_BUDGET: u32 = 3;

/// Magic prefix of every serialized upgrade record.
pub const RECORD_MAGIC: [u8; 8] = *b"AUXUPG1\0";
/// Fixed serialized record length in bytes.
pub const RECORD_LEN: usize = 228;
/// Fixed serialized slot metadata length in bytes.
pub const SLOT_LEN: usize = 96;
/// Offset of slot A metadata within a record.
pub const RECORD_OFFSET_SLOT_A: usize = 32;
/// Offset of slot B metadata within a record.
pub const RECORD_OFFSET_SLOT_B: usize = 128;

/// Offset of the magic prefix.
pub const RECORD_OFFSET_MAGIC: usize = 0;
/// Offset of the active slot byte.
pub const RECORD_OFFSET_ACTIVE_SLOT: usize = 8;
/// Offset of the pending slot byte.
pub const RECORD_OFFSET_PENDING_SLOT: usize = 9;
/// Offset of the recovery flag byte.
pub const RECORD_OFFSET_RECOVERY_FLAG: usize = 10;
/// Offset of the recovery reason byte.
pub const RECORD_OFFSET_RECOVERY_REASON: usize = 11;
/// Offset of the last boot success byte.
pub const RECORD_OFFSET_LAST_BOOT_SUCCESS: usize = 12;
/// Offset of the anti-downgrade floor version.
pub const RECORD_OFFSET_MIN_VERSION: usize = 16;
/// Offset of the boot attempts counter.
pub const RECORD_OFFSET_BOOT_ATTEMPTS: usize = 24;
/// Offset of the trailing CRC-32.
pub const RECORD_OFFSET_CRC32: usize = 224;

/// Offset of the slot present flag.
pub const SLOT_OFFSET_PRESENT: usize = 0;
/// Offset of the slot boot state tag.
pub const SLOT_OFFSET_BOOT_STATE: usize = 1;
/// Offset of the trial remaining boots field.
pub const SLOT_OFFSET_REMAINING_BOOTS: usize = 4;
/// Offset of the slot version.
pub const SLOT_OFFSET_VERSION: usize = 8;
/// Offset of the slot generation.
pub const SLOT_OFFSET_GENERATION: usize = 16;
/// Offset of the slot creation timestamp.
pub const SLOT_OFFSET_CREATED_MS: usize = 24;
/// Offset of the 32-byte kernel hash.
pub const SLOT_OFFSET_KERNEL_HASH: usize = 32;
/// Offset of the 32-byte loader hash.
pub const SLOT_OFFSET_LOADER_HASH: usize = 64;

const RECORD_OFFSET_RESERVED_A: usize = 13;
const RECORD_OFFSET_RESERVED_B: usize = 28;
const SLOT_OFFSET_RESERVED: usize = 2;
const RECORD_PAYLOAD_LEN: usize = RECORD_OFFSET_CRC32;

const PENDING_NONE: u8 = 2;
const STATE_HEALTHY: u8 = 0;
const STATE_TRIAL: u8 = 1;
const STATE_CONFIRMED: u8 = 2;

/// Boot slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotId {
    A,
    B,
}

impl SlotId {
    /// Return the other slot.
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// Return the array index (0 for A, 1 for B).
    pub const fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    /// Return the serialized slot code (0 for A, 1 for B).
    pub const fn code(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    /// Decode a serialized slot code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::A),
            1 => Some(Self::B),
            _ => None,
        }
    }
}

/// Boot state of one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootState {
    /// Known-good fallback slot.
    Healthy,
    /// Update slot on trial with a bounded boot budget.
    Trial {
        /// Number of trial boots still available.
        remaining_boots: u32,
    },
    /// Explicitly confirmed slot.
    Confirmed,
}

/// Kernel and loader image hashes for one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotHashes {
    pub kernel: [u8; HASH_LEN],
    pub loader: [u8; HASH_LEN],
}

impl SlotHashes {
    /// Return true when both digests contain at least one nonzero byte.
    pub fn is_valid(&self) -> bool {
        valid_hash(&self.kernel) && valid_hash(&self.loader)
    }
}

/// Metadata for one present boot slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotMeta {
    pub version: u64,
    pub kernel_hash: [u8; HASH_LEN],
    pub loader_hash: [u8; HASH_LEN],
    pub generation: u64,
    pub boot_state: BootState,
    pub created_ms: u64,
}

/// Reason recorded while recovery mode is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReason {
    Unspecified,
    BootFailure,
    VerificationFailed,
    TrialExhausted,
    NoHealthySlot,
    Manual,
}

impl RecoveryReason {
    /// Return the serialized reason code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::BootFailure => 1,
            Self::VerificationFailed => 2,
            Self::TrialExhausted => 3,
            Self::NoHealthySlot => 4,
            Self::Manual => 5,
        }
    }

    /// Decode a serialized reason code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Unspecified),
            1 => Some(Self::BootFailure),
            2 => Some(Self::VerificationFailed),
            3 => Some(Self::TrialExhausted),
            4 => Some(Self::NoHealthySlot),
            5 => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Selection returned by [`UpgradeState::begin_boot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSelection {
    pub slot: SlotId,
    pub version: u64,
    pub generation: u64,
    /// True when the selected slot is still in trial.
    pub trial: bool,
    /// Remaining trial boots after this boot consumes one (0 for non-trial).
    pub remaining_boots: u32,
    /// True when this boot call performed an automatic rollback first.
    pub rolled_back: bool,
}

/// Outcome returned by [`UpgradeState::record_boot_result`] and [`UpgradeState::mark_failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootResult {
    pub active_slot: SlotId,
    pub rolled_back: bool,
    /// Remaining trial boots when the active slot is still on trial.
    pub trial_remaining: Option<u32>,
}

/// Errors returned by update and codec operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeError {
    InvalidHash,
    VersionNotNewer,
    ActiveSlotTargeted,
    UpdatePending,
    TrialInProgress,
    RecoveryActive,
    NotInRecovery,
    ClockRegression,
    GenerationOverflow,
    BootCounterOverflow,
    NoHealthySlot,
    InvalidState,
    Decode(&'static str),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHash => f.write_str("invalid or zero slot hash"),
            Self::VersionNotNewer => {
                f.write_str("version is not newer than the anti-downgrade floor")
            }
            Self::ActiveSlotTargeted => f.write_str("cannot stage into the active slot"),
            Self::UpdatePending => f.write_str("an update is already staged"),
            Self::TrialInProgress => f.write_str("cannot stage while a trial boot is active"),
            Self::RecoveryActive => f.write_str("recovery mode is active"),
            Self::NotInRecovery => f.write_str("recovery mode is not active"),
            Self::ClockRegression => f.write_str("confirmation timestamp precedes slot creation"),
            Self::GenerationOverflow => f.write_str("slot generation overflow"),
            Self::BootCounterOverflow => f.write_str("boot attempts counter overflow"),
            Self::NoHealthySlot => f.write_str("no healthy slot available for rollback"),
            Self::InvalidState => f.write_str("invalid upgrade state"),
            Self::Decode(reason) => f.write_str(reason),
        }
    }
}

impl core::error::Error for UpgradeError {}

/// Complete boot-control and slot metadata state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeState {
    slots: [Option<SlotMeta>; 2],
    active_slot: SlotId,
    pending_slot: Option<SlotId>,
    boot_attempts: u32,
    last_boot_success: bool,
    min_version: u64,
    recovery: Option<RecoveryReason>,
}

impl UpgradeState {
    /// Create an initial state with slot A healthy at `initial_version`.
    pub fn new(
        initial_version: u64,
        hashes: SlotHashes,
        now_ms: u64,
    ) -> Result<Self, UpgradeError> {
        if !hashes.is_valid() {
            return Err(UpgradeError::InvalidHash);
        }
        let initial = SlotMeta {
            version: initial_version,
            kernel_hash: hashes.kernel,
            loader_hash: hashes.loader,
            generation: 1,
            boot_state: BootState::Healthy,
            created_ms: now_ms,
        };
        Ok(Self {
            slots: [Some(initial), None],
            active_slot: SlotId::A,
            pending_slot: None,
            boot_attempts: 0,
            last_boot_success: false,
            min_version: initial_version,
            recovery: None,
        })
    }

    /// Return metadata for `slot`, if present.
    pub fn slot(&self, slot: SlotId) -> Option<SlotMeta> {
        match slot {
            SlotId::A => self.slots[0],
            SlotId::B => self.slots[1],
        }
    }

    /// Return the active slot identifier.
    pub fn active_slot(&self) -> SlotId {
        self.active_slot
    }

    /// Return the staged pending slot, if any.
    pub fn pending_slot(&self) -> Option<SlotId> {
        self.pending_slot
    }

    /// Return the cumulative boot attempts counter.
    pub fn boot_attempts(&self) -> u32 {
        self.boot_attempts
    }

    /// Return whether the last completed boot attempt succeeded.
    pub fn last_boot_success(&self) -> bool {
        self.last_boot_success
    }

    /// Return the anti-downgrade floor version.
    pub fn min_version(&self) -> u64 {
        self.min_version
    }

    /// Return the active recovery reason, if recovery mode is active.
    pub fn recovery_reason(&self) -> Option<RecoveryReason> {
        self.recovery
    }

    /// Return whether recovery mode is active.
    pub fn in_recovery(&self) -> bool {
        self.recovery.is_some()
    }

    /// Stage a new update into the inactive slot.
    pub fn stage_update(
        &mut self,
        new_version: u64,
        slot_hashes: SlotHashes,
        now_ms: u64,
    ) -> Result<SlotId, UpgradeError> {
        let target = self.active_slot.other();
        self.stage_update_into(target, new_version, slot_hashes, now_ms)
    }

    /// Stage a new update into an explicitly named slot, rejecting the active slot.
    pub fn stage_update_into(
        &mut self,
        target: SlotId,
        new_version: u64,
        slot_hashes: SlotHashes,
        now_ms: u64,
    ) -> Result<SlotId, UpgradeError> {
        if self.recovery.is_some() {
            return Err(UpgradeError::RecoveryActive);
        }
        if target == self.active_slot {
            return Err(UpgradeError::ActiveSlotTargeted);
        }
        if self.pending_slot.is_some() {
            return Err(UpgradeError::UpdatePending);
        }
        let active = self
            .slot(self.active_slot)
            .ok_or(UpgradeError::InvalidState)?;
        if matches!(active.boot_state, BootState::Trial { .. }) {
            return Err(UpgradeError::TrialInProgress);
        }
        if !slot_hashes.is_valid() {
            return Err(UpgradeError::InvalidHash);
        }
        if new_version <= self.min_version || new_version <= active.version {
            return Err(UpgradeError::VersionNotNewer);
        }

        let prior_generation = match self.slot(target) {
            Some(meta) => {
                if new_version <= meta.version {
                    return Err(UpgradeError::VersionNotNewer);
                }
                meta.generation
            }
            None => 0,
        };
        let generation = prior_generation
            .checked_add(1)
            .ok_or(UpgradeError::GenerationOverflow)?;

        let staged = SlotMeta {
            version: new_version,
            kernel_hash: slot_hashes.kernel,
            loader_hash: slot_hashes.loader,
            generation,
            boot_state: BootState::Trial {
                remaining_boots: TRIAL_BOOT_BUDGET,
            },
            created_ms: now_ms,
        };
        match target {
            SlotId::A => self.slots[0] = Some(staged),
            SlotId::B => self.slots[1] = Some(staged),
        }
        self.pending_slot = Some(target);
        Ok(target)
    }

    /// Select the next boot slot and consume one trial boot when applicable.
    pub fn begin_boot(&mut self) -> Result<BootSelection, UpgradeError> {
        if self.recovery.is_some() {
            return Err(UpgradeError::RecoveryActive);
        }
        let attempts = self
            .boot_attempts
            .checked_add(1)
            .ok_or(UpgradeError::BootCounterOverflow)?;

        if let Some(pending) = self.pending_slot {
            if pending == self.active_slot {
                return Err(UpgradeError::InvalidState);
            }
            let pending_meta = self.slot(pending).ok_or(UpgradeError::InvalidState)?;
            let remaining = match pending_meta.boot_state {
                BootState::Trial { remaining_boots } if remaining_boots > 0 => remaining_boots,
                _ => return Err(UpgradeError::InvalidState),
            };
            let new_remaining = remaining - 1;
            self.boot_attempts = attempts;
            self.last_boot_success = false;
            self.active_slot = pending;
            self.pending_slot = None;
            let updated = SlotMeta {
                boot_state: BootState::Trial {
                    remaining_boots: new_remaining,
                },
                ..pending_meta
            };
            match pending {
                SlotId::A => self.slots[0] = Some(updated),
                SlotId::B => self.slots[1] = Some(updated),
            }
            return Ok(BootSelection {
                slot: pending,
                version: updated.version,
                generation: updated.generation,
                trial: true,
                remaining_boots: new_remaining,
                rolled_back: false,
            });
        }

        let active = self
            .slot(self.active_slot)
            .ok_or(UpgradeError::InvalidState)?;
        match active.boot_state {
            BootState::Trial { remaining_boots } if remaining_boots > 0 => {
                let new_remaining = remaining_boots - 1;
                self.boot_attempts = attempts;
                self.last_boot_success = false;
                let updated = SlotMeta {
                    boot_state: BootState::Trial {
                        remaining_boots: new_remaining,
                    },
                    ..active
                };
                match self.active_slot {
                    SlotId::A => self.slots[0] = Some(updated),
                    SlotId::B => self.slots[1] = Some(updated),
                }
                Ok(BootSelection {
                    slot: self.active_slot,
                    version: updated.version,
                    generation: updated.generation,
                    trial: true,
                    remaining_boots: new_remaining,
                    rolled_back: false,
                })
            }
            BootState::Trial { remaining_boots: 0 } => {
                self.boot_attempts = attempts;
                self.last_boot_success = false;
                let target = self.rollback_to_healthy()?;
                let meta = self.slot(target).ok_or(UpgradeError::InvalidState)?;
                Ok(BootSelection {
                    slot: target,
                    version: meta.version,
                    generation: meta.generation,
                    trial: false,
                    remaining_boots: 0,
                    rolled_back: true,
                })
            }
            _ => {
                self.boot_attempts = attempts;
                self.last_boot_success = false;
                Ok(BootSelection {
                    slot: self.active_slot,
                    version: active.version,
                    generation: active.generation,
                    trial: false,
                    remaining_boots: 0,
                    rolled_back: false,
                })
            }
        }
    }

    /// Record the result of the current boot attempt.
    ///
    /// A failed trial rollback happens when the trial boot budget is exhausted.
    pub fn record_boot_result(&mut self, ok: bool) -> Result<BootResult, UpgradeError> {
        if self.recovery.is_some() {
            return Err(UpgradeError::RecoveryActive);
        }
        let active = self
            .slot(self.active_slot)
            .ok_or(UpgradeError::InvalidState)?;
        if ok {
            self.last_boot_success = true;
            let trial_remaining = match active.boot_state {
                BootState::Trial { remaining_boots } => Some(remaining_boots),
                _ => None,
            };
            return Ok(BootResult {
                active_slot: self.active_slot,
                rolled_back: false,
                trial_remaining,
            });
        }

        self.last_boot_success = false;
        if matches!(active.boot_state, BootState::Trial { remaining_boots: 0 }) {
            let slot = self.rollback_to_healthy()?;
            Ok(BootResult {
                active_slot: slot,
                rolled_back: true,
                trial_remaining: None,
            })
        } else {
            let trial_remaining = match active.boot_state {
                BootState::Trial { remaining_boots } => Some(remaining_boots),
                _ => None,
            };
            Ok(BootResult {
                active_slot: self.active_slot,
                rolled_back: false,
                trial_remaining,
            })
        }
    }

    /// Confirm the active slot as good and raise the anti-downgrade floor.
    pub fn mark_good(&mut self, now_ms: u64) -> Result<(), UpgradeError> {
        if self.recovery.is_some() {
            return Err(UpgradeError::RecoveryActive);
        }
        let active_slot = self.active_slot;
        let active = self.slot(active_slot).ok_or(UpgradeError::InvalidState)?;
        if now_ms < active.created_ms {
            return Err(UpgradeError::ClockRegression);
        }
        if active.version < self.min_version {
            return Err(UpgradeError::InvalidState);
        }
        let updated = SlotMeta {
            boot_state: BootState::Confirmed,
            ..active
        };
        match active_slot {
            SlotId::A => self.slots[0] = Some(updated),
            SlotId::B => self.slots[1] = Some(updated),
        }
        if active.version > self.min_version {
            self.min_version = active.version;
        }
        self.last_boot_success = true;
        Ok(())
    }

    /// Record a failed boot attempt; equivalent to `record_boot_result(false)`.
    pub fn mark_failed(&mut self) -> Result<BootResult, UpgradeError> {
        self.record_boot_result(false)
    }

    /// Enter recovery mode with `reason`.
    pub fn enter_recovery(&mut self, reason: RecoveryReason) -> Result<(), UpgradeError> {
        self.recovery = Some(reason);
        Ok(())
    }

    /// Leave recovery mode.
    pub fn exit_recovery(&mut self) -> Result<(), UpgradeError> {
        if self.recovery.is_none() {
            return Err(UpgradeError::NotInRecovery);
        }
        self.recovery = None;
        Ok(())
    }

    /// Encode this state into the fixed-size record format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_LEN);
        out.extend_from_slice(&RECORD_MAGIC);
        out.push(self.active_slot.code());
        out.push(match self.pending_slot {
            Some(SlotId::A) => 0,
            Some(SlotId::B) => 1,
            None => PENDING_NONE,
        });
        out.push(if self.recovery.is_some() { 1 } else { 0 });
        out.push(match self.recovery {
            Some(reason) => reason.code(),
            None => 0,
        });
        out.push(if self.last_boot_success { 1 } else { 0 });
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.min_version.to_le_bytes());
        out.extend_from_slice(&self.boot_attempts.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        for slot in [SlotId::A, SlotId::B] {
            match self.slot(slot) {
                Some(meta) => encode_slot(&mut out, &meta),
                None => out.extend_from_slice(&[0u8; SLOT_LEN]),
            }
        }
        let crc = crc32(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decode and validate a record produced by [`UpgradeState::encode`].
    ///
    /// Rejects truncation, trailing bytes, bad magic, checksum mismatches,
    /// non-canonical reserved bytes, out-of-range fields, and states that
    /// violate slot/trial/anti-downgrade invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, UpgradeError> {
        if bytes.len() < RECORD_LEN {
            return Err(UpgradeError::Decode("truncated upgrade record"));
        }
        if bytes.len() > RECORD_LEN {
            return Err(UpgradeError::Decode("trailing upgrade record bytes"));
        }
        let magic = bytes
            .get(RECORD_OFFSET_MAGIC..RECORD_OFFSET_MAGIC + RECORD_MAGIC.len())
            .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
        if magic != RECORD_MAGIC {
            return Err(UpgradeError::Decode("bad upgrade magic"));
        }
        let stored_crc = read_u32(bytes, RECORD_OFFSET_CRC32)?;
        let payload = bytes
            .get(..RECORD_PAYLOAD_LEN)
            .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
        if crc32(payload) != stored_crc {
            return Err(UpgradeError::Decode("upgrade record checksum mismatch"));
        }

        if reserved_nonzero(bytes, RECORD_OFFSET_RESERVED_A, 3)? {
            return Err(UpgradeError::Decode(
                "nonzero upgrade record reserved bytes",
            ));
        }
        if reserved_nonzero(bytes, RECORD_OFFSET_RESERVED_B, 4)? {
            return Err(UpgradeError::Decode(
                "nonzero upgrade record reserved bytes",
            ));
        }

        let active_code = read_u8(bytes, RECORD_OFFSET_ACTIVE_SLOT)?;
        let active_slot = SlotId::from_code(active_code)
            .ok_or(UpgradeError::Decode("invalid active slot code"))?;
        let pending_code = read_u8(bytes, RECORD_OFFSET_PENDING_SLOT)?;
        let pending_slot = match pending_code {
            0 => Some(SlotId::A),
            1 => Some(SlotId::B),
            PENDING_NONE => None,
            _ => return Err(UpgradeError::Decode("invalid pending slot code")),
        };
        let recovery_flag = read_u8(bytes, RECORD_OFFSET_RECOVERY_FLAG)?;
        if recovery_flag > 1 {
            return Err(UpgradeError::Decode("invalid recovery flag"));
        }
        let reason_code = read_u8(bytes, RECORD_OFFSET_RECOVERY_REASON)?;
        let reason = RecoveryReason::from_code(reason_code)
            .ok_or(UpgradeError::Decode("invalid recovery reason code"))?;
        if recovery_flag == 0 && reason_code != 0 {
            return Err(UpgradeError::Decode(
                "recovery reason set without recovery flag",
            ));
        }
        let recovery = if recovery_flag == 1 {
            Some(reason)
        } else {
            None
        };
        let last_success_code = read_u8(bytes, RECORD_OFFSET_LAST_BOOT_SUCCESS)?;
        let last_boot_success = match last_success_code {
            0 => false,
            1 => true,
            _ => return Err(UpgradeError::Decode("invalid last boot success flag")),
        };
        let min_version = read_u64(bytes, RECORD_OFFSET_MIN_VERSION)?;
        let boot_attempts = read_u32(bytes, RECORD_OFFSET_BOOT_ATTEMPTS)?;
        let slots = [
            decode_slot(bytes, RECORD_OFFSET_SLOT_A)?,
            decode_slot(bytes, RECORD_OFFSET_SLOT_B)?,
        ];

        let active_meta = match slots[active_slot.index()] {
            Some(meta) => meta,
            None => return Err(UpgradeError::Decode("active slot is absent")),
        };
        if min_version > active_meta.version {
            return Err(UpgradeError::Decode(
                "anti-downgrade floor above active version",
            ));
        }
        if matches!(active_meta.boot_state, BootState::Trial { .. }) {
            let fallback = match active_slot.other() {
                SlotId::A => slots[0],
                SlotId::B => slots[1],
            };
            let fallback = match fallback {
                Some(meta) => meta,
                None => return Err(UpgradeError::Decode("trial slot lacks a healthy fallback")),
            };
            if !matches!(
                fallback.boot_state,
                BootState::Healthy | BootState::Confirmed
            ) {
                return Err(UpgradeError::Decode("trial slot lacks a healthy fallback"));
            }
            if fallback.version < min_version || fallback.version > active_meta.version {
                return Err(UpgradeError::Decode(
                    "trial fallback version violates anti-downgrade",
                ));
            }
        }
        match pending_slot {
            Some(pending) => {
                if pending == active_slot {
                    return Err(UpgradeError::Decode("pending slot is active"));
                }
                if matches!(active_meta.boot_state, BootState::Trial { .. }) {
                    return Err(UpgradeError::Decode(
                        "pending slot present while active slot is on trial",
                    ));
                }
                let pending_meta = match slots[pending.index()] {
                    Some(meta) => meta,
                    None => return Err(UpgradeError::Decode("pending slot is absent")),
                };
                match pending_meta.boot_state {
                    BootState::Trial { remaining_boots }
                        if remaining_boots == TRIAL_BOOT_BUDGET => {}
                    _ => {
                        return Err(UpgradeError::Decode(
                            "pending slot is not at the full trial boot budget",
                        ));
                    }
                }
                if pending_meta.version <= min_version
                    || pending_meta.version <= active_meta.version
                {
                    return Err(UpgradeError::Decode(
                        "pending slot version violates anti-downgrade",
                    ));
                }
            }
            None => {
                let inactive = match active_slot.other() {
                    SlotId::A => slots[0],
                    SlotId::B => slots[1],
                };
                if let Some(meta) = inactive {
                    if let BootState::Trial { remaining_boots } = meta.boot_state {
                        if remaining_boots != 0 {
                            return Err(UpgradeError::Decode(
                                "inactive trial slot without pending marker",
                            ));
                        }
                    }
                }
            }
        }

        Ok(Self {
            slots,
            active_slot,
            pending_slot,
            boot_attempts,
            last_boot_success,
            min_version,
            recovery,
        })
    }

    fn rollback_to_healthy(&mut self) -> Result<SlotId, UpgradeError> {
        let candidate = self.active_slot.other();
        let healthy = match self.slot(candidate) {
            Some(meta) => matches!(meta.boot_state, BootState::Healthy | BootState::Confirmed),
            None => false,
        };
        if !healthy {
            self.pending_slot = None;
            self.last_boot_success = false;
            self.recovery = Some(RecoveryReason::NoHealthySlot);
            return Err(UpgradeError::NoHealthySlot);
        }
        self.active_slot = candidate;
        self.pending_slot = None;
        self.last_boot_success = false;
        Ok(candidate)
    }
}

fn encode_slot(out: &mut Vec<u8>, meta: &SlotMeta) {
    out.push(1);
    let (tag, remaining) = match meta.boot_state {
        BootState::Healthy => (STATE_HEALTHY, 0),
        BootState::Trial { remaining_boots } => (STATE_TRIAL, remaining_boots),
        BootState::Confirmed => (STATE_CONFIRMED, 0),
    };
    out.push(tag);
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(&remaining.to_le_bytes());
    out.extend_from_slice(&meta.version.to_le_bytes());
    out.extend_from_slice(&meta.generation.to_le_bytes());
    out.extend_from_slice(&meta.created_ms.to_le_bytes());
    out.extend_from_slice(&meta.kernel_hash);
    out.extend_from_slice(&meta.loader_hash);
}

fn decode_slot(bytes: &[u8], base: usize) -> Result<Option<SlotMeta>, UpgradeError> {
    let present = read_u8_at(bytes, base, SLOT_OFFSET_PRESENT)?;
    match present {
        0 => {
            let end = base
                .checked_add(SLOT_LEN)
                .ok_or(UpgradeError::Decode("slot offset overflow"))?;
            let raw = bytes
                .get(base..end)
                .ok_or(UpgradeError::Decode("truncated upgrade slot"))?;
            if raw.iter().any(|&byte| byte != 0) {
                return Err(UpgradeError::Decode("nonzero absent slot bytes"));
            }
            Ok(None)
        }
        1 => {
            let tag = read_u8_at(bytes, base, SLOT_OFFSET_BOOT_STATE)?;
            if reserved_nonzero_at(bytes, base, SLOT_OFFSET_RESERVED, 2)? {
                return Err(UpgradeError::Decode("nonzero slot reserved bytes"));
            }
            let remaining = read_u32_at(bytes, base, SLOT_OFFSET_REMAINING_BOOTS)?;
            let version = read_u64_at(bytes, base, SLOT_OFFSET_VERSION)?;
            let generation = read_u64_at(bytes, base, SLOT_OFFSET_GENERATION)?;
            let created_ms = read_u64_at(bytes, base, SLOT_OFFSET_CREATED_MS)?;
            let kernel_hash = read_hash_at(bytes, base, SLOT_OFFSET_KERNEL_HASH)?;
            let loader_hash = read_hash_at(bytes, base, SLOT_OFFSET_LOADER_HASH)?;
            if generation == 0 {
                return Err(UpgradeError::Decode("zero slot generation"));
            }
            if !valid_hash(&kernel_hash) || !valid_hash(&loader_hash) {
                return Err(UpgradeError::Decode("zero slot hash"));
            }
            let boot_state = match tag {
                STATE_HEALTHY => {
                    if remaining != 0 {
                        return Err(UpgradeError::Decode("nonzero trial boots on healthy slot"));
                    }
                    BootState::Healthy
                }
                STATE_TRIAL => {
                    if remaining > TRIAL_BOOT_BUDGET {
                        return Err(UpgradeError::Decode("trial boot budget out of range"));
                    }
                    BootState::Trial {
                        remaining_boots: remaining,
                    }
                }
                STATE_CONFIRMED => {
                    if remaining != 0 {
                        return Err(UpgradeError::Decode(
                            "nonzero trial boots on confirmed slot",
                        ));
                    }
                    BootState::Confirmed
                }
                _ => return Err(UpgradeError::Decode("invalid slot boot state tag")),
            };
            Ok(Some(SlotMeta {
                version,
                kernel_hash,
                loader_hash,
                generation,
                boot_state,
                created_ms,
            }))
        }
        _ => Err(UpgradeError::Decode("invalid slot present flag")),
    }
}

fn valid_hash(hash: &[u8; HASH_LEN]) -> bool {
    hash.iter().any(|&byte| byte != 0)
}

fn read_u8(bytes: &[u8], offset: usize) -> Result<u8, UpgradeError> {
    bytes
        .get(offset)
        .copied()
        .ok_or(UpgradeError::Decode("truncated upgrade record"))
}

fn read_u8_at(bytes: &[u8], base: usize, offset: usize) -> Result<u8, UpgradeError> {
    let at = base
        .checked_add(offset)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    read_u8(bytes, at)
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, UpgradeError> {
    let end = offset
        .checked_add(4)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Ok(u32::from_le_bytes(buf))
}

fn read_u32_at(bytes: &[u8], base: usize, offset: usize) -> Result<u32, UpgradeError> {
    let at = base
        .checked_add(offset)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    read_u32(bytes, at)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, UpgradeError> {
    let end = offset
        .checked_add(8)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}

fn read_u64_at(bytes: &[u8], base: usize, offset: usize) -> Result<u64, UpgradeError> {
    let at = base
        .checked_add(offset)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    read_u64(bytes, at)
}

fn read_hash_at(bytes: &[u8], base: usize, offset: usize) -> Result<[u8; HASH_LEN], UpgradeError> {
    let at = base
        .checked_add(offset)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    let end = at
        .checked_add(HASH_LEN)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    let slice = bytes
        .get(at..end)
        .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
    let mut hash = [0u8; HASH_LEN];
    hash.copy_from_slice(slice);
    Ok(hash)
}

fn reserved_nonzero(bytes: &[u8], offset: usize, len: usize) -> Result<bool, UpgradeError> {
    let end = offset
        .checked_add(len)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(UpgradeError::Decode("truncated upgrade record"))?;
    Ok(slice.iter().any(|&byte| byte != 0))
}

fn reserved_nonzero_at(
    bytes: &[u8],
    base: usize,
    offset: usize,
    len: usize,
) -> Result<bool, UpgradeError> {
    let at = base
        .checked_add(offset)
        .ok_or(UpgradeError::Decode("upgrade record offset overflow"))?;
    reserved_nonzero(bytes, at, len)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: u8) -> [u8; HASH_LEN] {
        let mut out = [0u8; HASH_LEN];
        let mut i = 0usize;
        while i < HASH_LEN {
            out[i] = seed.wrapping_add(i as u8);
            i += 1;
        }
        out
    }

    fn hashes(seed: u8) -> SlotHashes {
        SlotHashes {
            kernel: hash(seed),
            loader: hash(seed.wrapping_add(64)),
        }
    }

    fn fallback_state() -> UpgradeState {
        UpgradeState {
            slots: [None, None],
            active_slot: SlotId::A,
            pending_slot: None,
            boot_attempts: 0,
            last_boot_success: false,
            min_version: 0,
            recovery: None,
        }
    }

    fn expect_state(result: Result<UpgradeState, UpgradeError>) -> UpgradeState {
        match result {
            Ok(state) => state,
            Err(_) => {
                assert!(false, "expected valid upgrade state");
                fallback_state()
            }
        }
    }

    fn expect_slot(result: Result<SlotId, UpgradeError>) -> SlotId {
        match result {
            Ok(slot) => slot,
            Err(_) => {
                assert!(false, "expected valid slot result");
                SlotId::A
            }
        }
    }

    fn expect_selection(result: Result<BootSelection, UpgradeError>) -> BootSelection {
        match result {
            Ok(selection) => selection,
            Err(_) => {
                assert!(false, "expected valid boot selection");
                BootSelection {
                    slot: SlotId::A,
                    version: 0,
                    generation: 0,
                    trial: false,
                    remaining_boots: 0,
                    rolled_back: false,
                }
            }
        }
    }

    fn expect_boot_result(result: Result<BootResult, UpgradeError>) -> BootResult {
        match result {
            Ok(outcome) => outcome,
            Err(_) => {
                assert!(false, "expected valid boot result");
                BootResult {
                    active_slot: SlotId::A,
                    rolled_back: false,
                    trial_remaining: None,
                }
            }
        }
    }

    fn expect_decode(bytes: &[u8]) -> UpgradeState {
        expect_state(UpgradeState::decode(bytes))
    }

    fn roundtrip(state: &UpgradeState) -> UpgradeState {
        let bytes = state.encode();
        assert_eq!(bytes.len(), RECORD_LEN);
        let decoded = expect_decode(&bytes);
        assert_eq!(&decoded, state);
        decoded
    }

    fn new_state() -> UpgradeState {
        expect_state(UpgradeState::new(1, hashes(1), 10))
    }

    fn staged_state() -> UpgradeState {
        let mut state = new_state();
        let slot = expect_slot(state.stage_update(2, hashes(2), 20));
        assert_eq!(slot, SlotId::B);
        state
    }

    fn fix_crc(bytes: &mut [u8]) {
        let crc = crc32(&bytes[..RECORD_PAYLOAD_LEN]);
        bytes[RECORD_OFFSET_CRC32..RECORD_LEN].copy_from_slice(&crc.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn clean_update_and_confirm() {
        let mut state = new_state();
        let initial = match state.slot(SlotId::A) {
            Some(meta) => meta,
            None => {
                assert!(false, "initial slot missing");
                SlotMeta {
                    version: 0,
                    kernel_hash: [0u8; HASH_LEN],
                    loader_hash: [0u8; HASH_LEN],
                    generation: 0,
                    boot_state: BootState::Healthy,
                    created_ms: 0,
                }
            }
        };
        assert_eq!(initial.version, 1);
        assert_eq!(initial.generation, 1);
        assert_eq!(initial.boot_state, BootState::Healthy);
        assert_eq!(initial.created_ms, 10);
        assert_eq!(state.active_slot(), SlotId::A);
        assert_eq!(state.pending_slot(), None);
        assert_eq!(state.min_version(), 1);

        assert_eq!(state.stage_update(2, hashes(2), 20), Ok(SlotId::B));
        assert_eq!(state.pending_slot(), Some(SlotId::B));
        assert_eq!(state.active_slot(), SlotId::A);
        let staged = match state.slot(SlotId::B) {
            Some(meta) => meta,
            None => {
                assert!(false, "staged slot missing");
                initial
            }
        };
        assert_eq!(staged.version, 2);
        assert_eq!(staged.generation, 1);
        assert_eq!(staged.kernel_hash, hashes(2).kernel);
        assert_eq!(staged.loader_hash, hashes(2).loader);
        assert_eq!(
            staged.boot_state,
            BootState::Trial {
                remaining_boots: TRIAL_BOOT_BUDGET
            }
        );
        assert_eq!(staged.created_ms, 20);

        let selection = expect_selection(state.begin_boot());
        assert_eq!(selection.slot, SlotId::B);
        assert_eq!(selection.version, 2);
        assert!(selection.trial);
        assert!(!selection.rolled_back);
        assert_eq!(selection.remaining_boots, TRIAL_BOOT_BUDGET - 1);
        assert_eq!(state.active_slot(), SlotId::B);
        assert_eq!(state.pending_slot(), None);
        assert_eq!(state.boot_attempts(), 1);
        assert!(!state.last_boot_success());

        let result = expect_boot_result(state.record_boot_result(true));
        assert_eq!(result.active_slot, SlotId::B);
        assert!(!result.rolled_back);
        assert_eq!(result.trial_remaining, Some(TRIAL_BOOT_BUDGET - 1));
        assert!(state.last_boot_success());

        assert_eq!(state.mark_good(30), Ok(()));
        assert_eq!(state.min_version(), 2);
        assert!(state.last_boot_success());
        let confirmed = match state.slot(SlotId::B) {
            Some(meta) => meta,
            None => {
                assert!(false, "confirmed slot missing");
                staged
            }
        };
        assert_eq!(confirmed.boot_state, BootState::Confirmed);
        assert_eq!(confirmed.created_ms, 20);

        let next = expect_selection(state.begin_boot());
        assert_eq!(next.slot, SlotId::B);
        assert!(!next.trial);
        assert_eq!(next.remaining_boots, 0);
        assert!(!next.rolled_back);
        assert_eq!(state.boot_attempts(), 2);

        // Stage a third version into the old slot A; its generation advances.
        assert_eq!(state.stage_update(3, hashes(3), 40), Ok(SlotId::A));
        let third = match state.slot(SlotId::A) {
            Some(meta) => meta,
            None => {
                assert!(false, "third slot missing");
                confirmed
            }
        };
        assert_eq!(third.version, 3);
        assert_eq!(third.generation, 2);
        assert_eq!(state.active_slot(), SlotId::B);
        assert_eq!(state.pending_slot(), Some(SlotId::A));
        roundtrip(&state);
    }

    #[test]
    fn rollback_after_n_failed_boots() {
        let mut state = staged_state();
        for attempt in 0..TRIAL_BOOT_BUDGET {
            let selection = expect_selection(state.begin_boot());
            assert_eq!(selection.slot, SlotId::B);
            assert!(selection.trial);
            assert!(!selection.rolled_back);
            assert_eq!(selection.remaining_boots, TRIAL_BOOT_BUDGET - 1 - attempt);
            let last_attempt = attempt + 1 == TRIAL_BOOT_BUDGET;
            let outcome = expect_boot_result(state.record_boot_result(false));
            if last_attempt {
                assert_eq!(outcome.active_slot, SlotId::A);
                assert!(outcome.rolled_back);
                assert_eq!(outcome.trial_remaining, None);
                assert_eq!(state.active_slot(), SlotId::A);
            } else {
                assert_eq!(outcome.active_slot, SlotId::B);
                assert!(!outcome.rolled_back);
                assert_eq!(
                    outcome.trial_remaining,
                    Some(TRIAL_BOOT_BUDGET - 1 - attempt)
                );
                assert_eq!(state.active_slot(), SlotId::B);
            }
        }
        assert_eq!(state.boot_attempts(), TRIAL_BOOT_BUDGET);
        assert_eq!(state.active_slot(), SlotId::A);
        assert!(!state.last_boot_success());
        let failed = match state.slot(SlotId::B) {
            Some(meta) => meta,
            None => {
                assert!(false, "failed slot missing");
                return;
            }
        };
        assert_eq!(failed.boot_state, BootState::Trial { remaining_boots: 0 });

        // Booting again selects the healthy rollback slot without a trial.
        let selection = expect_selection(state.begin_boot());
        assert_eq!(selection.slot, SlotId::A);
        assert_eq!(selection.version, 1);
        assert!(!selection.trial);
        assert!(!selection.rolled_back);
        assert_eq!(state.active_slot(), SlotId::A);
        assert_eq!(state.pending_slot(), None);
        roundtrip(&state);

        // mark_failed is the same failure transition.
        let mut via_mark_failed = staged_state();
        for attempt in 0..TRIAL_BOOT_BUDGET {
            let _ = expect_selection(via_mark_failed.begin_boot());
            let outcome = expect_boot_result(via_mark_failed.mark_failed());
            assert_eq!(outcome.rolled_back, attempt + 1 == TRIAL_BOOT_BUDGET);
        }
        assert_eq!(via_mark_failed.active_slot(), SlotId::A);
    }

    #[test]
    fn power_cut_at_every_point() {
        // Cut after each transition of a clean update and confirm.
        let mut state = new_state();
        state = roundtrip(&state);

        let _ = expect_slot(state.stage_update(2, hashes(2), 20));
        state = roundtrip(&state);
        assert_eq!(state.pending_slot(), Some(SlotId::B));

        let selection = expect_selection(state.begin_boot());
        assert_eq!(selection.slot, SlotId::B);
        state = roundtrip(&state);

        let result = expect_boot_result(state.record_boot_result(true));
        assert!(!result.rolled_back);
        state = roundtrip(&state);

        assert_eq!(state.mark_good(30), Ok(()));
        state = roundtrip(&state);
        assert_eq!(state.min_version(), 2);

        let next = expect_selection(state.begin_boot());
        assert_eq!(next.slot, SlotId::B);
        assert!(!next.trial);
        state = roundtrip(&state);
        assert_eq!(state.boot_attempts(), 2);

        // Cut during a trial after every boot attempt: the persisted budget
        // still guarantees rollback after N total trial boots.
        let mut trial = staged_state();
        for attempt in 0..TRIAL_BOOT_BUDGET {
            let sel = expect_selection(trial.begin_boot());
            assert_eq!(sel.slot, SlotId::B);
            assert!(sel.trial);
            assert_eq!(sel.remaining_boots, TRIAL_BOOT_BUDGET - 1 - attempt);
            trial = roundtrip(&trial);
        }
        let rolled = expect_selection(trial.begin_boot());
        assert_eq!(rolled.slot, SlotId::A);
        assert!(rolled.rolled_back);
        assert!(!rolled.trial);
        assert_eq!(trial.active_slot(), SlotId::A);
        trial = roundtrip(&trial);
        assert_eq!(trial.active_slot(), SlotId::A);

        // A cut after failure but before the next boot preserves state too.
        let mut fail_cut = staged_state();
        for attempt in 0..TRIAL_BOOT_BUDGET {
            let _ = expect_selection(fail_cut.begin_boot());
            let outcome = expect_boot_result(fail_cut.record_boot_result(false));
            assert_eq!(outcome.rolled_back, attempt + 1 == TRIAL_BOOT_BUDGET);
            fail_cut = roundtrip(&fail_cut);
        }
        assert_eq!(fail_cut.active_slot(), SlotId::A);
    }

    #[test]
    fn interrupted_encode_decode_and_corruption() {
        let state = staged_state();
        let encoded = state.encode();
        assert_eq!(encoded.len(), RECORD_LEN);
        assert_eq!(&encoded[..8], &RECORD_MAGIC);
        assert_eq!(expect_decode(&encoded), state);

        // Every truncation point is rejected.
        for len in 0..RECORD_LEN {
            let truncated = encoded.get(..len).unwrap_or(&encoded);
            assert!(
                UpgradeState::decode(truncated).is_err(),
                "truncation at {len} accepted"
            );
        }
        // Trailing bytes are rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(UpgradeState::decode(&trailing).is_err());
        let mut trailing_many = encoded.clone();
        trailing_many.extend_from_slice(&[0xAA; 7]);
        assert!(UpgradeState::decode(&trailing_many).is_err());

        // Every single-byte flip in the whole record is caught.
        for index in 0..RECORD_LEN {
            let mut bad = encoded.clone();
            bad[index] ^= 0x01;
            assert!(
                UpgradeState::decode(&bad).is_err(),
                "bit flip at {index} accepted"
            );
        }

        // Bad magic with a valid CRC is rejected.
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'B';
        fix_crc(&mut bad_magic);
        assert!(UpgradeState::decode(&bad_magic).is_err());

        // Out-of-range fields with a valid CRC are rejected.
        let mut bad_active = encoded.clone();
        bad_active[RECORD_OFFSET_ACTIVE_SLOT] = 2;
        fix_crc(&mut bad_active);
        assert!(UpgradeState::decode(&bad_active).is_err());

        let mut bad_pending = encoded.clone();
        bad_pending[RECORD_OFFSET_PENDING_SLOT] = 3;
        fix_crc(&mut bad_pending);
        assert!(UpgradeState::decode(&bad_pending).is_err());

        let mut bad_recovery_flag = encoded.clone();
        bad_recovery_flag[RECORD_OFFSET_RECOVERY_FLAG] = 2;
        fix_crc(&mut bad_recovery_flag);
        assert!(UpgradeState::decode(&bad_recovery_flag).is_err());

        let mut bad_reason = encoded.clone();
        bad_reason[RECORD_OFFSET_RECOVERY_FLAG] = 1;
        bad_reason[RECORD_OFFSET_RECOVERY_REASON] = 99;
        fix_crc(&mut bad_reason);
        assert!(UpgradeState::decode(&bad_reason).is_err());

        let mut stray_reason = encoded.clone();
        stray_reason[RECORD_OFFSET_RECOVERY_REASON] = 1;
        fix_crc(&mut stray_reason);
        assert!(UpgradeState::decode(&stray_reason).is_err());

        let mut bad_last = encoded.clone();
        bad_last[RECORD_OFFSET_LAST_BOOT_SUCCESS] = 2;
        fix_crc(&mut bad_last);
        assert!(UpgradeState::decode(&bad_last).is_err());

        let mut header_reserved = encoded.clone();
        header_reserved[RECORD_OFFSET_RESERVED_A] = 1;
        fix_crc(&mut header_reserved);
        assert!(UpgradeState::decode(&header_reserved).is_err());

        let mut header_reserved_b = encoded.clone();
        header_reserved_b[RECORD_OFFSET_RESERVED_B] = 1;
        fix_crc(&mut header_reserved_b);
        assert!(UpgradeState::decode(&header_reserved_b).is_err());

        let mut floor_above_active = encoded.clone();
        put_u64(&mut floor_above_active, RECORD_OFFSET_MIN_VERSION, 99);
        fix_crc(&mut floor_above_active);
        assert!(UpgradeState::decode(&floor_above_active).is_err());

        let mut pending_invalid = encoded.clone();
        pending_invalid[RECORD_OFFSET_PENDING_SLOT] = 0;
        fix_crc(&mut pending_invalid);
        assert!(UpgradeState::decode(&pending_invalid).is_err());

        let mut bad_present = encoded.clone();
        let absent_base = RECORD_OFFSET_SLOT_A + SLOT_OFFSET_PRESENT;
        bad_present[absent_base] = 2;
        fix_crc(&mut bad_present);
        assert!(UpgradeState::decode(&bad_present).is_err());

        let initial_encoded = new_state().encode();
        let mut absent_dirty = initial_encoded.clone();
        absent_dirty[RECORD_OFFSET_SLOT_B + SLOT_LEN - 1] = 1;
        fix_crc(&mut absent_dirty);
        assert!(UpgradeState::decode(&absent_dirty).is_err());

        let mut bad_tag = encoded.clone();
        bad_tag[RECORD_OFFSET_SLOT_B + SLOT_OFFSET_BOOT_STATE] = 3;
        fix_crc(&mut bad_tag);
        assert!(UpgradeState::decode(&bad_tag).is_err());

        let mut bad_reserved = encoded.clone();
        bad_reserved[RECORD_OFFSET_SLOT_B + SLOT_OFFSET_RESERVED] = 1;
        fix_crc(&mut bad_reserved);
        assert!(UpgradeState::decode(&bad_reserved).is_err());

        let mut over_budget = encoded.clone();
        put_u32(
            &mut over_budget,
            RECORD_OFFSET_SLOT_B + SLOT_OFFSET_REMAINING_BOOTS,
            TRIAL_BOOT_BUDGET + 1,
        );
        fix_crc(&mut over_budget);
        assert!(UpgradeState::decode(&over_budget).is_err());

        let mut healthy_trial = encoded.clone();
        healthy_trial[RECORD_OFFSET_SLOT_A + SLOT_OFFSET_BOOT_STATE] = STATE_HEALTHY;
        put_u32(
            &mut healthy_trial,
            RECORD_OFFSET_SLOT_A + SLOT_OFFSET_REMAINING_BOOTS,
            1,
        );
        fix_crc(&mut healthy_trial);
        assert!(UpgradeState::decode(&healthy_trial).is_err());

        let mut zero_kernel = encoded.clone();
        for byte in zero_kernel[RECORD_OFFSET_SLOT_B + SLOT_OFFSET_KERNEL_HASH
            ..RECORD_OFFSET_SLOT_B + SLOT_OFFSET_LOADER_HASH]
            .iter_mut()
        {
            *byte = 0;
        }
        fix_crc(&mut zero_kernel);
        assert!(UpgradeState::decode(&zero_kernel).is_err());

        let mut zero_loader = encoded.clone();
        for byte in zero_loader
            [RECORD_OFFSET_SLOT_B + SLOT_OFFSET_LOADER_HASH..RECORD_OFFSET_SLOT_B + SLOT_LEN]
            .iter_mut()
        {
            *byte = 0;
        }
        fix_crc(&mut zero_loader);
        assert!(UpgradeState::decode(&zero_loader).is_err());

        let mut zero_generation = encoded.clone();
        put_u64(
            &mut zero_generation,
            RECORD_OFFSET_SLOT_B + SLOT_OFFSET_GENERATION,
            0,
        );
        fix_crc(&mut zero_generation);
        assert!(UpgradeState::decode(&zero_generation).is_err());

        let mut active_absent = initial_encoded.clone();
        active_absent[RECORD_OFFSET_ACTIVE_SLOT] = 1;
        active_absent[RECORD_OFFSET_PENDING_SLOT] = PENDING_NONE;
        fix_crc(&mut active_absent);
        assert!(UpgradeState::decode(&active_absent).is_err());

        // A record with no pending slot cannot carry an inactive live trial.
        let mut no_pending = encoded.clone();
        no_pending[RECORD_OFFSET_PENDING_SLOT] = PENDING_NONE;
        fix_crc(&mut no_pending);
        assert!(UpgradeState::decode(&no_pending).is_err());

        let mut huge = alloc::vec![0u8; RECORD_LEN + 1];
        assert!(UpgradeState::decode(&huge).is_err());
        huge.clear();
        assert!(UpgradeState::decode(&huge).is_err());

        // Known CRC-32 vector.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn rejects_downgrade_and_invalid_updates() {
        let mut state = new_state();
        let zero_hash = SlotHashes {
            kernel: [0u8; HASH_LEN],
            loader: hashes(1).loader,
        };
        assert_eq!(
            state.stage_update(2, zero_hash, 20),
            Err(UpgradeError::InvalidHash)
        );
        let zero_loader = SlotHashes {
            kernel: hashes(1).kernel,
            loader: [0u8; HASH_LEN],
        };
        assert_eq!(
            state.stage_update(2, zero_loader, 20),
            Err(UpgradeError::InvalidHash)
        );
        assert_eq!(
            state.stage_update(1, hashes(2), 20),
            Err(UpgradeError::VersionNotNewer)
        );
        assert_eq!(
            state.stage_update(0, hashes(2), 20),
            Err(UpgradeError::VersionNotNewer)
        );
        // Targeting the active slot is rejected.
        assert_eq!(
            state.stage_update_into(SlotId::A, 2, hashes(2), 20),
            Err(UpgradeError::ActiveSlotTargeted)
        );
        // A second staged update is rejected.
        assert_eq!(state.stage_update(2, hashes(2), 20), Ok(SlotId::B));
        assert_eq!(
            state.stage_update(3, hashes(3), 21),
            Err(UpgradeError::UpdatePending)
        );

        // Trial in progress blocks staging into the rollback slot.
        let _ = expect_selection(state.begin_boot());
        assert_eq!(
            state.stage_update(3, hashes(3), 22),
            Err(UpgradeError::TrialInProgress)
        );

        // Confirmed floor rejects same and lower versions.
        let mut confirmed = new_state();
        let _ = expect_slot(confirmed.stage_update(2, hashes(2), 20));
        let _ = expect_selection(confirmed.begin_boot());
        let _ = expect_boot_result(confirmed.record_boot_result(true));
        assert_eq!(confirmed.mark_good(30), Ok(()));
        assert_eq!(confirmed.min_version(), 2);
        assert_eq!(
            confirmed.stage_update(2, hashes(3), 40),
            Err(UpgradeError::VersionNotNewer)
        );
        assert_eq!(
            confirmed.stage_update(1, hashes(3), 40),
            Err(UpgradeError::VersionNotNewer)
        );
        assert_eq!(confirmed.stage_update(3, hashes(3), 40), Ok(SlotId::A));

        // A failed trial cannot be retried at the same or lower version.
        let mut rolled = staged_state();
        for attempt in 0..TRIAL_BOOT_BUDGET {
            let _ = expect_selection(rolled.begin_boot());
            let outcome = expect_boot_result(rolled.record_boot_result(false));
            assert_eq!(outcome.rolled_back, attempt + 1 == TRIAL_BOOT_BUDGET);
        }
        assert_eq!(rolled.active_slot(), SlotId::A);
        assert_eq!(
            rolled.stage_update(2, hashes(4), 50),
            Err(UpgradeError::VersionNotNewer)
        );
        assert_eq!(
            rolled.stage_update(1, hashes(4), 50),
            Err(UpgradeError::VersionNotNewer)
        );
        assert_eq!(rolled.stage_update(3, hashes(4), 51), Ok(SlotId::B));

        // Initial zero hashes are rejected.
        assert_eq!(
            UpgradeState::new(
                1,
                SlotHashes {
                    kernel: [0u8; HASH_LEN],
                    loader: [0u8; HASH_LEN],
                },
                0
            ),
            Err(UpgradeError::InvalidHash)
        );

        // Confirmation timestamp cannot precede slot creation.
        let mut clock = staged_state();
        let _ = expect_selection(clock.begin_boot());
        let _ = expect_boot_result(clock.record_boot_result(true));
        assert_eq!(clock.mark_good(19), Err(UpgradeError::ClockRegression));
        assert_eq!(clock.mark_good(20), Ok(()));
    }

    #[test]
    fn recovery_mode_blocks_and_resumes() {
        let mut state = staged_state();
        assert!(!state.in_recovery());
        assert_eq!(state.exit_recovery(), Err(UpgradeError::NotInRecovery));
        assert_eq!(
            state.enter_recovery(RecoveryReason::VerificationFailed),
            Ok(())
        );
        assert!(state.in_recovery());
        assert_eq!(
            state.recovery_reason(),
            Some(RecoveryReason::VerificationFailed)
        );
        assert_eq!(
            state.stage_update(3, hashes(3), 30),
            Err(UpgradeError::RecoveryActive)
        );
        assert_eq!(state.begin_boot(), Err(UpgradeError::RecoveryActive));
        assert_eq!(
            state.record_boot_result(true),
            Err(UpgradeError::RecoveryActive)
        );
        assert_eq!(state.mark_good(30), Err(UpgradeError::RecoveryActive));

        let encoded = state.encode();
        let mut decoded = expect_decode(&encoded);
        assert!(decoded.in_recovery());
        assert_eq!(
            decoded.recovery_reason(),
            Some(RecoveryReason::VerificationFailed)
        );
        assert_eq!(decoded.pending_slot(), Some(SlotId::B));

        assert_eq!(decoded.exit_recovery(), Ok(()));
        assert!(!decoded.in_recovery());
        assert_eq!(decoded.recovery_reason(), None);
        let selection = expect_selection(decoded.begin_boot());
        assert_eq!(selection.slot, SlotId::B);
        assert!(selection.trial);
        assert_eq!(decoded.boot_attempts(), 1);
        let encoded_after = decoded.encode();
        let mut round = expect_decode(&encoded_after);
        assert_eq!(round.exit_recovery(), Err(UpgradeError::NotInRecovery));
        assert_eq!(round.enter_recovery(RecoveryReason::Manual), Ok(()));
        assert_eq!(round.recovery_reason(), Some(RecoveryReason::Manual));
        round = expect_decode(&round.encode());
        assert_eq!(round.recovery_reason(), Some(RecoveryReason::Manual));
        assert_eq!(round.exit_recovery(), Ok(()));
    }

    #[test]
    fn record_format_offsets_and_crc() {
        let mut state = new_state();
        let _ = expect_slot(state.stage_update(2, hashes(2), 20));
        let selection = expect_selection(state.begin_boot());
        assert_eq!(selection.slot, SlotId::B);
        let _ = expect_boot_result(state.record_boot_result(true));
        let bytes = state.encode();

        assert_eq!(bytes.len(), RECORD_LEN);
        assert_eq!(bytes.get(..8).unwrap_or(&[]), &RECORD_MAGIC[..]);
        assert_eq!(bytes[RECORD_OFFSET_ACTIVE_SLOT], 1);
        assert_eq!(bytes[RECORD_OFFSET_PENDING_SLOT], PENDING_NONE);
        assert_eq!(bytes[RECORD_OFFSET_RECOVERY_FLAG], 0);
        assert_eq!(bytes[RECORD_OFFSET_RECOVERY_REASON], 0);
        assert_eq!(bytes[RECORD_OFFSET_LAST_BOOT_SUCCESS], 1);
        assert_eq!(
            u64::from_le_bytes(match bytes.get(16..24) {
                Some(slice) => {
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(slice);
                    buf
                }
                None => [0u8; 8],
            }),
            1
        );
        assert_eq!(
            u32::from_le_bytes(match bytes.get(24..28) {
                Some(slice) => {
                    let mut buf = [0u8; 4];
                    buf.copy_from_slice(slice);
                    buf
                }
                None => [0u8; 4],
            }),
            1
        );
        assert_eq!(bytes[RECORD_OFFSET_SLOT_B + SLOT_OFFSET_PRESENT], 1);
        assert_eq!(
            bytes[RECORD_OFFSET_SLOT_B + SLOT_OFFSET_BOOT_STATE],
            STATE_TRIAL
        );
        assert_eq!(
            u32::from_le_bytes(
                match bytes.get(RECORD_OFFSET_SLOT_B + 4..RECORD_OFFSET_SLOT_B + 8) {
                    Some(slice) => {
                        let mut buf = [0u8; 4];
                        buf.copy_from_slice(slice);
                        buf
                    }
                    None => [0u8; 4],
                }
            ),
            TRIAL_BOOT_BUDGET - 1
        );
        assert_eq!(
            u64::from_le_bytes(
                match bytes.get(RECORD_OFFSET_SLOT_B + 8..RECORD_OFFSET_SLOT_B + 16) {
                    Some(slice) => {
                        let mut buf = [0u8; 8];
                        buf.copy_from_slice(slice);
                        buf
                    }
                    None => [0u8; 8],
                }
            ),
            2
        );
        assert_eq!(
            match bytes.get(
                RECORD_OFFSET_SLOT_B + SLOT_OFFSET_KERNEL_HASH
                    ..RECORD_OFFSET_SLOT_B + SLOT_OFFSET_KERNEL_HASH + HASH_LEN
            ) {
                Some(slice) => slice,
                None => &[],
            },
            &hashes(2).kernel[..]
        );
        let stored_crc = match bytes.get(RECORD_OFFSET_CRC32..RECORD_LEN) {
            Some(slice) => {
                let mut buf = [0u8; 4];
                buf.copy_from_slice(slice);
                u32::from_le_bytes(buf)
            }
            None => 0,
        };
        assert_eq!(
            stored_crc,
            crc32(match bytes.get(..RECORD_PAYLOAD_LEN) {
                Some(slice) => slice,
                None => &[],
            })
        );
    }

    #[test]
    fn rejects_shortened_pending_trial_budget() {
        let state = staged_state();
        let encoded = state.encode();
        assert_eq!(expect_decode(&encoded), state);

        for budget in [0u32, 1, TRIAL_BOOT_BUDGET - 1] {
            let mut shortened = encoded.clone();
            put_u32(
                &mut shortened,
                RECORD_OFFSET_SLOT_B + SLOT_OFFSET_REMAINING_BOOTS,
                budget,
            );
            fix_crc(&mut shortened);
            assert!(
                UpgradeState::decode(&shortened).is_err(),
                "pending trial budget {budget} accepted"
            );
        }
        // The untouched full-budget record still decodes.
        assert_eq!(expect_decode(&encoded), state);
    }

    #[test]
    fn rejects_inconsistent_trial_fallback_version() {
        let mut state = staged_state();
        let selection = expect_selection(state.begin_boot());
        assert_eq!(selection.slot, SlotId::B);
        assert_eq!(selection.remaining_boots, TRIAL_BOOT_BUDGET - 1);
        let encoded = state.encode();
        assert_eq!(expect_decode(&encoded), state);

        // Fallback version (1) below the anti-downgrade floor (2).
        let mut below_floor = encoded.clone();
        put_u64(&mut below_floor, RECORD_OFFSET_MIN_VERSION, 2);
        fix_crc(&mut below_floor);
        assert!(UpgradeState::decode(&below_floor).is_err());

        // Fallback version (3) above the trial active version (2).
        let mut above_active = encoded.clone();
        put_u64(
            &mut above_active,
            RECORD_OFFSET_SLOT_A + SLOT_OFFSET_VERSION,
            3,
        );
        fix_crc(&mut above_active);
        assert!(UpgradeState::decode(&above_active).is_err());

        // A non-healthy fallback is still rejected.
        let mut unhealthy_fallback = encoded.clone();
        unhealthy_fallback[RECORD_OFFSET_SLOT_A + SLOT_OFFSET_BOOT_STATE] = STATE_TRIAL;
        fix_crc(&mut unhealthy_fallback);
        assert!(UpgradeState::decode(&unhealthy_fallback).is_err());

        // The untouched record still decodes.
        assert_eq!(expect_decode(&encoded), state);
    }

    #[test]
    fn boot_counter_overflow_is_rejected_without_mutation() {
        let mut state = new_state();
        let mut bytes = state.encode();
        put_u32(&mut bytes, RECORD_OFFSET_BOOT_ATTEMPTS, u32::MAX);
        fix_crc(&mut bytes);
        state = expect_decode(&bytes);
        let before = state.clone();
        assert_eq!(state.begin_boot(), Err(UpgradeError::BootCounterOverflow));
        assert_eq!(state, before);
    }
}
