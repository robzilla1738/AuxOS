//! Encrypted workspace filesystem wrapper for the AuxOS VM desktop.
//!
//! `VaultFs` sits between the desktop's workspace code and AuxFS. Every user
//! file is stored as a name-bound `vm_vault::seal_file` envelope and opened
//! only through `vm_vault::open_file`, so bytes on the block device (or in the
//! ISO memory backend) are never plaintext. The single reserved metadata file
//! `auth` lives in the underlying raw storage outside the vault; `VaultFs`
//! hides it from listings and rejects user reads/writes/deletes for it so the
//! workspace cannot overwrite the login record.
//!
//! The nonce seed for each sealed write is drawn fresh from the kernel RNG
//! (`std::auxos_sys::random_u64`). If the kernel RNG is unavailable, writes
//! fail closed with `Err("entropy_unavailable")` instead of deriving a seed
//! from a clock or counter; no envelope is created from fallback material.
//! Combined with the plaintext digest and file name already bound by
//! `vm_vault`, each write uses a fresh envelope nonce (a repeated seed is
//! explicitly perturbed so consecutive writes never reuse the previous seed).
//!
//! The module is `no_std` + `alloc`, contains no `unsafe`, and never panics on
//! user input.

use alloc::string::String;
use alloc::vec::Vec;

use crate::auxfs::{AuxFs, FileInfo};
use crate::vm_crypto::{zeroize, Key32};
use crate::vm_vault::{open_file, seal_file, validate_name, VaultError};

/// Reserved raw storage name of the unencrypted authentication record.
pub(crate) const AUTH_FILE: &str = "auth";

const MAX_RAW_FILE_SIZE: usize = 8 * 1024 * 1024;
const MAX_MEMORY_FILES: usize = 64;
const MAX_RAW_NAME_LEN: usize = 31;

/// Backing store: the AuxFS block device, or the ISO in-memory fallback.
enum VaultBackend {
    Disk(AuxFs),
    Memory(Vec<(String, Vec<u8>)>),
}

impl VaultBackend {
    fn list_files(&self) -> Vec<FileInfo> {
        match self {
            Self::Disk(fs) => fs.list_files(),
            Self::Memory(files) => {
                let ticks = std::auxos_sys::clock_ticks();
                let mut entries: Vec<FileInfo> = files
                    .iter()
                    .map(|(name, data)| FileInfo {
                        name: name.clone(),
                        size: u32::try_from(data.len()).unwrap_or(u32::MAX),
                        updated_ticks: ticks,
                    })
                    .collect();
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                entries
            }
        }
    }

    fn read_raw(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        match self {
            Self::Disk(fs) => fs.read_file(name),
            Self::Memory(files) => files
                .iter()
                .find(|(file_name, _)| file_name == name)
                .map(|(_, data)| data.clone())
                .ok_or("not_found"),
        }
    }

    fn write_raw(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        if !valid_raw_name(name) {
            return Err("invalid_name");
        }
        if data.len() > MAX_RAW_FILE_SIZE {
            return Err("file_too_large");
        }
        match self {
            Self::Disk(fs) => fs.write_file(name, data),
            Self::Memory(files) => {
                if let Some((_, existing)) =
                    files.iter_mut().find(|(file_name, _)| file_name == name)
                {
                    *existing = data.to_vec();
                    return Ok(());
                }
                if files.len() >= MAX_MEMORY_FILES {
                    return Err("too_many_files");
                }
                files.push((String::from(name), data.to_vec()));
                Ok(())
            }
        }
    }

    #[allow(dead_code)]
    fn delete_raw(&mut self, name: &str) -> Result<(), &'static str> {
        match self {
            Self::Disk(fs) => fs.delete_file(name),
            Self::Memory(files) => {
                let index = files
                    .iter()
                    .position(|(file_name, _)| file_name == name)
                    .ok_or("not_found")?;
                files.remove(index);
                Ok(())
            }
        }
    }

    #[allow(dead_code)]
    fn format(&mut self) -> Result<(), &'static str> {
        match self {
            Self::Disk(fs) => fs.format(),
            Self::Memory(files) => {
                files.clear();
                Ok(())
            }
        }
    }
}

fn valid_raw_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_RAW_NAME_LEN
        && bytes
            .iter()
            .all(|&byte| (0x20..=0x7E).contains(&byte) && byte != b'/')
}

/// Mix a 64-bit value so a repeated kernel seed draw never reuses the last seed.
fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

/// Encrypted workspace filesystem backed by AuxFS or the in-memory fallback.
pub(crate) struct VaultFs {
    backend: VaultBackend,
    key: Key32,
    last_seed: Option<u64>,
}

impl VaultFs {
    /// Wrap an opened AuxFS volume with the unlocked data key.
    pub(crate) fn open(fs: AuxFs, key: Key32) -> Self {
        Self {
            backend: VaultBackend::Disk(fs),
            key,
            last_seed: None,
        }
    }

    /// Wrap an in-memory file store (ISO/no-disk bootstrap) with `key`.
    pub(crate) fn open_memory(files: Vec<(String, Vec<u8>)>, key: Key32) -> Self {
        Self {
            backend: VaultBackend::Memory(files),
            key,
            last_seed: None,
        }
    }

    /// Draw a fresh nonce seed for one sealed write.
    ///
    /// The only source is the kernel RNG; failure propagates as
    /// `Err("entropy_unavailable")` so sealed writes fail closed. Within a
    /// vault instance the same seed is never reused for consecutive writes.
    fn next_nonce_seed(&mut self) -> Result<u64, &'static str> {
        let candidate = std::auxos_sys::random_u64().map_err(|_| "entropy_unavailable")?;
        let mut seed = candidate;
        if Some(seed) == self.last_seed {
            seed = mix64(seed ^ 0x9E37_79B9_7F4A_7C15);
            if Some(seed) == self.last_seed {
                seed = seed.wrapping_add(1);
            }
        }
        self.last_seed = Some(seed);
        Ok(seed)
    }

    /// Whether the backing store survives a reboot (raw disk vs ISO memory).
    pub(crate) fn is_persistent(&self) -> bool {
        matches!(self.backend, VaultBackend::Disk(_))
    }

    /// Stable storage label used by desktop markers and UI.
    pub(crate) fn storage_label(&self) -> &'static str {
        if self.is_persistent() {
            "persistent"
        } else {
            "memory"
        }
    }

    /// Reserved metadata names never appear as user workspace files.
    pub(crate) fn is_reserved(name: &str) -> bool {
        name == AUTH_FILE
    }

    /// List visible workspace files sorted by name. Sizes are stored envelope
    /// sizes; contents are not decrypted during listing.
    pub(crate) fn list_files(&self) -> Vec<FileInfo> {
        self.backend
            .list_files()
            .into_iter()
            .filter(|info| !Self::is_reserved(&info.name))
            .collect()
    }

    /// Read and authenticate a workspace file, returning plaintext bytes.
    ///
    /// Corrupt, truncated, swapped, or otherwise unauthenticated envelopes
    /// return `Err("corrupt_file")` and never yield plaintext.
    pub(crate) fn read_file(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        if Self::is_reserved(name) {
            return Err("reserved_name");
        }
        if !validate_name(name) {
            return Err("invalid_name");
        }
        let envelope = self.backend.read_raw(name)?;
        open_file(&self.key, name, &envelope).map_err(map_open_error)
    }

    /// Convenience UTF-8 view of a workspace file for text consumers.
    pub(crate) fn read_string(&self, name: &str) -> Result<String, &'static str> {
        self.read_file(name)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Seal and store a workspace file under its name-bound envelope.
    pub(crate) fn write_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        if Self::is_reserved(name) {
            return Err("reserved_name");
        }
        if !validate_name(name) {
            return Err("invalid_name");
        }
        let nonce_seed = self.next_nonce_seed()?;
        let envelope = seal_file(&self.key, name, data, nonce_seed).map_err(map_seal_error)?;
        self.backend.write_raw(name, &envelope)
    }

    /// Delete a workspace file and reclaim its extents.
    #[allow(dead_code)]
    pub(crate) fn delete_file(&mut self, name: &str) -> Result<(), &'static str> {
        if Self::is_reserved(name) {
            return Err("reserved_name");
        }
        if !validate_name(name) {
            return Err("invalid_name");
        }
        self.backend.delete_raw(name)
    }

    /// Reformat the backing store (also discards the raw `auth` record).
    #[allow(dead_code)]
    pub(crate) fn format(&mut self) -> Result<(), &'static str> {
        self.backend.format()
    }
}

impl Drop for VaultFs {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

fn map_seal_error(error: VaultError) -> &'static str {
    match error {
        VaultError::InvalidName => "invalid_name",
        VaultError::PlaintextTooLarge => "file_too_large",
        VaultError::EntropyUnavailable => "entropy_unavailable",
        _ => "encrypt_failed",
    }
}

fn map_open_error(error: VaultError) -> &'static str {
    match error {
        VaultError::InvalidName => "invalid_name",
        VaultError::InvalidLength
        | VaultError::InvalidMagic
        | VaultError::InvalidVersion
        | VaultError::EnvelopeTooLarge
        | VaultError::AuthenticationFailed => "corrupt_file",
        _ => "decrypt_failed",
    }
}
