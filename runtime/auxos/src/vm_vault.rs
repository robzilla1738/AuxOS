//! Deterministic encrypted-storage and authentication records for the VM desktop.
//!
//! The module is `no_std` + `alloc`, builds exclusively on [`crate::vm_crypto`],
//! uses no `unsafe`, and contains no panicking operations. All randomness comes
//! from a caller-supplied entropy callback so the kernel virtio-rng or a
//! deterministic test source can be injected.
//!
//! # Authentication record (`auth` file)
//!
//! Persisted as a fixed 101-byte binary record:
//!
//! | Offset | Bytes | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic `AUXAUTH1` |
//! | 8 | 1 | version (`1`) |
//! | 9 | 16 | PBKDF2 salt |
//! | 25 | 4 | PBKDF2 iteration count, `u32` little-endian |
//! | 29 | 24 | XChaCha20-Poly1305 nonce wrapping the data key |
//! | 53 | 32 | wrapped data key (ciphertext) |
//! | 85 | 16 | Poly1305 tag |
//!
//! The key-encryption key is `PBKDF2-HMAC-SHA256(passphrase, salt, iterations)`
//! and the associated data binds the magic, version, salt, and iteration count.
//! Because the seal authenticates the whole header, no separate CRC is needed:
//! any tampering with salt, iteration count, nonce, ciphertext, or tag makes
//! [`AuthRecord::unlock`] fail with [`VaultError::BadPassphrase`].
//!
//! [`AuthRecord::create`] consumes entropy in this fixed order: 16 bytes of
//! salt, 24 bytes of wrapping nonce, then 32 bytes of data-key material.
//!
//! # Offline-attacker and brute-force boundary
//!
//! The persisted iteration count is untrusted input. [`AuthRecord::decode`]
//! and [`AuthRecord::unlock`] reject any value outside
//! [`MIN_PBKDF2_ITERATIONS`]..=[`MAX_PBKDF2_ITERATIONS`] before PBKDF2 runs,
//! so a tampered record cannot force unbounded CPU work. Because the iteration
//! count is bound into the authenticated associated data, changing it within
//! the accepted range also fails authentication.
//!
//! This work factor only raises the cost of each offline guess against a
//! stolen `auth` record. PBKDF2-HMAC-SHA256 is not memory-hard, so a weak
//! passphrase remains vulnerable to an attacker with the record and dedicated
//! hardware; passphrase strength and keeping the record private are the real
//! security boundary. [`DEFAULT_ITERATIONS`] targets responsive unlock latency
//! under VM emulation while staying well above the historical default.
//!
//! # File encryption envelope
//!
//! Encrypted AuxFS file contents use a 49-byte header followed by the
//! ciphertext:
//!
//! | Offset | Bytes | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic `AUXENC1\0` |
//! | 8 | 1 | version (`1`) |
//! | 9 | 24 | XChaCha20-Poly1305 nonce |
//! | 33 | 16 | Poly1305 tag |
//! | 49 | n | ciphertext (same length as plaintext) |
//!
//! The nonce is the first 24 bytes of
//!
//! `SHA256(key || "auxos-envelope-nonce-v1" || name || nonce_seed LE || SHA256(plaintext))`
//!
//! and the associated data is `"AUXENC1" || version || name`. Binding the file
//! name into both the nonce and the associated data means renaming or swapping
//! two envelopes fails authentication.

use alloc::vec;
use alloc::vec::Vec;

use crate::vm_crypto::{
    pbkdf2_hmac_sha256, random_key16, random_key32, random_nonce24, sha256,
    xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt, zeroize, CryptoError, Key32, Nonce24,
    Sha256, Tag16,
};

/// Magic prefix of the persisted authentication record.
pub(crate) const AUTH_MAGIC: &[u8; 8] = b"AUXAUTH1";
/// Current authentication record format version.
pub(crate) const AUTH_VERSION: u8 = 1;
/// Exact serialized size of an [`AuthRecord`] in bytes.
pub(crate) const AUTH_RECORD_SIZE: usize = 101;
/// Smallest accepted PBKDF2 iteration count.
pub(crate) const MIN_PBKDF2_ITERATIONS: u32 = 10_000;
/// Largest accepted PBKDF2 iteration count; bounds CPU work from tampered records.
pub(crate) const MAX_PBKDF2_ITERATIONS: u32 = 250_000;
/// Default PBKDF2 iteration count: 120,000 balances unlock latency on
/// emulated VM hardware against offline passphrase guessing.
pub(crate) const DEFAULT_ITERATIONS: u32 = 120_000;

const SALT_LEN: usize = 16;
const AUTH_OFF_VERSION: usize = 8;
const AUTH_OFF_SALT: usize = 9;
const AUTH_OFF_ITERATIONS: usize = 25;
const AUTH_OFF_NONCE: usize = 29;
const AUTH_OFF_WRAPPED: usize = 53;
const AUTH_OFF_TAG: usize = 85;
const AUTH_AAD_LEN: usize = 8 + 1 + SALT_LEN + 4;

/// Magic prefix of an encrypted file envelope.
pub(crate) const FILE_MAGIC: &[u8; 8] = b"AUXENC1\0";
/// Current file envelope format version.
pub(crate) const FILE_VERSION: u8 = 1;
/// Size of the envelope header (magic + version + nonce + tag).
pub(crate) const ENVELOPE_HEADER_LEN: usize = 49;
/// Largest plaintext accepted by [`seal_file`] and [`open_file`] (1 MiB).
pub(crate) const MAX_FILE_PLAINTEXT: usize = 1_048_576;
/// Largest envelope accepted by [`open_file`].
pub(crate) const MAX_ENVELOPE_BYTES: usize = ENVELOPE_HEADER_LEN + MAX_FILE_PLAINTEXT;
/// Maximum length of an AuxFS file name in ASCII bytes.
pub(crate) const MAX_NAME_BYTES: usize = 31;

const FILE_OFF_VERSION: usize = 8;
const FILE_OFF_NONCE: usize = 9;
const FILE_OFF_TAG: usize = 33;
const FILE_AAD_DOMAIN: &[u8] = b"AUXENC1";
const FILE_AAD_MAX: usize = FILE_AAD_DOMAIN.len() + 1 + MAX_NAME_BYTES;
const NONCE_DOMAIN: &[u8] = b"auxos-envelope-nonce-v1";

/// Failure modes for vault records and file envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultError {
    /// Input length does not match the fixed record or minimum envelope size.
    InvalidLength,
    /// Magic bytes do not match the expected format.
    InvalidMagic,
    /// Format version is not supported.
    InvalidVersion,
    /// PBKDF2 iteration count is outside the accepted bounds.
    InvalidIterations,
    /// File name is not a valid AuxFS name (ASCII printable, 1..=31, no `/`).
    InvalidName,
    /// Plaintext exceeds [`MAX_FILE_PLAINTEXT`].
    PlaintextTooLarge,
    /// Envelope exceeds [`MAX_ENVELOPE_BYTES`].
    EnvelopeTooLarge,
    /// The passphrase did not unwrap the stored data key.
    BadPassphrase,
    /// Ciphertext, tag, associated data, or key did not authenticate.
    AuthenticationFailed,
    /// The caller-supplied entropy source failed.
    EntropyUnavailable,
    /// A bounded cryptographic primitive rejected an otherwise valid input.
    CryptoFailure,
}

/// Persisted passphrase wrapper around a random data key.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AuthRecord {
    salt: [u8; SALT_LEN],
    iterations: u32,
    nonce: Nonce24,
    wrapped_key: [u8; 32],
    tag: Tag16,
}

impl core::fmt::Debug for AuthRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthRecord")
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

impl Drop for AuthRecord {
    fn drop(&mut self) {
        zeroize(&mut self.salt);
        zeroize(&mut self.nonce);
        zeroize(&mut self.wrapped_key);
        zeroize(&mut self.tag);
    }
}

impl AuthRecord {
    /// Create a fresh record and data key using caller-supplied entropy.
    ///
    /// Entropy is requested as 16 bytes of salt, 24 bytes of wrapping nonce,
    /// and 32 bytes of data-key material. The returned data key is the only
    /// copy in plaintext; the record stores it wrapped under `passphrase`.
    pub(crate) fn create(
        passphrase: &str,
        iterations: u32,
        entropy: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<(AuthRecord, Key32), VaultError> {
        if !iterations_allowed(iterations) {
            return Err(VaultError::InvalidIterations);
        }

        let salt = random_key16(&mut *entropy).map_err(|_| VaultError::EntropyUnavailable)?;
        let nonce = random_nonce24(&mut *entropy).map_err(|_| VaultError::EntropyUnavailable)?;
        let aad = auth_aad(&salt, iterations)?;
        let kek = derive_wrap_key(passphrase, &salt, iterations)?;

        let mut data_key =
            random_key32(&mut *entropy).map_err(|_| VaultError::EntropyUnavailable)?;
        let mut wrapped_key = [0u8; 32];
        let mut tag = [0u8; 16];
        let result =
            xchacha20_poly1305_encrypt(&kek.0, &nonce, &aad, &data_key, &mut wrapped_key, &mut tag);
        if let Err(error) = result {
            zeroize(&mut data_key);
            zeroize(&mut wrapped_key);
            return Err(map_crypto_failure(error));
        }

        let record = AuthRecord {
            salt,
            iterations,
            nonce,
            wrapped_key,
            tag,
        };
        Ok((record, data_key))
    }

    /// Serialize the record as its fixed 101-byte `auth` representation.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AUTH_RECORD_SIZE);
        out.extend_from_slice(AUTH_MAGIC);
        out.push(AUTH_VERSION);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.iterations.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped_key);
        out.extend_from_slice(&self.tag);
        out
    }

    /// Decode and strictly validate a persisted record.
    pub(crate) fn decode(bytes: &[u8]) -> Result<AuthRecord, VaultError> {
        if bytes.len() != AUTH_RECORD_SIZE {
            return Err(VaultError::InvalidLength);
        }
        let magic = bytes
            .get(..AUTH_MAGIC.len())
            .ok_or(VaultError::InvalidLength)?;
        if magic != AUTH_MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let version = *bytes
            .get(AUTH_OFF_VERSION)
            .ok_or(VaultError::InvalidLength)?;
        if version != AUTH_VERSION {
            return Err(VaultError::InvalidVersion);
        }
        let salt = take_bytes::<SALT_LEN>(bytes, AUTH_OFF_SALT)?;
        let iterations = u32::from_le_bytes(take_bytes::<4>(bytes, AUTH_OFF_ITERATIONS)?);
        if !iterations_allowed(iterations) {
            return Err(VaultError::InvalidIterations);
        }
        let nonce = take_bytes::<24>(bytes, AUTH_OFF_NONCE)?;
        let wrapped_key = take_bytes::<32>(bytes, AUTH_OFF_WRAPPED)?;
        let tag = take_bytes::<16>(bytes, AUTH_OFF_TAG)?;
        Ok(AuthRecord {
            salt,
            iterations,
            nonce,
            wrapped_key,
            tag,
        })
    }

    /// Derive the key-encryption key from `passphrase` and unwrap the data key.
    ///
    /// Any authentication failure is reported as [`VaultError::BadPassphrase`]
    /// after a constant-time tag check, without exposing partial key material.
    pub(crate) fn unlock(&self, passphrase: &str) -> Result<Key32, VaultError> {
        let kek = derive_wrap_key(passphrase, &self.salt, self.iterations)?;
        let aad = auth_aad(&self.salt, self.iterations)?;
        let mut data_key = [0u8; 32];
        let result = xchacha20_poly1305_decrypt(
            &kek.0,
            &self.nonce,
            &aad,
            &self.wrapped_key,
            &self.tag,
            &mut data_key,
        );
        match result {
            Ok(()) => Ok(data_key),
            Err(CryptoError::AuthenticationFailed) => {
                zeroize(&mut data_key);
                Err(VaultError::BadPassphrase)
            }
            Err(error) => {
                zeroize(&mut data_key);
                Err(map_crypto_failure(error))
            }
        }
    }
}

/// Guard that zeroizes a derived key-encryption key when it leaves scope.
struct Secret32(Key32);

impl Drop for Secret32 {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

fn iterations_allowed(iterations: u32) -> bool {
    (MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations)
}

fn derive_wrap_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Secret32, VaultError> {
    if !iterations_allowed(iterations) {
        return Err(VaultError::InvalidIterations);
    }
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations)
        .map(Secret32)
        .map_err(|_| VaultError::InvalidIterations)
}

fn auth_aad(salt: &[u8; SALT_LEN], iterations: u32) -> Result<[u8; AUTH_AAD_LEN], VaultError> {
    let mut aad = [0u8; AUTH_AAD_LEN];
    put_bytes(&mut aad, 0, AUTH_MAGIC)?;
    put_bytes(&mut aad, AUTH_MAGIC.len(), &[AUTH_VERSION])?;
    put_bytes(&mut aad, AUTH_MAGIC.len() + 1, salt)?;
    put_bytes(
        &mut aad,
        AUTH_MAGIC.len() + 1 + SALT_LEN,
        &iterations.to_le_bytes(),
    )?;
    Ok(aad)
}

fn map_crypto_failure(error: CryptoError) -> VaultError {
    match error {
        CryptoError::AuthenticationFailed => VaultError::AuthenticationFailed,
        _ => VaultError::CryptoFailure,
    }
}

/// Returns `true` when `name` obeys the AuxFS name rules used in AAD: 1 to 31
/// printable ASCII bytes, with no `'/'` and no control characters.
pub(crate) fn validate_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_BYTES
        && bytes
            .iter()
            .all(|&byte| (0x20..=0x7E).contains(&byte) && byte != b'/')
}

/// Envelope length for a plaintext of `plaintext_len` bytes.
pub(crate) const fn encrypted_len(plaintext_len: usize) -> usize {
    plaintext_len.saturating_add(ENVELOPE_HEADER_LEN)
}

/// Encrypt `plaintext` under `key` into a name-bound file envelope.
///
/// The nonce is derived deterministically from the key, file name, seed, and
/// plaintext digest. Callers must not reuse a `nonce_seed` for different
/// plaintext under the same key and name.
pub(crate) fn seal_file(
    key: &Key32,
    name: &str,
    plaintext: &[u8],
    nonce_seed: u64,
) -> Result<Vec<u8>, VaultError> {
    if !validate_name(name) {
        return Err(VaultError::InvalidName);
    }
    if plaintext.len() > MAX_FILE_PLAINTEXT {
        return Err(VaultError::PlaintextTooLarge);
    }

    let mut envelope = vec![0u8; encrypted_len(plaintext.len())];
    put_bytes(&mut envelope, 0, FILE_MAGIC)?;
    put_bytes(&mut envelope, FILE_OFF_VERSION, &[FILE_VERSION])?;

    let mut digest = sha256(plaintext);
    let nonce = derive_nonce(key, name, nonce_seed, &digest);
    zeroize(&mut digest);
    put_bytes(&mut envelope, FILE_OFF_NONCE, &nonce)?;

    let (aad, aad_len) = file_aad(name)?;
    let aad_slice = aad.get(..aad_len).ok_or(VaultError::InvalidLength)?;
    let mut tag = [0u8; 16];
    let result = {
        let body = envelope
            .get_mut(ENVELOPE_HEADER_LEN..)
            .ok_or(VaultError::InvalidLength)?;
        xchacha20_poly1305_encrypt(key, &nonce, aad_slice, plaintext, body, &mut tag)
    };
    if let Err(error) = result {
        return Err(map_crypto_failure(error));
    }
    put_bytes(&mut envelope, FILE_OFF_TAG, &tag)?;
    Ok(envelope)
}

/// Validate and decrypt a file envelope under `key` for `name`.
///
/// Returns [`VaultError::AuthenticationFailed`] for bad tags, wrong keys, wrong
/// file names, or tampered ciphertext. The plaintext buffer is zeroized on
/// failure so no partial plaintext escapes.
pub(crate) fn open_file(key: &Key32, name: &str, envelope: &[u8]) -> Result<Vec<u8>, VaultError> {
    if !validate_name(name) {
        return Err(VaultError::InvalidName);
    }
    if envelope.len() < ENVELOPE_HEADER_LEN {
        return Err(VaultError::InvalidLength);
    }
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(VaultError::EnvelopeTooLarge);
    }

    let magic = envelope
        .get(..FILE_MAGIC.len())
        .ok_or(VaultError::InvalidLength)?;
    if magic != FILE_MAGIC {
        return Err(VaultError::InvalidMagic);
    }
    let version = *envelope
        .get(FILE_OFF_VERSION)
        .ok_or(VaultError::InvalidLength)?;
    if version != FILE_VERSION {
        return Err(VaultError::InvalidVersion);
    }
    let nonce: Nonce24 = take_bytes::<24>(envelope, FILE_OFF_NONCE)?;
    let tag: Tag16 = take_bytes::<16>(envelope, FILE_OFF_TAG)?;
    let body = envelope
        .get(ENVELOPE_HEADER_LEN..)
        .ok_or(VaultError::InvalidLength)?;

    let (aad, aad_len) = file_aad(name)?;
    let aad_slice = aad.get(..aad_len).ok_or(VaultError::InvalidLength)?;
    let mut plaintext = vec![0u8; body.len()];
    let result = xchacha20_poly1305_decrypt(key, &nonce, aad_slice, body, &tag, &mut plaintext);
    match result {
        Ok(()) => Ok(plaintext),
        Err(error) => {
            zeroize(&mut plaintext);
            Err(map_crypto_failure(error))
        }
    }
}

fn derive_nonce(key: &Key32, name: &str, nonce_seed: u64, plaintext_digest: &[u8; 32]) -> Nonce24 {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    hasher.update(name.as_bytes());
    hasher.update(&nonce_seed.to_le_bytes());
    hasher.update(plaintext_digest);
    let mut digest = hasher.finalize();
    let mut nonce = [0u8; 24];
    if let Some(head) = digest.get(..24) {
        nonce.copy_from_slice(head);
    }
    zeroize(&mut digest);
    nonce
}

fn file_aad(name: &str) -> Result<([u8; FILE_AAD_MAX], usize), VaultError> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > MAX_NAME_BYTES {
        return Err(VaultError::InvalidName);
    }
    let mut aad = [0u8; FILE_AAD_MAX];
    put_bytes(&mut aad, 0, FILE_AAD_DOMAIN)?;
    put_bytes(&mut aad, FILE_AAD_DOMAIN.len(), &[FILE_VERSION])?;
    let name_offset = FILE_AAD_DOMAIN.len() + 1;
    put_bytes(&mut aad, name_offset, name_bytes)?;
    Ok((aad, name_offset + name_bytes.len()))
}

fn put_bytes(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), VaultError> {
    let end = offset
        .checked_add(src.len())
        .ok_or(VaultError::InvalidLength)?;
    let slot = dst.get_mut(offset..end).ok_or(VaultError::InvalidLength)?;
    slot.copy_from_slice(src);
    Ok(())
}

fn take_bytes<const N: usize>(src: &[u8], offset: usize) -> Result<[u8; N], VaultError> {
    let end = offset.checked_add(N).ok_or(VaultError::InvalidLength)?;
    let slice = src.get(offset..end).ok_or(VaultError::InvalidLength)?;
    slice.try_into().map_err(|_| VaultError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_PASS: &str = "correct horse battery staple";

    macro_rules! must_ok {
        ($result:expr) => {{
            let result = $result;
            assert!(result.is_ok());
            match result {
                Ok(value) => value,
                Err(_) => return,
            }
        }};
    }

    fn entropy_fill(seed: u8) -> impl FnMut(&mut [u8]) -> Result<(), CryptoError> {
        let mut next = seed;
        move |out: &mut [u8]| {
            for byte in out.iter_mut() {
                *byte = next;
                next = next.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn entropy_failing_on(fail_call: usize) -> impl FnMut(&mut [u8]) -> Result<(), CryptoError> {
        let mut calls = 0usize;
        move |out: &mut [u8]| {
            calls += 1;
            if calls == fail_call {
                return Err(CryptoError::InsufficientEntropy);
            }
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = (calls as u8).wrapping_mul(31).wrapping_add(index as u8);
            }
            Ok(())
        }
    }

    fn sample_record() -> (AuthRecord, Key32) {
        let mut fill = entropy_fill(0x40);
        let created = AuthRecord::create(GOOD_PASS, MIN_PBKDF2_ITERATIONS, &mut fill);
        assert!(created.is_ok());
        match created {
            Ok(pair) => pair,
            Err(_) => (
                AuthRecord {
                    salt: [0u8; SALT_LEN],
                    iterations: MIN_PBKDF2_ITERATIONS,
                    nonce: [0u8; 24],
                    wrapped_key: [0u8; 32],
                    tag: [0u8; 16],
                },
                [0u8; 32],
            ),
        }
    }

    fn test_key() -> Key32 {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = 0x80u8.wrapping_add(index as u8);
        }
        key
    }

    #[test]
    fn auth_record_roundtrip_and_wrong_passphrase() {
        let mut fill = entropy_fill(0x11);
        let created = AuthRecord::create(GOOD_PASS, MIN_PBKDF2_ITERATIONS, &mut fill);
        assert!(created.is_ok());
        let Ok((record, key)) = created else { return };

        assert_ne!(key, [0u8; 32]);
        assert_eq!(record.unlock(GOOD_PASS), Ok(key));
        assert_eq!(
            record.unlock("wrong passphrase"),
            Err(VaultError::BadPassphrase)
        );
        assert_eq!(record.unlock(""), Err(VaultError::BadPassphrase));

        let encoded = record.encode();
        assert_eq!(encoded.len(), AUTH_RECORD_SIZE);
        assert_eq!(encoded.get(..8), Some(AUTH_MAGIC.as_slice()));
        assert_eq!(encoded.get(8), Some(&AUTH_VERSION));
        assert_eq!(encoded.get(9..25), Some(record.salt.as_slice()));
        assert_eq!(
            encoded.get(25..29),
            Some(MIN_PBKDF2_ITERATIONS.to_le_bytes().as_slice())
        );
        assert_eq!(encoded.get(29..53), Some(record.nonce.as_slice()));
        assert_eq!(encoded.get(53..85), Some(record.wrapped_key.as_slice()));
        assert_eq!(encoded.get(85..101), Some(record.tag.as_slice()));

        let decoded = AuthRecord::decode(&encoded);
        assert_eq!(decoded, Ok(record.clone()));
        let Ok(decoded) = decoded else { return };
        assert_eq!(decoded.unlock(GOOD_PASS), Ok(key));
    }

    #[test]
    fn auth_record_deterministic_entropy_and_distinct_seeds() {
        let mut fill_a = entropy_fill(0x22);
        let a = AuthRecord::create("pass-a", MIN_PBKDF2_ITERATIONS, &mut fill_a);
        let mut fill_b = entropy_fill(0x22);
        let b = AuthRecord::create("pass-a", MIN_PBKDF2_ITERATIONS, &mut fill_b);
        let mut fill_c = entropy_fill(0x23);
        let c = AuthRecord::create("pass-a", MIN_PBKDF2_ITERATIONS, &mut fill_c);
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        let (Ok((rec_a, key_a)), Ok((rec_b, key_b)), Ok((rec_c, _key_c))) = (a, b, c) else {
            return;
        };
        assert_eq!(rec_a.encode(), rec_b.encode());
        assert_eq!(key_a, key_b);
        assert_ne!(rec_a.encode(), rec_c.encode());
        assert_ne!(rec_a.salt, rec_c.salt);
    }

    #[test]
    fn auth_record_decode_rejects_malformed() {
        let (record, _key) = sample_record();
        let encoded = record.encode();

        assert_eq!(
            AuthRecord::decode(&encoded[..AUTH_RECORD_SIZE - 1]),
            Err(VaultError::InvalidLength)
        );
        let mut extended = encoded.clone();
        extended.push(0);
        assert_eq!(
            AuthRecord::decode(&extended),
            Err(VaultError::InvalidLength)
        );
        assert_eq!(AuthRecord::decode(&[]), Err(VaultError::InvalidLength));

        let mut bad_magic = encoded.clone();
        if let Some(byte) = bad_magic.first_mut() {
            *byte ^= 0x01;
        }
        assert_eq!(
            AuthRecord::decode(&bad_magic),
            Err(VaultError::InvalidMagic)
        );

        let mut bad_version = encoded.clone();
        if let Some(byte) = bad_version.get_mut(AUTH_OFF_VERSION) {
            *byte = 2;
        }
        assert_eq!(
            AuthRecord::decode(&bad_version),
            Err(VaultError::InvalidVersion)
        );

        for bad_iterations in [
            0u32,
            MIN_PBKDF2_ITERATIONS - 1,
            MAX_PBKDF2_ITERATIONS + 1,
            u32::MAX,
        ] {
            let mut bytes = encoded.clone();
            if let Some(slot) = bytes.get_mut(AUTH_OFF_ITERATIONS..AUTH_OFF_ITERATIONS + 4) {
                slot.copy_from_slice(&bad_iterations.to_le_bytes());
            }
            assert_eq!(
                AuthRecord::decode(&bytes),
                Err(VaultError::InvalidIterations),
                "iterations {bad_iterations} must be rejected"
            );
        }

        let mut max_iterations = encoded.clone();
        if let Some(slot) = max_iterations.get_mut(AUTH_OFF_ITERATIONS..AUTH_OFF_ITERATIONS + 4) {
            slot.copy_from_slice(&MAX_PBKDF2_ITERATIONS.to_le_bytes());
        }
        assert!(AuthRecord::decode(&max_iterations).is_ok());
    }

    #[test]
    fn auth_record_create_rejects_bad_iterations() {
        let mut fill = entropy_fill(1);
        assert_eq!(
            AuthRecord::create(GOOD_PASS, 0, &mut fill),
            Err(VaultError::InvalidIterations)
        );
        let mut fill = entropy_fill(1);
        assert_eq!(
            AuthRecord::create(GOOD_PASS, MIN_PBKDF2_ITERATIONS - 1, &mut fill),
            Err(VaultError::InvalidIterations)
        );
        let mut fill = entropy_fill(1);
        assert_eq!(
            AuthRecord::create(GOOD_PASS, MAX_PBKDF2_ITERATIONS + 1, &mut fill),
            Err(VaultError::InvalidIterations)
        );
        const {
            assert!(DEFAULT_ITERATIONS >= MIN_PBKDF2_ITERATIONS);
            assert!(DEFAULT_ITERATIONS <= MAX_PBKDF2_ITERATIONS);
        }
    }

    #[test]
    fn auth_record_iteration_bounds_and_default() {
        const {
            assert!(DEFAULT_ITERATIONS >= MIN_PBKDF2_ITERATIONS);
            assert!(DEFAULT_ITERATIONS <= MAX_PBKDF2_ITERATIONS);
            assert!(MAX_PBKDF2_ITERATIONS - MIN_PBKDF2_ITERATIONS <= 240_000);
        }
        assert_eq!(DEFAULT_ITERATIONS, 120_000);
        assert_eq!(MAX_PBKDF2_ITERATIONS, 250_000);

        let (record, _key) = sample_record();
        let encoded = record.encode();
        for bad in [
            0u32,
            MIN_PBKDF2_ITERATIONS - 1,
            MAX_PBKDF2_ITERATIONS + 1,
            500_000,
            u32::MAX,
        ] {
            let mut bytes = encoded.clone();
            if let Some(slot) = bytes.get_mut(AUTH_OFF_ITERATIONS..AUTH_OFF_ITERATIONS + 4) {
                slot.copy_from_slice(&bad.to_le_bytes());
            }
            assert_eq!(
                AuthRecord::decode(&bytes),
                Err(VaultError::InvalidIterations),
                "out-of-range iterations {bad} must be rejected"
            );
        }
        for good in [
            MIN_PBKDF2_ITERATIONS,
            DEFAULT_ITERATIONS,
            MAX_PBKDF2_ITERATIONS,
        ] {
            let mut bytes = encoded.clone();
            if let Some(slot) = bytes.get_mut(AUTH_OFF_ITERATIONS..AUTH_OFF_ITERATIONS + 4) {
                slot.copy_from_slice(&good.to_le_bytes());
            }
            assert!(
                AuthRecord::decode(&bytes).is_ok(),
                "in-range iterations {good} must decode"
            );
        }
    }

    #[test]
    fn auth_record_tamper_fails_unlock() {
        let (record, key) = sample_record();
        let encoded = record.encode();

        // Tamper each authenticated header/body field without changing lengths.
        let cases: [(&str, usize, u8); 5] = [
            ("salt", AUTH_OFF_SALT, 0x01),
            ("iterations", AUTH_OFF_ITERATIONS, 0x01),
            ("nonce", AUTH_OFF_NONCE, 0x01),
            ("wrapped key", AUTH_OFF_WRAPPED, 0x01),
            ("tag", AUTH_OFF_TAG, 0x01),
        ];
        for (label, offset, mask) in cases {
            let mut tampered = encoded.clone();
            if let Some(byte) = tampered.get_mut(offset) {
                *byte ^= mask;
            }
            let decoded = AuthRecord::decode(&tampered);
            assert!(decoded.is_ok(), "{label}: decode should succeed");
            let Ok(decoded) = decoded else { continue };
            let result = decoded.unlock(GOOD_PASS);
            assert_eq!(
                result,
                Err(VaultError::BadPassphrase),
                "{label}: tampered record must not unlock"
            );
            assert_ne!(result, Ok(key));
        }
    }

    #[test]
    fn auth_record_entropy_failure_is_reported() {
        for fail_call in 1..=3usize {
            let mut fill = entropy_failing_on(fail_call);
            let result = AuthRecord::create(GOOD_PASS, MIN_PBKDF2_ITERATIONS, &mut fill);
            assert_eq!(
                result,
                Err(VaultError::EntropyUnavailable),
                "entropy failure on call {fail_call}"
            );
        }
        // Entropy failure must not mask iteration validation.
        let mut fill = entropy_failing_on(1);
        assert_eq!(
            AuthRecord::create(GOOD_PASS, MIN_PBKDF2_ITERATIONS - 1, &mut fill),
            Err(VaultError::InvalidIterations)
        );
    }

    #[test]
    fn validate_name_rules() {
        assert!(!validate_name(""));
        assert!(validate_name("a"));
        assert!(validate_name("notes.txt"));
        assert!(validate_name("with space-_.txt"));
        assert!(validate_name(&"a".repeat(MAX_NAME_BYTES)));
        assert!(!validate_name(&"a".repeat(MAX_NAME_BYTES + 1)));
        assert!(!validate_name("dir/file"));
        assert!(!validate_name("/"));
        assert!(!validate_name("tab\there"));
        assert!(!validate_name("line\nbreak"));
        assert!(!validate_name("del\u{7f}"));
        assert!(!validate_name("caf\u{e9}"));
        assert!(validate_name("~!@#$%^&*()_+"));
    }

    #[test]
    fn file_roundtrip_sizes_and_determinism() {
        let key = test_key();
        let lengths = [0usize, 1, 15, 16, 63, 64, 1024, 16_384];
        for len in lengths {
            let plaintext: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let sealed = seal_file(&key, "notes.txt", &plaintext, 42);
            assert!(sealed.is_ok());
            let Ok(envelope) = sealed else { continue };
            assert_eq!(envelope.len(), encrypted_len(len));
            assert_eq!(encrypted_len(len), ENVELOPE_HEADER_LEN + len);
            assert_eq!(envelope.get(..8), Some(FILE_MAGIC.as_slice()));
            assert_eq!(envelope.get(FILE_OFF_VERSION), Some(&FILE_VERSION));

            let opened = open_file(&key, "notes.txt", &envelope);
            assert_eq!(opened, Ok(plaintext.clone()));

            let again = seal_file(&key, "notes.txt", &plaintext, 42);
            assert_eq!(again, Ok(envelope));
        }
    }

    #[test]
    fn file_nonce_matches_documented_derivation() {
        let key = test_key();
        let name = "diary.md";
        let plaintext = b"deterministic nonce check";
        let seed = 0x0102_0304_0506_0708u64;
        let envelope = must_ok!(seal_file(&key, name, plaintext, seed));

        let mut input = Vec::new();
        input.extend_from_slice(&key);
        input.extend_from_slice(NONCE_DOMAIN);
        input.extend_from_slice(name.as_bytes());
        input.extend_from_slice(&seed.to_le_bytes());
        input.extend_from_slice(&sha256(plaintext));
        let digest = sha256(&input);
        assert_eq!(
            envelope.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24),
            digest.get(..24)
        );

        // Ciphertext body must not contain the plaintext.
        let body = envelope.get(ENVELOPE_HEADER_LEN..).unwrap_or(&[]);
        assert_eq!(body.len(), plaintext.len());
        assert_ne!(body, plaintext.as_slice());
    }

    #[test]
    fn file_binding_to_name_key_and_seed() {
        let key = test_key();
        let other_key = [0x5au8; 32];
        let plaintext = b"bound file contents";
        let envelope = must_ok!(seal_file(&key, "alpha.txt", plaintext, 7));

        assert_eq!(
            open_file(&key, "beta.txt", &envelope),
            Err(VaultError::AuthenticationFailed)
        );
        assert_eq!(
            open_file(&other_key, "alpha.txt", &envelope),
            Err(VaultError::AuthenticationFailed)
        );
        assert_eq!(
            open_file(&key, "alpha.txt", &envelope),
            Ok(plaintext.to_vec())
        );

        let renamed = must_ok!(seal_file(&key, "beta.txt", plaintext, 7));
        assert_ne!(
            envelope.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24),
            renamed.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24)
        );
        assert_ne!(envelope, renamed);

        let reseeded = must_ok!(seal_file(&key, "alpha.txt", plaintext, 8));
        assert_ne!(
            envelope.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24),
            reseeded.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24)
        );
        assert_ne!(envelope, reseeded);
        assert_eq!(
            open_file(&key, "alpha.txt", &reseeded),
            Ok(plaintext.to_vec())
        );

        let altered = b"bound file contentz";
        let mut altered_envelope = must_ok!(seal_file(&key, "alpha.txt", altered, 7));
        assert_ne!(
            envelope.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24),
            altered_envelope.get(FILE_OFF_NONCE..FILE_OFF_NONCE + 24)
        );
        // Swapping in the original tag must still fail authentication.
        if let (Some(tag_slot), Some(original_tag)) = (
            altered_envelope.get_mut(FILE_OFF_TAG..FILE_OFF_TAG + 16),
            envelope.get(FILE_OFF_TAG..FILE_OFF_TAG + 16),
        ) {
            tag_slot.copy_from_slice(original_tag);
        }
        assert_eq!(
            open_file(&key, "alpha.txt", &altered_envelope),
            Err(VaultError::AuthenticationFailed)
        );

        // A 31-byte name is accepted end to end.
        let long_name = "n".repeat(MAX_NAME_BYTES);
        let long_env = must_ok!(seal_file(&key, &long_name, plaintext, 7));
        assert_eq!(
            open_file(&key, &long_name, &long_env),
            Ok(plaintext.to_vec())
        );
    }

    #[test]
    fn file_tamper_and_malformed_envelopes() {
        let key = test_key();
        let plaintext = b"tamper detection payload";
        let envelope = must_ok!(seal_file(&key, "file.bin", plaintext, 99));

        // Tamper ciphertext first/middle/last bytes and the tag.
        for offset in [
            ENVELOPE_HEADER_LEN,
            ENVELOPE_HEADER_LEN + plaintext.len() / 2,
            envelope.len() - 1,
            FILE_OFF_TAG,
            FILE_OFF_NONCE,
        ] {
            let mut tampered = envelope.clone();
            if let Some(byte) = tampered.get_mut(offset) {
                *byte ^= 0x80;
            }
            assert_eq!(
                open_file(&key, "file.bin", &tampered),
                Err(VaultError::AuthenticationFailed),
                "tamper at offset {offset}"
            );
        }

        // Magic and version failures are distinguishable structure errors.
        let mut bad_magic = envelope.clone();
        if let Some(byte) = bad_magic.first_mut() {
            *byte ^= 0x01;
        }
        assert_eq!(
            open_file(&key, "file.bin", &bad_magic),
            Err(VaultError::InvalidMagic)
        );
        for version in [0u8, 2, 0xff] {
            let mut bad_version = envelope.clone();
            if let Some(byte) = bad_version.get_mut(FILE_OFF_VERSION) {
                *byte = version;
            }
            assert_eq!(
                open_file(&key, "file.bin", &bad_version),
                Err(VaultError::InvalidVersion)
            );
        }

        // Short envelopes fail on length before any crypto.
        for short_len in [0usize, 1, 8, 9, ENVELOPE_HEADER_LEN - 1] {
            let short = vec![0u8; short_len];
            assert_eq!(
                open_file(&key, "file.bin", &short),
                Err(VaultError::InvalidLength)
            );
        }
        // Truncating the body or appending bytes breaks authentication.
        assert_eq!(
            open_file(&key, "file.bin", &envelope[..envelope.len() - 1]),
            Err(VaultError::AuthenticationFailed)
        );
        let mut extended = envelope.clone();
        extended.push(0);
        assert_eq!(
            open_file(&key, "file.bin", &extended),
            Err(VaultError::AuthenticationFailed)
        );
        // Empty plaintext still authenticates and rejects truncation.
        let empty_env = must_ok!(seal_file(&key, "empty", b"", 1));
        assert_eq!(empty_env.len(), ENVELOPE_HEADER_LEN);
        assert_eq!(
            open_file(&key, "empty", &empty_env[..ENVELOPE_HEADER_LEN - 1]),
            Err(VaultError::InvalidLength)
        );
        assert_eq!(open_file(&key, "empty", &empty_env), Ok(Vec::new()));
    }

    #[test]
    fn file_size_bounds_and_invalid_names() {
        let key = test_key();
        assert_eq!(encrypted_len(0), ENVELOPE_HEADER_LEN);
        assert_eq!(encrypted_len(MAX_FILE_PLAINTEXT), MAX_ENVELOPE_BYTES);
        assert_eq!(encrypted_len(usize::MAX), usize::MAX);

        let too_big = vec![0u8; MAX_FILE_PLAINTEXT + 1];
        assert_eq!(
            seal_file(&key, "big.bin", &too_big, 1),
            Err(VaultError::PlaintextTooLarge)
        );

        let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(
            open_file(&key, "big.bin", &oversized),
            Err(VaultError::EnvelopeTooLarge)
        );
        // Exactly the maximum length passes the length check and fails magic.
        let at_max = vec![0u8; MAX_ENVELOPE_BYTES];
        assert_eq!(
            open_file(&key, "big.bin", &at_max),
            Err(VaultError::InvalidMagic)
        );

        for bad_name in ["", "a/b", "12345678901234567890123456789012", "bad\nname"] {
            assert_eq!(
                seal_file(&key, bad_name, b"x", 1),
                Err(VaultError::InvalidName),
                "seal name {bad_name:?}"
            );
            let valid_env = must_ok!(seal_file(&key, "ok", b"x", 1));
            assert_eq!(
                open_file(&key, bad_name, &valid_env),
                Err(VaultError::InvalidName),
                "open name {bad_name:?}"
            );
        }
    }

    #[test]
    fn file_max_plaintext_roundtrip() {
        let key = test_key();
        let plaintext: Vec<u8> = (0..MAX_FILE_PLAINTEXT)
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(5))
            .collect();
        let sealed = seal_file(&key, "max.bin", &plaintext, u64::MAX);
        assert!(sealed.is_ok());
        let Ok(envelope) = sealed else { return };
        assert_eq!(envelope.len(), MAX_ENVELOPE_BYTES);
        assert_eq!(open_file(&key, "max.bin", &envelope), Ok(plaintext));
    }
}
