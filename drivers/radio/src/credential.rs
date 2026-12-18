use core::fmt;

use crate::{MAX_CREDENTIALS, MAX_SECRET_BYTES, PrincipalId, RadioError};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Credential namespace owned by the radio service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialScope {
    WifiPsk,
    BluetoothPairing,
}

impl CredentialScope {
    const fn tag(self) -> u8 {
        match self {
            Self::WifiPsk => 1,
            Self::BluetoothPairing => 2,
        }
    }
}

/// Metadata for one freshly sealed credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredCredential {
    pub(crate) generation: u32,
    pub(crate) fingerprint: u64,
}

struct Record {
    principal: PrincipalId,
    scope: CredentialScope,
    target: u8,
    generation: u32,
    nonce: [u8; 8],
    ciphertext: [u8; MAX_SECRET_BYTES],
    plaintext_len: u8,
    tag: [u8; 8],
}

/// Principal-scoped sealed credential store for the radio fixture.
///
/// Records are bound to `(principal, scope, target)` and sealed with a deterministic
/// keyed stream and integrity tag. This is a protocol fixture: the sealing construction
/// is not a qualified cryptographic module and is replaced by the OS keystore in the
/// migration plan. Plaintext is never stored, returned or rendered in debug output.
pub(crate) struct CredentialVault {
    root_key: u64,
    records: [Option<Record>; MAX_CREDENTIALS],
    next_generation: u32,
}

impl fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialVault")
            .field("stored", &self.count_all())
            .field("sealing_key", &"<redacted>")
            .finish()
    }
}

impl Drop for CredentialVault {
    fn drop(&mut self) {
        self.root_key = 0;
        self.next_generation = 0;
        for slot in &mut self.records {
            clear_record(slot);
        }
    }
}

impl CredentialVault {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            root_key: mix64(seed ^ 0x5241_4449_4f56_4155),
            records: core::array::from_fn(|_| None),
            next_generation: 1,
        }
    }

    pub(crate) fn exists(
        &self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
    ) -> bool {
        self.find_slot(principal, scope, target).0.is_some()
    }

    pub(crate) fn count_in_scope(&self, scope: CredentialScope) -> usize {
        self.records
            .iter()
            .flatten()
            .filter(|record| record.scope == scope)
            .count()
    }

    fn count_all(&self) -> usize {
        self.records.iter().flatten().count()
    }

    pub(crate) fn store(
        &mut self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
        secret: &[u8],
    ) -> Result<StoredCredential, RadioError> {
        if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
            return Err(RadioError::InvalidPassphrase);
        }
        let (existing, free) = self.find_slot(principal, scope, target);
        let Some(slot_index) = existing.or(free) else {
            return Err(RadioError::CredentialStoreFull);
        };
        let generation = self.next_generation;
        let next_generation = generation
            .checked_add(1)
            .ok_or(RadioError::CounterExhausted)?;
        let plaintext_len =
            u8::try_from(secret.len()).map_err(|_| RadioError::InvalidPassphrase)?;
        let nonce = derive_nonce(self.root_key, principal, scope, target, generation);
        let (cipher_key, mac_key) =
            derive_keys(self.root_key, principal, scope, target, generation);
        let aad = make_aad(principal, scope, target, generation, plaintext_len);

        let mut ciphertext = [0u8; MAX_SECRET_BYTES];
        for (index, byte) in secret.iter().enumerate() {
            let Some(slot) = ciphertext.get_mut(index) else {
                return Err(RadioError::InvalidPassphrase);
            };
            *slot = *byte ^ keystream_byte(cipher_key, mac_key, &nonce, index);
        }
        let Some(cipher_slice) = ciphertext.get(..secret.len()) else {
            return Err(RadioError::InvalidPassphrase);
        };
        let tag = compute_tag(mac_key, &aad, &nonce, cipher_slice);
        let fingerprint = mix64(u64::from_le_bytes(tag) ^ mix64(mac_key));
        let record = Record {
            principal,
            scope,
            target,
            generation,
            nonce,
            ciphertext,
            plaintext_len,
            tag,
        };

        let Some(slot) = self.records.get_mut(slot_index) else {
            return Err(RadioError::CredentialStoreFull);
        };
        clear_record(slot);
        *slot = Some(record);
        self.next_generation = next_generation;
        Ok(StoredCredential {
            generation,
            fingerprint,
        })
    }

    /// Generate a deterministic fixture pairing secret, seal it, and discard the plaintext.
    pub(crate) fn store_generated(
        &mut self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
    ) -> Result<StoredCredential, RadioError> {
        let generation = self.next_generation;
        let mut secret = [0u8; 32];
        let base = mix64(
            self.root_key
                ^ u64::from(principal)
                ^ (u64::from(scope.tag()) << 32)
                ^ (u64::from(target) << 40)
                ^ u64::from(generation),
        );
        for (index, chunk) in secret.chunks_mut(8).enumerate() {
            let word = mix64(base ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            for (slot, byte) in chunk.iter_mut().zip(word.to_le_bytes()) {
                *slot = byte;
            }
        }
        let stored = self.store(principal, scope, target, &secret);
        zeroize(&mut secret);
        stored
    }

    pub(crate) fn remove(
        &mut self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
    ) -> bool {
        let Some(index) = self.records.iter().position(|slot| {
            matches!(
                slot,
                Some(record)
                    if record.principal == principal
                        && record.scope == scope
                        && record.target == target
            )
        }) else {
            return false;
        };
        let Some(slot) = self.records.get_mut(index) else {
            return false;
        };
        clear_record(slot);
        true
    }

    /// Derive an opaque session digest bound to the principal's sealed secret and context.
    ///
    /// Returns `Ok(None)` when the principal has no matching credential. The decrypted
    /// secret exists only in a zeroized stack buffer and is never returned or formatted.
    pub(crate) fn use_secret_digest(
        &self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
        context: &[u8],
    ) -> Result<Option<u64>, RadioError> {
        let Some(record) = self.records.iter().flatten().find(|record| {
            record.principal == principal && record.scope == scope && record.target == target
        }) else {
            return Ok(None);
        };
        let len = usize::from(record.plaintext_len);
        if len == 0 || len > MAX_SECRET_BYTES {
            return Err(RadioError::CredentialIntegrity);
        }
        let Some(cipher_slice) = record.ciphertext.get(..len) else {
            return Err(RadioError::CredentialIntegrity);
        };
        let aad = make_aad(
            record.principal,
            record.scope,
            record.target,
            record.generation,
            record.plaintext_len,
        );
        let (cipher_key, mac_key) = derive_keys(
            self.root_key,
            record.principal,
            record.scope,
            record.target,
            record.generation,
        );
        let expected_tag = compute_tag(mac_key, &aad, &record.nonce, cipher_slice);
        if !constant_time_eq(&expected_tag, &record.tag) {
            return Err(RadioError::CredentialIntegrity);
        }

        let mut plaintext = [0u8; MAX_SECRET_BYTES];
        for (index, cipher_byte) in cipher_slice.iter().enumerate() {
            let Some(slot) = plaintext.get_mut(index) else {
                zeroize(&mut plaintext);
                return Err(RadioError::CredentialIntegrity);
            };
            *slot = *cipher_byte ^ keystream_byte(cipher_key, mac_key, &record.nonce, index);
        }
        let Some(plain) = plaintext.get(..len) else {
            zeroize(&mut plaintext);
            return Err(RadioError::CredentialIntegrity);
        };
        let mut hash = FNV_OFFSET ^ mix64(mac_key ^ u64::from_le_bytes(record.nonce));
        for byte in context {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        for byte in plain {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        let digest = mix64(hash ^ mac_key);
        zeroize(&mut plaintext);
        Ok(Some(digest))
    }

    fn find_slot(
        &self,
        principal: PrincipalId,
        scope: CredentialScope,
        target: u8,
    ) -> (Option<usize>, Option<usize>) {
        let mut existing = None;
        let mut free = None;
        for (index, slot) in self.records.iter().enumerate() {
            match slot {
                Some(record)
                    if record.principal == principal
                        && record.scope == scope
                        && record.target == target =>
                {
                    existing = Some(index);
                }
                Some(_) => {}
                None => {
                    if free.is_none() {
                        free = Some(index);
                    }
                }
            }
        }
        (existing, free)
    }
}

fn clear_record(slot: &mut Option<Record>) {
    if let Some(record) = slot.as_mut() {
        record.principal = 0;
        record.target = 0;
        record.generation = 0;
        zeroize(&mut record.nonce);
        zeroize(&mut record.ciphertext);
        record.plaintext_len = 0;
        zeroize(&mut record.tag);
    }
    *slot = None;
}

fn zeroize(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = 0;
    }
}

fn mix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn context_base(
    root_key: u64,
    principal: PrincipalId,
    scope: CredentialScope,
    target: u8,
    generation: u32,
) -> u64 {
    mix64(
        root_key
            ^ mix64(
                u64::from(principal)
                    ^ (u64::from(scope.tag()) << 32)
                    ^ (u64::from(target) << 40)
                    ^ u64::from(generation),
            ),
    )
}

fn derive_keys(
    root_key: u64,
    principal: PrincipalId,
    scope: CredentialScope,
    target: u8,
    generation: u32,
) -> (u64, u64) {
    let base = context_base(root_key, principal, scope, target, generation);
    (
        mix64(base ^ 0x9e37_79b9_7f4a_7c15),
        mix64(base ^ 0xbf58_476d_1ce4_e5b9),
    )
}

fn derive_nonce(
    root_key: u64,
    principal: PrincipalId,
    scope: CredentialScope,
    target: u8,
    generation: u32,
) -> [u8; 8] {
    let base = context_base(root_key, principal, scope, target, generation);
    mix64(base ^ 0x6e6f_6e63_655f_7631).to_le_bytes()
}

fn keystream_byte(cipher_key: u64, mac_key: u64, nonce: &[u8; 8], index: usize) -> u8 {
    let block = (index / 8) as u64;
    let shift = (index % 8) * 8;
    let nonce_word = u64::from_le_bytes(*nonce);
    let word =
        mix64(cipher_key ^ mix64(mac_key ^ nonce_word ^ block.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    ((word >> shift) & 0xff) as u8
}

fn make_aad(
    principal: PrincipalId,
    scope: CredentialScope,
    target: u8,
    generation: u32,
    plaintext_len: u8,
) -> [u8; 11] {
    let mut aad = [0u8; 11];
    aad[..4].copy_from_slice(&principal.to_le_bytes());
    aad[4] = scope.tag();
    aad[5] = target;
    aad[6..10].copy_from_slice(&generation.to_le_bytes());
    aad[10] = plaintext_len;
    aad
}

fn compute_tag(mac_key: u64, aad: &[u8; 11], nonce: &[u8; 8], ciphertext: &[u8]) -> [u8; 8] {
    let mut hash = FNV_OFFSET ^ mix64(mac_key);
    for byte in aad.iter().chain(nonce.iter()).chain(ciphertext.iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    mix64(hash ^ mac_key).to_le_bytes()
}

fn constant_time_eq(left: &[u8; 8], right: &[u8; 8]) -> bool {
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= *left_byte ^ *right_byte;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(variant: u8) -> [u8; 4] {
        [0x51, 0x52, 0x53, variant]
    }

    #[test]
    fn seals_scopes_and_detects_tampering() -> Result<(), RadioError> {
        let mut vault = CredentialVault::new(0x1234_5678_9abc_def0);
        let secret = b"correct horse battery staple";
        let stored = vault.store(1, CredentialScope::WifiPsk, 1, secret)?;
        assert_eq!(stored.generation, 1);
        assert!(vault.exists(1, CredentialScope::WifiPsk, 1));
        assert!(!vault.exists(2, CredentialScope::WifiPsk, 1));
        assert!(!vault.exists(1, CredentialScope::BluetoothPairing, 1));

        let first = vault.use_secret_digest(1, CredentialScope::WifiPsk, 1, &context(1))?;
        let second = vault.use_secret_digest(1, CredentialScope::WifiPsk, 1, &context(2))?;
        assert!(first.is_some());
        assert!(second.is_some());
        assert_ne!(first, second);
        assert_eq!(
            vault.use_secret_digest(2, CredentialScope::WifiPsk, 1, &context(1))?,
            None
        );
        assert_eq!(
            vault.use_secret_digest(1, CredentialScope::BluetoothPairing, 1, &context(1))?,
            None
        );

        let sealed_contains_plaintext = vault.records.iter().flatten().any(|record| {
            record
                .ciphertext
                .windows(secret.len())
                .any(|window| window == secret)
        });
        assert!(!sealed_contains_plaintext);
        assert!(!format!("{vault:?}").contains("correct"));

        let overwritten = vault.store(1, CredentialScope::WifiPsk, 1, b"another passphrase")?;
        assert_eq!(overwritten.generation, 2);
        assert_ne!(overwritten.fingerprint, stored.fingerprint);
        assert_ne!(
            vault.use_secret_digest(1, CredentialScope::WifiPsk, 1, &context(1))?,
            first
        );
        assert_eq!(vault.count_all(), 1);

        if let Some(Some(record)) = vault.records.first_mut() {
            record.tag[0] ^= 0xff;
        }
        assert_eq!(
            vault.use_secret_digest(1, CredentialScope::WifiPsk, 1, &context(1)),
            Err(RadioError::CredentialIntegrity)
        );
        assert!(vault.remove(1, CredentialScope::WifiPsk, 1));
        assert!(!vault.remove(1, CredentialScope::WifiPsk, 1));
        assert_eq!(vault.count_all(), 0);
        let zeroed = vault.records.iter().all(|slot| slot.is_none());
        assert!(zeroed);
        Ok(())
    }

    #[test]
    fn generated_secret_is_sealed_and_bound_to_generation() -> Result<(), RadioError> {
        let mut vault = CredentialVault::new(42);
        let first = vault.store_generated(7, CredentialScope::BluetoothPairing, 2)?;
        let digest =
            vault.use_secret_digest(7, CredentialScope::BluetoothPairing, 2, &context(9))?;
        assert!(digest.is_some());
        assert_eq!(vault.count_in_scope(CredentialScope::BluetoothPairing), 1);
        assert_eq!(vault.count_in_scope(CredentialScope::WifiPsk), 0);
        assert!(vault.remove(7, CredentialScope::BluetoothPairing, 2));
        let second = vault.store_generated(7, CredentialScope::BluetoothPairing, 2)?;
        assert_ne!(first.fingerprint, second.fingerprint);
        assert_ne!(
            vault.use_secret_digest(7, CredentialScope::BluetoothPairing, 2, &context(9))?,
            digest
        );
        Ok(())
    }

    #[test]
    fn enforces_bounds_and_rejects_invalid_secrets() -> Result<(), RadioError> {
        let mut vault = CredentialVault::new(7);
        assert_eq!(
            vault.store(1, CredentialScope::WifiPsk, 1, b""),
            Err(RadioError::InvalidPassphrase)
        );
        let too_long = [0x61u8; MAX_SECRET_BYTES + 1];
        assert_eq!(
            vault.store(1, CredentialScope::WifiPsk, 1, &too_long),
            Err(RadioError::InvalidPassphrase)
        );
        for index in 0..MAX_CREDENTIALS {
            let target = u8::try_from(index).map_err(|_| RadioError::CounterExhausted)?;
            let stored = vault.store(1, CredentialScope::WifiPsk, target, b"secret-value")?;
            assert_eq!(stored.generation, index as u32 + 1);
        }
        assert_eq!(
            vault.store(1, CredentialScope::WifiPsk, 200, b"secret-value"),
            Err(RadioError::CredentialStoreFull)
        );
        assert_eq!(
            vault.store_generated(2, CredentialScope::BluetoothPairing, 3),
            Err(RadioError::CredentialStoreFull)
        );
        Ok(())
    }
}
