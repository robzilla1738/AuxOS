//! AuxOS identity, login, scoped credentials, encrypted key storage, key rotation,
//! and independent owner recovery service (`KEYS`, Release 0).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate alloc;

pub mod crypto;

use core::fmt;

use crypto::{
    AEAD_KEY_BYTES, ChaChaRng, NONCE_BYTES, TAG_BYTES, aead_open, aead_seal, hkdf_expand,
    hkdf_extract, pbkdf2_hmac_sha256,
};

/// Maximum enrolled identities.
pub const MAX_USERS: usize = 8;
/// Maximum concurrent login sessions.
pub const MAX_SESSIONS: usize = 8;
/// Maximum retained scoped credential records.
pub const MAX_CREDENTIALS: usize = 16;
/// Maximum stored encrypted keys.
pub const MAX_KEYS: usize = 8;
/// Maximum secret size per stored key.
pub const MAX_SECRET_BYTES: usize = 64;
/// Minimum accepted PBKDF2 iteration count.
pub const MIN_KDF_ITERATIONS: u32 = 1_000;
/// Maximum accepted PBKDF2 iteration count (bounds single-call work).
pub const MAX_KDF_ITERATIONS: u32 = 4_000_000;

/// Credential right bit: read scope data.
pub const CRED_READ: u8 = 1 << 0;
/// Credential right bit: write scope data.
pub const CRED_WRITE: u8 = 1 << 1;
/// Credential right bit: manage scope.
pub const CRED_MANAGE: u8 = 1 << 2;
/// Credential right bit: sign/use key material.
pub const CRED_SIGN: u8 = 1 << 3;

pub type PrincipalId = u32;
pub type SessionId = u32;
pub type CredentialId = u32;
pub type KeyId = u32;

/// Caller-supplied trusted entropy source; failure fails identity startup closed.
pub trait EntropySource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    EntropyUnavailable,
    InvalidParameters,
    InvalidCredentials,
    InvalidRecoveryKey,
    PrincipalExists,
    PrincipalNotFound,
    UserLimitReached,
    SessionNotFound,
    SessionLimitReached,
    CredentialNotFound,
    CredentialExpired,
    CredentialRevoked,
    CredentialLimitReached,
    InsufficientScope,
    InsufficientRights,
    Unauthorized,
    KeyNotFound,
    KeyAlreadyExists,
    KeyStoreFull,
    SecretTooLong,
    BufferTooSmall,
    DecryptionFailed,
    MonotonicRegression,
    CryptoFailure,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::EntropyUnavailable => "entropy_unavailable",
            Self::InvalidParameters => "invalid_parameters",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidRecoveryKey => "invalid_recovery_key",
            Self::PrincipalExists => "principal_exists",
            Self::PrincipalNotFound => "principal_not_found",
            Self::UserLimitReached => "user_limit_reached",
            Self::SessionNotFound => "session_not_found",
            Self::SessionLimitReached => "session_limit_reached",
            Self::CredentialNotFound => "credential_not_found",
            Self::CredentialExpired => "credential_expired",
            Self::CredentialRevoked => "credential_revoked",
            Self::CredentialLimitReached => "credential_limit_reached",
            Self::InsufficientScope => "insufficient_scope",
            Self::InsufficientRights => "insufficient_rights",
            Self::Unauthorized => "unauthorized",
            Self::KeyNotFound => "key_not_found",
            Self::KeyAlreadyExists => "key_already_exists",
            Self::KeyStoreFull => "key_store_full",
            Self::SecretTooLong => "secret_too_long",
            Self::BufferTooSmall => "buffer_too_small",
            Self::DecryptionFailed => "decryption_failed",
            Self::MonotonicRegression => "monotonic_regression",
            Self::CryptoFailure => "crypto_failure",
        };
        f.write_str(name)
    }
}

fn zeroize(buffer: &mut [u8]) {
    let mut index = 0usize;
    while index < buffer.len() {
        buffer[index] = 0;
        index += 1;
    }
}

fn aad_password(principal: PrincipalId) -> [u8; 8] {
    let mut aad = [0u8; 8];
    aad[..4].copy_from_slice(&principal.to_le_bytes());
    aad[4..].copy_from_slice(b"PASS");
    aad
}

fn aad_recovery(principal: PrincipalId) -> [u8; 8] {
    let mut aad = [0u8; 8];
    aad[..4].copy_from_slice(&principal.to_le_bytes());
    aad[4..].copy_from_slice(b"RECO");
    aad
}

fn aad_key(owner: PrincipalId, key_id: KeyId) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[..4].copy_from_slice(&owner.to_le_bytes());
    aad[4..8].copy_from_slice(&key_id.to_le_bytes());
    aad[8..].copy_from_slice(b"KEY1");
    aad
}

fn derive_recovery_key(secret: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    let prk = hkdf_extract(salt, secret);
    let mut out = [0u8; 32];
    let _ = hkdf_expand(&prk, b"AUXOS-IDENTITY-RECOVERY-V1", &mut out);
    out
}

fn derive_storage_key(master_key: &[u8; 32]) -> [u8; 32] {
    let prk = hkdf_extract(b"AUXOS-IDENTITY-STORAGE-V1", master_key);
    let mut out = [0u8; 32];
    let _ = hkdf_expand(&prk, b"storage-key", &mut out);
    out
}

#[derive(Debug, Clone, Copy)]
struct UserRecord {
    used: bool,
    principal: PrincipalId,
    password_salt: [u8; 16],
    password_nonce: [u8; NONCE_BYTES],
    password_wrapped: [u8; AEAD_KEY_BYTES],
    password_tag: [u8; TAG_BYTES],
    recovery_salt: [u8; 16],
    recovery_nonce: [u8; NONCE_BYTES],
    recovery_wrapped: [u8; AEAD_KEY_BYTES],
    recovery_tag: [u8; TAG_BYTES],
}

impl UserRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            principal: 0,
            password_salt: [0; 16],
            password_nonce: [0; NONCE_BYTES],
            password_wrapped: [0; AEAD_KEY_BYTES],
            password_tag: [0; TAG_BYTES],
            recovery_salt: [0; 16],
            recovery_nonce: [0; NONCE_BYTES],
            recovery_wrapped: [0; AEAD_KEY_BYTES],
            recovery_tag: [0; TAG_BYTES],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SessionRecord {
    used: bool,
    session_id: SessionId,
    principal: PrincipalId,
    master_key: [u8; AEAD_KEY_BYTES],
}

impl SessionRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            session_id: 0,
            principal: 0,
            master_key: [0; AEAD_KEY_BYTES],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CredentialRecord {
    used: bool,
    credential_id: CredentialId,
    session_id: SessionId,
    principal: PrincipalId,
    scope: u32,
    rights: u8,
    expires_at: u64,
    revoked: bool,
}

impl CredentialRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            credential_id: 0,
            session_id: 0,
            principal: 0,
            scope: 0,
            rights: 0,
            expires_at: 0,
            revoked: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StoredKey {
    used: bool,
    owner: PrincipalId,
    key_id: KeyId,
    nonce: [u8; NONCE_BYTES],
    ciphertext: [u8; MAX_SECRET_BYTES],
    length: u16,
    tag: [u8; TAG_BYTES],
}

impl StoredKey {
    const fn empty() -> Self {
        Self {
            used: false,
            owner: 0,
            key_id: 0,
            nonce: [0; NONCE_BYTES],
            ciphertext: [0; MAX_SECRET_BYTES],
            length: 0,
            tag: [0; TAG_BYTES],
        }
    }
}

/// Bounded identity and encrypted key service.
pub struct IdentityService {
    rng: ChaChaRng,
    kdf_iterations: u32,
    users: [UserRecord; MAX_USERS],
    sessions: [SessionRecord; MAX_SESSIONS],
    credentials: [CredentialRecord; MAX_CREDENTIALS],
    keys: [StoredKey; MAX_KEYS],
    next_session_id: SessionId,
    next_credential_id: CredentialId,
    now_ticks: u64,
}

impl fmt::Debug for IdentityService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut active_sessions = 0usize;
        let mut index = 0usize;
        while index < MAX_SESSIONS {
            if self.sessions[index].used {
                active_sessions += 1;
            }
            index += 1;
        }
        f.debug_struct("IdentityService")
            .field("kdf_iterations", &self.kdf_iterations)
            .field("active_sessions", &active_sessions)
            .field("now_ticks", &self.now_ticks)
            .finish()
    }
}

impl IdentityService {
    /// Initialize the service, collecting 48 bytes from trusted entropy or failing closed.
    pub fn new<E: EntropySource>(
        mut entropy: E,
        kdf_iterations: u32,
    ) -> Result<Self, IdentityError> {
        if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&kdf_iterations) {
            return Err(IdentityError::InvalidParameters);
        }
        let mut seed = [0u8; 48];
        if entropy.fill(&mut seed).is_err() {
            zeroize(&mut seed);
            return Err(IdentityError::EntropyUnavailable);
        }
        let rng = ChaChaRng::from_entropy_seed(&seed);
        zeroize(&mut seed);
        Ok(Self {
            rng,
            kdf_iterations,
            users: [UserRecord::empty(); MAX_USERS],
            sessions: [SessionRecord::empty(); MAX_SESSIONS],
            credentials: [CredentialRecord::empty(); MAX_CREDENTIALS],
            keys: [StoredKey::empty(); MAX_KEYS],
            next_session_id: 1,
            next_credential_id: 1,
            now_ticks: 0,
        })
    }

    pub const fn now_ticks(&self) -> u64 {
        self.now_ticks
    }

    pub fn advance_clock(&mut self, now: u64) -> Result<(), IdentityError> {
        if now < self.now_ticks {
            return Err(IdentityError::MonotonicRegression);
        }
        self.now_ticks = now;
        Ok(())
    }

    fn user_index(&self, principal: PrincipalId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_USERS {
            if self.users[index].used && self.users[index].principal == principal {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn session_index(&self, session_id: SessionId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SESSIONS {
            if self.sessions[index].used && self.sessions[index].session_id == session_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn credential_index(&self, credential_id: CredentialId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_CREDENTIALS {
            if self.credentials[index].used
                && self.credentials[index].credential_id == credential_id
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn key_index(&self, owner: PrincipalId, key_id: KeyId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_KEYS {
            if self.keys[index].used
                && self.keys[index].owner == owner
                && self.keys[index].key_id == key_id
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn free_session_slot(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SESSIONS {
            if !self.sessions[index].used {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn invalidate_credentials_for_session(&mut self, session_id: SessionId) {
        let mut index = 0usize;
        while index < MAX_CREDENTIALS {
            if self.credentials[index].used && self.credentials[index].session_id == session_id {
                self.credentials[index].used = false;
                self.credentials[index].revoked = true;
            }
            index += 1;
        }
    }

    fn invalidate_sessions_for_principal(&mut self, principal: PrincipalId) {
        let mut session_id_list = [0u32; MAX_SESSIONS];
        let mut count = 0usize;
        let mut index = 0usize;
        while index < MAX_SESSIONS {
            if self.sessions[index].used && self.sessions[index].principal == principal {
                zeroize(&mut self.sessions[index].master_key);
                session_id_list[count] = self.sessions[index].session_id;
                count += 1;
                self.sessions[index].used = false;
            }
            index += 1;
        }
        let mut list_index = 0usize;
        while list_index < count {
            self.invalidate_credentials_for_session(session_id_list[list_index]);
            list_index += 1;
        }
    }

    /// Enroll a principal with a password and a test/owner recovery secret.
    pub fn enroll_user(
        &mut self,
        principal: PrincipalId,
        password: &[u8],
        recovery_secret: &[u8; 32],
    ) -> Result<(), IdentityError> {
        if password.is_empty() {
            return Err(IdentityError::InvalidParameters);
        }
        if self.user_index(principal).is_some() {
            return Err(IdentityError::PrincipalExists);
        }
        let mut free = None;
        let mut index = 0usize;
        while index < MAX_USERS {
            if !self.users[index].used {
                free = Some(index);
                break;
            }
            index += 1;
        }
        let Some(slot) = free else {
            return Err(IdentityError::UserLimitReached);
        };
        let mut master_key = [0u8; 32];
        self.rng.fill_bytes(&mut master_key);
        let mut password_salt = [0u8; 16];
        self.rng.fill_bytes(&mut password_salt);
        let mut password_key = [0u8; 32];
        pbkdf2_hmac_sha256(
            password,
            &password_salt,
            self.kdf_iterations,
            &mut password_key,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        let mut password_nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut password_nonce);
        let mut password_wrapped = [0u8; AEAD_KEY_BYTES];
        let mut password_tag = [0u8; TAG_BYTES];
        aead_seal(
            &password_key,
            &password_nonce,
            &aad_password(principal),
            &master_key,
            &mut password_wrapped,
            &mut password_tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        zeroize(&mut password_key);

        let mut recovery_salt = [0u8; 16];
        self.rng.fill_bytes(&mut recovery_salt);
        let recovery_key = derive_recovery_key(recovery_secret, &recovery_salt);
        let mut recovery_nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut recovery_nonce);
        let mut recovery_wrapped = [0u8; AEAD_KEY_BYTES];
        let mut recovery_tag = [0u8; TAG_BYTES];
        aead_seal(
            &recovery_key,
            &recovery_nonce,
            &aad_recovery(principal),
            &master_key,
            &mut recovery_wrapped,
            &mut recovery_tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        zeroize(&mut master_key);

        self.users[slot] = UserRecord {
            used: true,
            principal,
            password_salt,
            password_nonce,
            password_wrapped,
            password_tag,
            recovery_salt,
            recovery_nonce,
            recovery_wrapped,
            recovery_tag,
        };
        Ok(())
    }

    fn open_with_password(
        &self,
        user: &UserRecord,
        password: &[u8],
    ) -> Result<[u8; 32], IdentityError> {
        let mut password_key = [0u8; 32];
        pbkdf2_hmac_sha256(
            password,
            &user.password_salt,
            self.kdf_iterations,
            &mut password_key,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        let mut master_key = [0u8; 32];
        let result = aead_open(
            &password_key,
            &user.password_nonce,
            &aad_password(user.principal),
            &user.password_wrapped,
            &user.password_tag,
            &mut master_key,
        );
        zeroize(&mut password_key);
        match result {
            Ok(()) => Ok(master_key),
            Err(_) => {
                zeroize(&mut master_key);
                Err(IdentityError::InvalidCredentials)
            }
        }
    }

    /// Authenticate a principal and create an isolated session holding the unwrapped key.
    pub fn login(
        &mut self,
        principal: PrincipalId,
        password: &[u8],
    ) -> Result<SessionId, IdentityError> {
        let Some(user_index) = self.user_index(principal) else {
            return Err(IdentityError::InvalidCredentials);
        };
        let user = self.users[user_index];
        let master_key = self.open_with_password(&user, password)?;
        let Some(slot) = self.free_session_slot() else {
            return Err(IdentityError::SessionLimitReached);
        };
        if self.next_session_id == SessionId::MAX {
            return Err(IdentityError::SessionLimitReached);
        }
        let session_id = self.next_session_id;
        self.next_session_id += 1;
        self.sessions[slot] = SessionRecord {
            used: true,
            session_id,
            principal,
            master_key,
        };
        Ok(session_id)
    }

    pub fn session_principal(&self, session_id: SessionId) -> Result<PrincipalId, IdentityError> {
        let Some(index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        Ok(self.sessions[index].principal)
    }

    pub fn active_session_count(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < MAX_SESSIONS {
            if self.sessions[index].used {
                count += 1;
            }
            index += 1;
        }
        count
    }

    /// Invalidate one session and all of its credentials; other sessions remain active.
    pub fn logout(&mut self, session_id: SessionId) -> Result<(), IdentityError> {
        let Some(index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        zeroize(&mut self.sessions[index].master_key);
        self.sessions[index].used = false;
        self.invalidate_credentials_for_session(session_id);
        Ok(())
    }

    /// Issue a scope/rights/expiry-bound credential for a live session.
    pub fn issue_credential(
        &mut self,
        session_id: SessionId,
        scope: u32,
        rights: u8,
        ttl_ticks: u64,
    ) -> Result<CredentialId, IdentityError> {
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        if rights == 0 {
            return Err(IdentityError::InvalidParameters);
        }
        let session = self.sessions[session_index];
        let expires_at = self
            .now_ticks
            .checked_add(ttl_ticks)
            .ok_or(IdentityError::InvalidParameters)?;
        let mut free = None;
        let mut index = 0usize;
        while index < MAX_CREDENTIALS {
            if !self.credentials[index].used || self.credentials[index].revoked {
                free = Some(index);
                break;
            }
            index += 1;
        }
        let Some(slot) = free else {
            return Err(IdentityError::CredentialLimitReached);
        };
        if self.next_credential_id == CredentialId::MAX {
            return Err(IdentityError::CredentialLimitReached);
        }
        let credential_id = self.next_credential_id;
        self.next_credential_id += 1;
        self.credentials[slot] = CredentialRecord {
            used: true,
            credential_id,
            session_id,
            principal: session.principal,
            scope,
            rights,
            expires_at,
            revoked: false,
        };
        Ok(credential_id)
    }

    /// Validate scope, rights, expiry, session ownership, and revocation.
    pub fn validate_credential(
        &self,
        session_id: SessionId,
        credential_id: CredentialId,
        required_scope: u32,
        required_rights: u8,
    ) -> Result<(), IdentityError> {
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        let session = self.sessions[session_index];
        let Some(index) = self.credential_index(credential_id) else {
            return Err(IdentityError::CredentialNotFound);
        };
        let credential = self.credentials[index];
        if credential.session_id != session_id || credential.principal != session.principal {
            return Err(IdentityError::Unauthorized);
        }
        if credential.revoked {
            return Err(IdentityError::CredentialRevoked);
        }
        if self.now_ticks >= credential.expires_at {
            return Err(IdentityError::CredentialExpired);
        }
        if credential.scope != required_scope {
            return Err(IdentityError::InsufficientScope);
        }
        if (credential.rights & required_rights) != required_rights {
            return Err(IdentityError::InsufficientRights);
        }
        Ok(())
    }

    /// Revoke a credential owned by the session.
    pub fn revoke_credential(
        &mut self,
        session_id: SessionId,
        credential_id: CredentialId,
    ) -> Result<(), IdentityError> {
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        let session = self.sessions[session_index];
        let Some(index) = self.credential_index(credential_id) else {
            return Err(IdentityError::CredentialNotFound);
        };
        if self.credentials[index].session_id != session_id
            || self.credentials[index].principal != session.principal
        {
            return Err(IdentityError::Unauthorized);
        }
        self.credentials[index].revoked = true;
        Ok(())
    }

    /// Encrypt and store a secret key under the session owner's master-derived key.
    pub fn store_key(
        &mut self,
        session_id: SessionId,
        key_id: KeyId,
        secret: &[u8],
    ) -> Result<(), IdentityError> {
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        if secret.is_empty() {
            return Err(IdentityError::InvalidParameters);
        }
        if secret.len() > MAX_SECRET_BYTES {
            return Err(IdentityError::SecretTooLong);
        }
        let session = self.sessions[session_index];
        if self.key_index(session.principal, key_id).is_some() {
            return Err(IdentityError::KeyAlreadyExists);
        }
        let mut free = None;
        let mut index = 0usize;
        while index < MAX_KEYS {
            if !self.keys[index].used {
                free = Some(index);
                break;
            }
            index += 1;
        }
        let Some(slot) = free else {
            return Err(IdentityError::KeyStoreFull);
        };
        let storage_key = derive_storage_key(&session.master_key);
        let mut nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut nonce);
        let mut ciphertext = [0u8; MAX_SECRET_BYTES];
        let mut tag = [0u8; TAG_BYTES];
        aead_seal(
            &storage_key,
            &nonce,
            &aad_key(session.principal, key_id),
            secret,
            &mut ciphertext[..secret.len()],
            &mut tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        self.keys[slot] = StoredKey {
            used: true,
            owner: session.principal,
            key_id,
            nonce,
            ciphertext,
            length: secret.len() as u16,
            tag,
        };
        Ok(())
    }

    /// Decrypt and return a stored key for the session owner.
    pub fn read_key(
        &self,
        session_id: SessionId,
        key_id: KeyId,
        out: &mut [u8],
    ) -> Result<usize, IdentityError> {
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        let session = self.sessions[session_index];
        let Some(index) = self.key_index(session.principal, key_id) else {
            return Err(IdentityError::KeyNotFound);
        };
        let record = self.keys[index];
        let length = usize::from(record.length);
        if out.len() < length {
            return Err(IdentityError::BufferTooSmall);
        }
        let storage_key = derive_storage_key(&session.master_key);
        let mut plaintext = [0u8; MAX_SECRET_BYTES];
        aead_open(
            &storage_key,
            &record.nonce,
            &aad_key(session.principal, key_id),
            &record.ciphertext[..length],
            &record.tag,
            &mut plaintext[..length],
        )
        .map_err(|_| IdentityError::DecryptionFailed)?;
        out[..length].copy_from_slice(&plaintext[..length]);
        zeroize(&mut plaintext);
        Ok(length)
    }

    /// Rotate the master key: re-encrypt stored keys and rewrap password + recovery envelopes.
    pub fn rotate_master_key(
        &mut self,
        session_id: SessionId,
        new_password: &[u8],
        new_recovery_secret: &[u8; 32],
    ) -> Result<(), IdentityError> {
        if new_password.is_empty() {
            return Err(IdentityError::InvalidParameters);
        }
        let Some(session_index) = self.session_index(session_id) else {
            return Err(IdentityError::SessionNotFound);
        };
        let Some(user_index) = self.user_index(self.sessions[session_index].principal) else {
            return Err(IdentityError::PrincipalNotFound);
        };
        let session = self.sessions[session_index];
        let principal = session.principal;
        let old_storage_key = derive_storage_key(&session.master_key);
        let mut new_master_key = [0u8; 32];
        self.rng.fill_bytes(&mut new_master_key);
        let new_storage_key = derive_storage_key(&new_master_key);

        let mut key_index = 0usize;
        while key_index < MAX_KEYS {
            let record = self.keys[key_index];
            if record.used && record.owner == principal {
                let length = usize::from(record.length);
                let mut plaintext = [0u8; MAX_SECRET_BYTES];
                aead_open(
                    &old_storage_key,
                    &record.nonce,
                    &aad_key(principal, record.key_id),
                    &record.ciphertext[..length],
                    &record.tag,
                    &mut plaintext[..length],
                )
                .map_err(|_| IdentityError::DecryptionFailed)?;
                let mut nonce = [0u8; NONCE_BYTES];
                self.rng.fill_bytes(&mut nonce);
                let mut ciphertext = [0u8; MAX_SECRET_BYTES];
                let mut tag = [0u8; TAG_BYTES];
                aead_seal(
                    &new_storage_key,
                    &nonce,
                    &aad_key(principal, record.key_id),
                    &plaintext[..length],
                    &mut ciphertext[..length],
                    &mut tag,
                )
                .map_err(|_| IdentityError::CryptoFailure)?;
                zeroize(&mut plaintext);
                self.keys[key_index] = StoredKey {
                    used: true,
                    owner: principal,
                    key_id: record.key_id,
                    nonce,
                    ciphertext,
                    length: record.length,
                    tag,
                };
            }
            key_index += 1;
        }

        let mut password_salt = [0u8; 16];
        self.rng.fill_bytes(&mut password_salt);
        let mut password_key = [0u8; 32];
        pbkdf2_hmac_sha256(
            new_password,
            &password_salt,
            self.kdf_iterations,
            &mut password_key,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        let mut password_nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut password_nonce);
        let mut password_wrapped = [0u8; AEAD_KEY_BYTES];
        let mut password_tag = [0u8; TAG_BYTES];
        aead_seal(
            &password_key,
            &password_nonce,
            &aad_password(principal),
            &new_master_key,
            &mut password_wrapped,
            &mut password_tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        zeroize(&mut password_key);

        let mut recovery_salt = [0u8; 16];
        self.rng.fill_bytes(&mut recovery_salt);
        let recovery_key = derive_recovery_key(new_recovery_secret, &recovery_salt);
        let mut recovery_nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut recovery_nonce);
        let mut recovery_wrapped = [0u8; AEAD_KEY_BYTES];
        let mut recovery_tag = [0u8; TAG_BYTES];
        aead_seal(
            &recovery_key,
            &recovery_nonce,
            &aad_recovery(principal),
            &new_master_key,
            &mut recovery_wrapped,
            &mut recovery_tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        zeroize(&mut new_master_key);

        self.users[user_index].password_salt = password_salt;
        self.users[user_index].password_nonce = password_nonce;
        self.users[user_index].password_wrapped = password_wrapped;
        self.users[user_index].password_tag = password_tag;
        self.users[user_index].recovery_salt = recovery_salt;
        self.users[user_index].recovery_nonce = recovery_nonce;
        self.users[user_index].recovery_wrapped = recovery_wrapped;
        self.users[user_index].recovery_tag = recovery_tag;
        self.invalidate_sessions_for_principal(principal);
        Ok(())
    }

    /// Owner recovery: unwrap the master key with the recovery secret, set a new password,
    /// revoke all prior sessions, and return a fresh session.
    pub fn recover_owner(
        &mut self,
        principal: PrincipalId,
        recovery_secret: &[u8; 32],
        new_password: &[u8],
    ) -> Result<SessionId, IdentityError> {
        if new_password.is_empty() {
            return Err(IdentityError::InvalidParameters);
        }
        let Some(user_index) = self.user_index(principal) else {
            return Err(IdentityError::PrincipalNotFound);
        };
        let user = self.users[user_index];
        let recovery_key = derive_recovery_key(recovery_secret, &user.recovery_salt);
        let mut master_key = [0u8; 32];
        if aead_open(
            &recovery_key,
            &user.recovery_nonce,
            &aad_recovery(principal),
            &user.recovery_wrapped,
            &user.recovery_tag,
            &mut master_key,
        )
        .is_err()
        {
            zeroize(&mut master_key);
            return Err(IdentityError::InvalidRecoveryKey);
        }
        if self.next_session_id == SessionId::MAX {
            zeroize(&mut master_key);
            return Err(IdentityError::SessionLimitReached);
        }
        // Freeing old sessions for this principal makes room when the table is full.
        self.invalidate_sessions_for_principal(principal);
        let Some(session_slot) = self.free_session_slot() else {
            zeroize(&mut master_key);
            return Err(IdentityError::SessionLimitReached);
        };

        let mut password_salt = [0u8; 16];
        self.rng.fill_bytes(&mut password_salt);
        let mut password_key = [0u8; 32];
        pbkdf2_hmac_sha256(
            new_password,
            &password_salt,
            self.kdf_iterations,
            &mut password_key,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        let mut password_nonce = [0u8; NONCE_BYTES];
        self.rng.fill_bytes(&mut password_nonce);
        let mut password_wrapped = [0u8; AEAD_KEY_BYTES];
        let mut password_tag = [0u8; TAG_BYTES];
        aead_seal(
            &password_key,
            &password_nonce,
            &aad_password(principal),
            &master_key,
            &mut password_wrapped,
            &mut password_tag,
        )
        .map_err(|_| IdentityError::CryptoFailure)?;
        zeroize(&mut password_key);

        self.users[user_index].password_salt = password_salt;
        self.users[user_index].password_nonce = password_nonce;
        self.users[user_index].password_wrapped = password_wrapped;
        self.users[user_index].password_tag = password_tag;
        let session_id = self.next_session_id;
        self.next_session_id += 1;
        self.sessions[session_slot] = SessionRecord {
            used: true,
            session_id,
            principal,
            master_key,
        };
        Ok(session_id)
    }
}
