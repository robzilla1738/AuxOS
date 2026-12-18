//! Fixture pairwise authentication: HMAC-SHA256 with constant-time comparison.
//!
//! This is a deterministic software fixture, not TLS, Noise, or asymmetric machine identity.
//! Every worker and the coordinator share a distinct fixture [`AuthKey`]; keys are redacted
//! from debug output.

use core::fmt;

use crate::sha256::{Sha256, sha256};

const BLOCK_SIZE: usize = 64;

/// Pairwise fixture authentication key. Debug output is redacted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthKey([u8; 32]);

impl AuthKey {
    /// Construct a key from raw bytes. All-zero keys are rejected by enrollment, not here.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derive a deterministic fixture key from a label.
    pub fn fixture(label: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"auxos.pool.authkey.v1");
        hasher.update(&(label.len() as u64).to_be_bytes());
        hasher.update(label.as_bytes());
        let mut key = hasher.finalize();
        if key.iter().all(|byte| *byte == 0) {
            key[31] = 1;
        }
        Self(key)
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthKey(redacted)")
    }
}

/// HMAC-SHA256 over arbitrary data.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = sha256(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; BLOCK_SIZE];
    for index in 0..BLOCK_SIZE {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }

    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Constant-time byte-slice equality. Unequal lengths return false after scanning both lengths.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let len = left.len().max(right.len());
    let mut difference = left.len() ^ right.len();
    for index in 0..len {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }
    difference == 0
}
