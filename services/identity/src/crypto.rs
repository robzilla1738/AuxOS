//! Reviewed standard-primitive building blocks for the identity service:
//! FIPS 180-4 SHA-256 (via `auxos-boot-handoff`), RFC 2104 HMAC-SHA256,
//! RFC 5869 HKDF-SHA256, RFC 8018 PBKDF2-HMAC-SHA256, RFC 8439 ChaCha20,
//! and an Encrypt-then-MAC ChaCha20 + HMAC-SHA256 AEAD composition.

use core::fmt;

use auxos_boot_handoff::sha256::Sha256;

pub const AEAD_KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    OutputTooLong,
    InvalidParameters,
}

/// Streaming HMAC-SHA256 (RFC 2104).
pub(crate) struct HmacSha256 {
    inner: Sha256,
    outer_pad: [u8; 64],
}

impl HmacSha256 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let digest = Sha256::digest(key);
            block[..32].copy_from_slice(&digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0x36u8; 64];
        let mut outer_pad = [0x5cu8; 64];
        let mut index = 0usize;
        while index < 64 {
            inner_pad[index] ^= block[index];
            outer_pad[index] ^= block[index];
            index += 1;
        }
        let mut inner = Sha256::new();
        inner.update(&inner_pad);
        Self { inner, outer_pad }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize(self) -> [u8; 32] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut index = 0usize;
    while index < a.len() {
        diff |= a[index] ^ b[index];
        index += 1;
    }
    diff == 0
}

/// HKDF-Extract (RFC 5869).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand (RFC 5869), up to 255 * 32 bytes.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let blocks = out.len().div_ceil(32);
    if blocks > 255 {
        return Err(CryptoError::OutputTooLong);
    }
    let mut previous = [0u8; 32];
    let mut previous_len = 0usize;
    let mut written = 0usize;
    let mut counter = 1u8;
    let mut block_index = 0usize;
    while block_index < blocks {
        let mut mac = HmacSha256::new(prk);
        mac.update(&previous[..previous_len]);
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize();
        previous = block;
        previous_len = 32;
        let remaining = out.len() - written;
        let take = remaining.min(32);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter.wrapping_add(1);
        block_index += 1;
    }
    Ok(())
}

/// PBKDF2-HMAC-SHA256 (RFC 8018).
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if iterations == 0 {
        return Err(CryptoError::InvalidParameters);
    }
    let blocks = out.len().div_ceil(32);
    let mut written = 0usize;
    let mut block_index = 1u32;
    let mut block_number = 0usize;
    while block_number < blocks {
        let mut first = HmacSha256::new(password);
        first.update(salt);
        first.update(&block_index.to_be_bytes());
        let mut u = first.finalize();
        let mut t = u;
        let mut iteration = 1u32;
        while iteration < iterations {
            let mut next = HmacSha256::new(password);
            next.update(&u);
            u = next.finalize();
            let mut byte_index = 0usize;
            while byte_index < 32 {
                t[byte_index] ^= u[byte_index];
                byte_index += 1;
            }
            iteration += 1;
        }
        let remaining = out.len() - written;
        let take = remaining.min(32);
        out[written..written + take].copy_from_slice(&t[..take]);
        written += take;
        block_index += 1;
        block_number += 1;
    }
    Ok(())
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// ChaCha20 64-byte keystream block (RFC 8439 §2.3).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x61707865;
    initial[1] = 0x3320646e;
    initial[2] = 0x79622d32;
    initial[3] = 0x6b206574;
    let mut index = 0usize;
    while index < 8 {
        initial[4 + index] = u32::from_le_bytes([
            key[index * 4],
            key[index * 4 + 1],
            key[index * 4 + 2],
            key[index * 4 + 3],
        ]);
        index += 1;
    }
    initial[12] = counter;
    index = 0usize;
    while index < 3 {
        initial[13 + index] = u32::from_le_bytes([
            nonce[index * 4],
            nonce[index * 4 + 1],
            nonce[index * 4 + 2],
            nonce[index * 4 + 3],
        ]);
        index += 1;
    }
    let mut working = initial;
    let mut round = 0usize;
    while round < 10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
        round += 1;
    }
    let mut output = [0u8; 64];
    let mut word = 0usize;
    while word < 16 {
        let value = working[word].wrapping_add(initial[word]);
        output[word * 4..word * 4 + 4].copy_from_slice(&value.to_le_bytes());
        word += 1;
    }
    output
}

/// XOR `data` with the ChaCha20 keystream starting at `initial_counter`.
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &mut [u8]) {
    let mut offset = 0usize;
    let mut counter = initial_counter;
    while offset < data.len() {
        let block = chacha20_block(key, counter, nonce);
        let remaining = data.len() - offset;
        let take = remaining.min(64);
        let mut index = 0usize;
        while index < take {
            data[offset + index] ^= block[index];
            index += 1;
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

fn derive_mac_key(key: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(key, b"AUXOS-AEAD-MAC-KEY-V1")
}

/// Encrypt-then-MAC AEAD: ChaCha20 encryption + HMAC-SHA256 over AAD/nonce/ciphertext.
pub fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8; TAG_BYTES],
) -> Result<(), CryptoError> {
    if ciphertext_out.len() < plaintext.len() {
        return Err(CryptoError::InvalidParameters);
    }
    ciphertext_out[..plaintext.len()].copy_from_slice(plaintext);
    chacha20_xor(key, nonce, 1, &mut ciphertext_out[..plaintext.len()]);
    let mac_key = derive_mac_key(key);
    let mut mac = HmacSha256::new(&mac_key);
    mac.update(b"AUXOS-AEAD-V1");
    mac.update(aad);
    mac.update(nonce);
    mac.update(&ciphertext_out[..plaintext.len()]);
    *tag_out = mac.finalize();
    Ok(())
}

/// Verify and decrypt an Encrypt-then-MAC AEAD ciphertext.
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_BYTES],
    plaintext_out: &mut [u8],
) -> Result<(), CryptoError> {
    if plaintext_out.len() < ciphertext.len() {
        return Err(CryptoError::InvalidParameters);
    }
    let mac_key = derive_mac_key(key);
    let mut mac = HmacSha256::new(&mac_key);
    mac.update(b"AUXOS-AEAD-V1");
    mac.update(aad);
    mac.update(nonce);
    mac.update(ciphertext);
    let expected = mac.finalize();
    if !constant_time_eq(&expected, tag) {
        return Err(CryptoError::InvalidParameters);
    }
    plaintext_out[..ciphertext.len()].copy_from_slice(ciphertext);
    chacha20_xor(key, nonce, 1, &mut plaintext_out[..ciphertext.len()]);
    Ok(())
}

/// ChaCha20-based CSPRNG seeded from 48 bytes of caller-supplied trusted entropy.
pub struct ChaChaRng {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    buffer: [u8; 64],
    offset: usize,
}

impl fmt::Debug for ChaChaRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaChaRng(redacted)")
    }
}

impl ChaChaRng {
    pub fn from_entropy_seed(seed: &[u8; 48]) -> Self {
        let prk = hkdf_extract(b"AUXOS-IDENTITY-RNG-V1", seed);
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        let _ = hkdf_expand(&prk, b"chacha-key", &mut key);
        let _ = hkdf_expand(&prk, b"chacha-nonce", &mut nonce);
        Self {
            key,
            nonce,
            counter: 0,
            buffer: [0u8; 64],
            offset: 64,
        }
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut written = 0usize;
        while written < out.len() {
            if self.offset >= 64 {
                self.buffer = chacha20_block(&self.key, self.counter, &self.nonce);
                self.counter = self.counter.wrapping_add(1);
                self.offset = 0;
            }
            let remaining_out = out.len() - written;
            let remaining_buf = 64 - self.offset;
            let take = remaining_out.min(remaining_buf);
            out[written..written + take]
                .copy_from_slice(&self.buffer[self.offset..self.offset + take]);
            written += take;
            self.offset += take;
        }
    }
}

impl Drop for ChaChaRng {
    fn drop(&mut self) {
        self.key.fill(0);
        self.buffer.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> alloc::vec::Vec<u8> {
        let bytes = text.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = alloc::vec::Vec::with_capacity(bytes.len() / 2);
        let mut index = 0usize;
        while index < bytes.len() {
            let high = match bytes[index] {
                b'0'..=b'9' => bytes[index] - b'0',
                b'a'..=b'f' => bytes[index] - b'a' + 10,
                _ => unreachable!(),
            };
            let low = match bytes[index + 1] {
                b'0'..=b'9' => bytes[index + 1] - b'0',
                b'a'..=b'f' => bytes[index + 1] - b'a' + 10,
                _ => unreachable!(),
            };
            out.push((high << 4) | low);
            index += 2;
        }
        out
    }

    fn to_hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut out = alloc::string::String::new();
        for byte in bytes {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            to_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 case 2: key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Long key (>64 bytes) is hashed first.
        let mac = hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            to_hex(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn hkdf_sha256_rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            to_hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        if hkdf_expand(&prk, &info, &mut okm).is_err() {
            unreachable!()
        }
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let mut too_long = [0u8; 32 * 256];
        assert_eq!(
            hkdf_expand(&prk, &info, &mut too_long),
            Err(CryptoError::OutputTooLong)
        );
    }

    #[test]
    fn pbkdf2_hmac_sha256_rfc8018_vector() {
        let mut out = [0u8; 32];
        if pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut out).is_err() {
            unreachable!()
        }
        assert_eq!(
            to_hex(&out),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        let mut other = [0u8; 32];
        if pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut other).is_err() {
            unreachable!()
        }
        assert_ne!(out, other);
        assert_eq!(
            pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut out),
            Err(CryptoError::InvalidParameters)
        );
    }

    #[test]
    fn chacha20_rfc8439_block_vector_and_stream_roundtrip() {
        let mut key = [0u8; 32];
        let mut index = 0usize;
        while index < 32 {
            key[index] = index as u8;
            index += 1;
        }
        let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            to_hex(&block),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
        let mut data = *b"an arbitrary length plaintext spanning more than two ChaCha20 blocks for stream coverage 0123456789abcdef";
        let original = data;
        chacha20_xor(&key, &nonce, 1, &mut data);
        assert_ne!(data, original);
        chacha20_xor(&key, &nonce, 1, &mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn aead_roundtrip_and_tamper_rejection() {
        let mut key = [0x42u8; 32];
        key[0] = 0x11;
        let nonce = [1u8; 12];
        let aad = b"auxos-identity-aad";
        let plaintext = b"secret-key-material-32-bytes!!!!";
        let mut ciphertext = [0u8; 32];
        let mut tag = [0u8; TAG_BYTES];
        if aead_seal(&key, &nonce, aad, plaintext, &mut ciphertext, &mut tag).is_err() {
            unreachable!()
        }
        assert_ne!(&ciphertext[..], &plaintext[..]);
        let mut recovered = [0u8; 32];
        if aead_open(&key, &nonce, aad, &ciphertext, &tag, &mut recovered).is_err() {
            unreachable!()
        }
        assert_eq!(&recovered[..], &plaintext[..]);

        let mut bad_cipher = ciphertext;
        bad_cipher[0] ^= 1;
        assert!(aead_open(&key, &nonce, aad, &bad_cipher, &tag, &mut recovered).is_err());
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(aead_open(&key, &nonce, aad, &ciphertext, &bad_tag, &mut recovered).is_err());
        assert!(
            aead_open(
                &key,
                &nonce,
                b"other-aad",
                &ciphertext,
                &tag,
                &mut recovered
            )
            .is_err()
        );
        let mut bad_key = key;
        bad_key[0] ^= 1;
        assert!(aead_open(&bad_key, &nonce, aad, &ciphertext, &tag, &mut recovered).is_err());
        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 1;
        assert!(aead_open(&key, &bad_nonce, aad, &ciphertext, &tag, &mut recovered).is_err());
    }

    #[test]
    fn csprng_deterministic_distinct_blocks_and_entropy_seed_sensitivity() {
        let seed = [7u8; 48];
        let mut a = ChaChaRng::from_entropy_seed(&seed);
        let mut b = ChaChaRng::from_entropy_seed(&seed);
        let mut first = [0u8; 80];
        let mut second = [0u8; 80];
        a.fill_bytes(&mut first);
        b.fill_bytes(&mut second);
        assert_eq!(first, second);
        assert!(first.iter().any(|byte| *byte != 0));
        let mut next = [0u8; 32];
        a.fill_bytes(&mut next);
        assert_ne!(&first[..32], &next[..]);
        let mut other_seed = seed;
        other_seed[0] ^= 1;
        let mut c = ChaChaRng::from_entropy_seed(&other_seed);
        let mut third = [0u8; 80];
        c.fill_bytes(&mut third);
        assert_ne!(first, third);
    }
}
