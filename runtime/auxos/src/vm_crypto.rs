//! Pure-Rust cryptography for the AuxOS VM runtime.
//!
//! This module is `no_std` compatible (it does not even allocate), has no
//! external dependencies, and contains no panicking operations. The only
//! `unsafe` is the small, documented volatile-write loop in [`zeroize`] (and
//! its word-sized helper) that stops the optimizer from eliding secret wipes.
//! It provides the primitives needed for encrypted VM storage and password
//! login:
//!
//! - SHA-256 (streaming [`Sha256`] and one-shot [`sha256`])
//! - HMAC-SHA-256 ([`hmac_sha256`])
//! - PBKDF2-HMAC-SHA-256 with fixed 32-byte output ([`pbkdf2_hmac_sha256`])
//! - ChaCha20 per RFC 8439 ([`chacha20_block`], [`ChaCha20`], [`chacha20_xor`])
//! - Poly1305 per RFC 8439 ([`Poly1305`], [`poly1305_mac`])
//! - ChaCha20-Poly1305 AEAD per RFC 8439
//!   ([`chacha20_poly1305_encrypt`], [`chacha20_poly1305_decrypt`])
//! - XChaCha20-Poly1305 per draft-irtf-cfrg-xchacha
//!   ([`hchacha20`], [`xchacha20_poly1305_encrypt`],
//!   [`xchacha20_poly1305_decrypt`])
//! - Constant-time comparison ([`constant_time_eq`]) and explicit zeroization
//!   ([`zeroize`])
//! - Fixed-size key and nonce helpers that consume caller-supplied entropy
//!   slices or callbacks ([`random_nonce12`], [`random_nonce24`], ...). This
//!   module never touches an OS RNG or any other ambient entropy source; the
//!   caller supplies bytes from a kernel virtio-rng or a deterministic test
//!   source.
//!
//! AEAD decryption verifies the Poly1305 tag in constant time before writing
//! any plaintext, so unauthenticated plaintext is never returned.
//!
//! The test module at the bottom contains the standard RFC 8439, RFC 4231,
//! RFC 7914, FIPS 180-4, and draft-irtf-cfrg-xchacha vectors.

/// A 128-bit key.
pub(crate) type Key16 = [u8; 16];
/// A 256-bit key.
pub(crate) type Key32 = [u8; 32];
/// A 96-bit ChaCha20-Poly1305 nonce.
pub(crate) type Nonce12 = [u8; 12];
/// A 192-bit XChaCha20-Poly1305 nonce.
pub(crate) type Nonce24 = [u8; 24];
/// A 128-bit Poly1305 authentication tag.
pub(crate) type Tag16 = [u8; 16];

/// Errors returned by fallible primitives in this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoError {
    /// PBKDF2 requires at least one iteration.
    InvalidIterations,
    /// Input and output buffers differ in length.
    LengthMismatch,
    /// The message exceeds the ChaCha20 block-counter space.
    MessageTooLong,
    /// The AEAD authentication tag did not verify.
    AuthenticationFailed,
    /// The caller-supplied entropy slice was shorter than the requested size.
    InsufficientEntropy,
}

/// Set every byte of `bytes` to zero with volatile writes so the compiler
/// cannot elide the wipe, then issue a compiler fence.
pub(crate) fn zeroize(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed `u8` from
        // the `&mut [u8]` slice. `write_volatile` accepts any valid writable
        // pointer, and the exclusive borrow rules out concurrent access for
        // the duration of the call.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Volatilely write zero to a `u32` word.
fn write_zero_u32(slot: &mut u32) {
    // SAFETY: `slot` is a valid, aligned, exclusively borrowed `u32`.
    // `write_volatile` accepts any valid writable pointer, and the exclusive
    // borrow rules out concurrent access for the duration of the call.
    unsafe {
        core::ptr::write_volatile(slot, 0);
    }
}

/// Volatilely wipe a slice of `u32` words, then issue a compiler fence.
fn zeroize_words(words: &mut [u32]) {
    for word in words.iter_mut() {
        write_zero_u32(word);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Compare two byte slices without short-circuiting on the first difference.
///
/// Slice lengths are compared directly; equal-length contents are compared in
/// constant time.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Read a little-endian `u32` at `offset`, returning zero for out-of-range
/// bytes. Callers only pass in-range offsets; this helper cannot panic.
fn load_le_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut buf = [0u8; 4];
    if let Some(slice) = bytes.get(offset..offset.saturating_add(4)) {
        for (dst, src) in buf.iter_mut().zip(slice.iter()) {
            *dst = *src;
        }
    }
    u32::from_le_bytes(buf)
}

/// Read a big-endian `u32` at `offset`, returning zero for out-of-range bytes.
fn load_be_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut buf = [0u8; 4];
    if let Some(slice) = bytes.get(offset..offset.saturating_add(4)) {
        for (dst, src) in buf.iter_mut().zip(slice.iter()) {
            *dst = *src;
        }
    }
    u32::from_be_bytes(buf)
}

/// Read a `u32` from a word slice without indexing.
fn word_u32(words: &[u32], index: usize) -> u32 {
    match words.get(index) {
        Some(&word) => word,
        None => 0,
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

fn sha_ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

fn sha_maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    /// Create a new hasher initialized to the SHA-256 initial state.
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feed message bytes into the hasher.
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut rest = data;

        if self.buffer_len > 0 {
            let space = 64 - self.buffer_len;
            let take = core::cmp::min(space, rest.len());
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buffer_len..self.buffer_len + take),
                rest.get(..take),
            ) {
                for (d, s) in dst.iter_mut().zip(src.iter()) {
                    *d = *s;
                }
            }
            self.buffer_len += take;
            rest = match rest.get(take..) {
                Some(tail) => tail,
                None => &[],
            };
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }

        let (chunks, remainder) = rest.as_chunks::<64>();
        for chunk in chunks {
            self.compress(chunk);
        }
        if !remainder.is_empty() {
            for (dst, src) in self.buffer.iter_mut().zip(remainder.iter()) {
                *dst = *src;
            }
            self.buffer_len = remainder.len();
        }
    }

    /// Finish hashing and return the 32-byte digest.
    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        let pad_len = if self.buffer_len <= 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        for _ in 0..pad_len {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());

        let mut digest = [0u8; 32];
        for (chunk, word) in digest
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.state.iter())
        {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn compress(&mut self, block: &[u8]) {
        let [s0, s1, s2, s3, s4, s5, s6, s7] = self.state;
        let mut a = s0;
        let mut b = s1;
        let mut c = s2;
        let mut d = s3;
        let mut e = s4;
        let mut f = s5;
        let mut g = s6;
        let mut h = s7;

        let mut schedule = [0u32; 64];
        for (index, slot) in schedule.iter_mut().enumerate() {
            *slot = load_be_u32(block, index * 4);
        }
        for index in 16..64 {
            let w15 = word_u32(&schedule, index - 15);
            let w2 = word_u32(&schedule, index - 2);
            let w16 = word_u32(&schedule, index - 16);
            let w7 = word_u32(&schedule, index - 7);
            let next = small_sigma1(w2)
                .wrapping_add(w7)
                .wrapping_add(small_sigma0(w15))
                .wrapping_add(w16);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = next;
            }
        }

        for (&wi, &ki) in schedule.iter().zip(SHA256_K.iter()) {
            let t1 = h
                .wrapping_add(big_sigma1(e))
                .wrapping_add(sha_ch(e, f, g))
                .wrapping_add(ki)
                .wrapping_add(wi);
            let t2 = big_sigma0(a).wrapping_add(sha_maj(a, b, c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state = [
            s0.wrapping_add(a),
            s1.wrapping_add(b),
            s2.wrapping_add(c),
            s3.wrapping_add(d),
            s4.wrapping_add(e),
            s5.wrapping_add(f),
            s6.wrapping_add(g),
            s7.wrapping_add(h),
        ];
        write_zero_u32(&mut a);
        write_zero_u32(&mut b);
        write_zero_u32(&mut c);
        write_zero_u32(&mut d);
        write_zero_u32(&mut e);
        write_zero_u32(&mut f);
        write_zero_u32(&mut g);
        write_zero_u32(&mut h);
        zeroize_words(&mut schedule);
    }
}

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256")
            .field("buffer_len", &self.buffer_len)
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_words(&mut self.state);
        zeroize(&mut self.buffer);
        self.buffer_len = 0;
        self.total_len = 0;
    }
}

/// One-shot SHA-256 digest of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// HMAC-SHA-256 (RFC 2104 / RFC 4231)
// ---------------------------------------------------------------------------

fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let mut digest = sha256(key);
        for (dst, src) in normalized.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
        zeroize(&mut digest);
    } else {
        for (dst, src) in normalized.iter_mut().zip(key.iter()) {
            *dst = *src;
        }
    }

    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for ((k, i), o) in normalized
        .iter()
        .zip(inner.iter_mut())
        .zip(outer.iter_mut())
    {
        *i = *k ^ 0x36;
        *o = *k ^ 0x5c;
    }
    zeroize(&mut normalized);
    (inner, outer)
}

fn hmac_with_pads(inner_pad: &[u8; 64], outer_pad: &[u8; 64], chunks: &[&[u8]]) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    for chunk in chunks {
        inner.update(chunk);
    }
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(&inner_hash);
    let tag = outer.finalize();
    zeroize(&mut inner_hash);
    tag
}

/// Compute HMAC-SHA-256 over `data` with an arbitrary-length `key`.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let (mut inner_pad, mut outer_pad) = hmac_pads(key);
    let tag = hmac_with_pads(&inner_pad, &outer_pad, &[data]);
    zeroize(&mut inner_pad);
    zeroize(&mut outer_pad);
    tag
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-SHA-256 (RFC 8018), 32-byte output
// ---------------------------------------------------------------------------

/// Derive a fixed 32-byte key from `password` and `salt` using
/// PBKDF2-HMAC-SHA-256 with `iterations` iterations.
///
/// `iterations` must be at least 1; callers choose the work factor.
pub(crate) fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], CryptoError> {
    if iterations == 0 {
        return Err(CryptoError::InvalidIterations);
    }

    let (mut inner_pad, mut outer_pad) = hmac_pads(password);
    let block_index = 1u32.to_be_bytes();
    let mut u = hmac_with_pads(&inner_pad, &outer_pad, &[salt, &block_index]);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_with_pads(&inner_pad, &outer_pad, &[&u]);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }

    zeroize(&mut u);
    zeroize(&mut inner_pad);
    zeroize(&mut outer_pad);
    Ok(out)
}

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439)
// ---------------------------------------------------------------------------

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let mut xa = word_u32(state, a);
    let mut xb = word_u32(state, b);
    let mut xc = word_u32(state, c);
    let mut xd = word_u32(state, d);

    xa = xa.wrapping_add(xb);
    xd ^= xa;
    xd = xd.rotate_left(16);
    xc = xc.wrapping_add(xd);
    xb ^= xc;
    xb = xb.rotate_left(12);
    xa = xa.wrapping_add(xb);
    xd ^= xa;
    xd = xd.rotate_left(8);
    xc = xc.wrapping_add(xd);
    xb ^= xc;
    xb = xb.rotate_left(7);

    if let Some(slot) = state.get_mut(a) {
        *slot = xa;
    }
    if let Some(slot) = state.get_mut(b) {
        *slot = xb;
    }
    if let Some(slot) = state.get_mut(c) {
        *slot = xc;
    }
    if let Some(slot) = state.get_mut(d) {
        *slot = xd;
    }
}

fn chacha20_permute(state: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

/// Compute one 64-byte ChaCha20 keystream block per RFC 8439 section 2.3.
pub(crate) fn chacha20_block(key: &Key32, counter: u32, nonce: &Nonce12) -> [u8; 64] {
    let mut initial = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        load_le_u32(key, 0),
        load_le_u32(key, 4),
        load_le_u32(key, 8),
        load_le_u32(key, 12),
        load_le_u32(key, 16),
        load_le_u32(key, 20),
        load_le_u32(key, 24),
        load_le_u32(key, 28),
        counter,
        load_le_u32(nonce, 0),
        load_le_u32(nonce, 4),
        load_le_u32(nonce, 8),
    ];

    let mut state = initial;
    chacha20_permute(&mut state);

    let mut out = [0u8; 64];
    for ((chunk, word), original) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(state.iter())
        .zip(initial.iter())
    {
        chunk.copy_from_slice(&word.wrapping_add(*original).to_le_bytes());
    }
    zeroize_words(&mut state);
    zeroize_words(&mut initial);
    out
}

/// Streaming/in-place ChaCha20 keystream generator.
pub(crate) struct ChaCha20 {
    key: Key32,
    nonce: Nonce12,
    counter: u32,
    remaining_blocks: u64,
    block: [u8; 64],
    offset: usize,
}

impl ChaCha20 {
    /// Create a cipher starting at `counter` with a 96-bit `nonce`.
    pub(crate) fn new(key: &Key32, counter: u32, nonce: &Nonce12) -> Self {
        Self {
            key: *key,
            nonce: *nonce,
            counter,
            remaining_blocks: (u32::MAX as u64) - (counter as u64) + 1,
            block: [0u8; 64],
            offset: 64,
        }
    }

    /// XOR the keystream over `data` in place.
    ///
    /// Returns [`CryptoError::MessageTooLong`] if the keystream would wrap the
    /// 32-bit block counter.
    pub(crate) fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), CryptoError> {
        let mut rest = data;
        while !rest.is_empty() {
            if self.offset >= 64 {
                self.refill()?;
            }
            let available = 64 - self.offset;
            let take = core::cmp::min(available, rest.len());
            let (head, tail) = rest.split_at_mut(take);
            if let Some(keystream) = self.block.get(self.offset..self.offset + take) {
                for (byte, ks) in head.iter_mut().zip(keystream.iter()) {
                    *byte ^= *ks;
                }
            }
            self.offset += take;
            rest = tail;
        }
        Ok(())
    }

    fn refill(&mut self) -> Result<(), CryptoError> {
        if self.remaining_blocks == 0 {
            return Err(CryptoError::MessageTooLong);
        }
        zeroize(&mut self.block);
        self.block = chacha20_block(&self.key, self.counter, &self.nonce);
        self.counter = self.counter.wrapping_add(1);
        self.remaining_blocks -= 1;
        self.offset = 0;
        Ok(())
    }
}

impl core::fmt::Debug for ChaCha20 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChaCha20")
            .field("counter", &self.counter)
            .field("remaining_blocks", &self.remaining_blocks)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.nonce);
        zeroize(&mut self.block);
        self.offset = 64;
    }
}

/// XOR `input` with the ChaCha20 keystream into a separate `output` buffer.
pub(crate) fn chacha20_xor(
    key: &Key32,
    counter: u32,
    nonce: &Nonce12,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    if input.len() != output.len() {
        return Err(CryptoError::LengthMismatch);
    }
    output.copy_from_slice(input);
    chacha20_xor_in_place(key, counter, nonce, output)
}

/// XOR the ChaCha20 keystream over `data` in place.
pub(crate) fn chacha20_xor_in_place(
    key: &Key32,
    counter: u32,
    nonce: &Nonce12,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let mut cipher = ChaCha20::new(key, counter, nonce);
    cipher.apply_keystream(data)
}

// ---------------------------------------------------------------------------
// Poly1305 (RFC 8439)
// ---------------------------------------------------------------------------

const POLY_MASK: u32 = 0x03ff_ffff;

/// Streaming Poly1305 authenticator.
pub(crate) struct Poly1305 {
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
    r4: u32,
    s1: u32,
    s2: u32,
    s3: u32,
    s4: u32,
    pad0: u32,
    pad1: u32,
    pad2: u32,
    pad3: u32,
    h0: u32,
    h1: u32,
    h2: u32,
    h3: u32,
    h4: u32,
    buffer: [u8; 16],
    buffer_len: usize,
}

impl Poly1305 {
    /// Create a Poly1305 authenticator from a 32-byte one-time key
    /// (`r || s`).
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let mut r0 = load_le_u32(key, 0) & POLY_MASK;
        let mut r1 = (load_le_u32(key, 3) >> 2) & 0x03ff_ff03;
        let mut r2 = (load_le_u32(key, 6) >> 4) & 0x03ff_c0ff;
        let mut r3 = (load_le_u32(key, 9) >> 6) & 0x03f0_3fff;
        let mut r4 = (load_le_u32(key, 12) >> 8) & 0x000f_ffff;
        let mac = Self {
            r0,
            r1,
            r2,
            r3,
            r4,
            s1: r1.wrapping_mul(5),
            s2: r2.wrapping_mul(5),
            s3: r3.wrapping_mul(5),
            s4: r4.wrapping_mul(5),
            pad0: load_le_u32(key, 16),
            pad1: load_le_u32(key, 20),
            pad2: load_le_u32(key, 24),
            pad3: load_le_u32(key, 28),
            h0: 0,
            h1: 0,
            h2: 0,
            h3: 0,
            h4: 0,
            buffer: [0u8; 16],
            buffer_len: 0,
        };
        write_zero_u32(&mut r0);
        write_zero_u32(&mut r1);
        write_zero_u32(&mut r2);
        write_zero_u32(&mut r3);
        write_zero_u32(&mut r4);
        mac
    }

    /// Absorb message bytes.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.buffer_len > 0 {
            let room = 16 - self.buffer_len;
            let take = core::cmp::min(room, data.len());
            if let Some(slice) = data.get(..take) {
                for (dst, src) in self
                    .buffer
                    .iter_mut()
                    .skip(self.buffer_len)
                    .zip(slice.iter())
                {
                    *dst = *src;
                }
            }
            self.buffer_len += take;
            data = match data.get(take..) {
                Some(tail) => tail,
                None => &[],
            };
            if self.buffer_len == 16 {
                let block = self.buffer;
                self.process_block(&block, true);
                self.buffer_len = 0;
            }
        }

        let (chunks, remainder) = data.as_chunks::<16>();
        for chunk in chunks {
            self.process_block(chunk, true);
        }
        if !remainder.is_empty() {
            for (dst, src) in self.buffer.iter_mut().zip(remainder.iter()) {
                *dst = *src;
            }
            self.buffer_len = remainder.len();
        }
    }

    /// Finish authenticating and return the 16-byte tag.
    pub(crate) fn finalize(mut self) -> Tag16 {
        if self.buffer_len > 0 {
            let idx = self.buffer_len;
            if let Some(slot) = self.buffer.get_mut(idx) {
                *slot = 1;
            }
            for slot in self.buffer.iter_mut().skip(idx.saturating_add(1)) {
                *slot = 0;
            }
            let block = self.buffer;
            self.process_block(&block, false);
        }

        let mut h0 = self.h0;
        let mut h1 = self.h1;
        let mut h2 = self.h2;
        let mut h3 = self.h3;
        let mut h4 = self.h4;

        let mut carry = h1 >> 26;
        h1 &= POLY_MASK;
        h2 = h2.wrapping_add(carry);
        carry = h2 >> 26;
        h2 &= POLY_MASK;
        h3 = h3.wrapping_add(carry);
        carry = h3 >> 26;
        h3 &= POLY_MASK;
        h4 = h4.wrapping_add(carry);
        carry = h4 >> 26;
        h4 &= POLY_MASK;
        h0 = h0.wrapping_add(carry.wrapping_mul(5));
        carry = h0 >> 26;
        h0 &= POLY_MASK;
        h1 = h1.wrapping_add(carry);

        // Compute h - p, selecting it only when h >= p.
        let mut g0 = h0.wrapping_add(5);
        let mut c = g0 >> 26;
        g0 &= POLY_MASK;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= POLY_MASK;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= POLY_MASK;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= POLY_MASK;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
        let mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let not_mask = !mask;
        h0 = (h0 & not_mask) | g0;
        h1 = (h1 & not_mask) | g1;
        h2 = (h2 & not_mask) | g2;
        h3 = (h3 & not_mask) | g3;
        h4 = (h4 & not_mask) | (g4 & mask);

        let f0 = (h0 | (h1 << 26)) as u64;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u64;
        let f2 = ((h2 >> 12) | (h3 << 14)) as u64;
        let f3 = ((h3 >> 18) | (h4 << 8)) as u64;

        let sum0 = f0 + self.pad0 as u64;
        let sum1 = f1 + self.pad1 as u64 + (sum0 >> 32);
        let sum2 = f2 + self.pad2 as u64 + (sum1 >> 32);
        let sum3 = f3 + self.pad3 as u64 + (sum2 >> 32);
        let words = [
            (sum0 & 0xffff_ffff) as u32,
            (sum1 & 0xffff_ffff) as u32,
            (sum2 & 0xffff_ffff) as u32,
            (sum3 & 0xffff_ffff) as u32,
        ];

        let mut tag = [0u8; 16];
        for (chunk, word) in tag.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        tag
    }

    fn process_block(&mut self, block: &[u8], full: bool) {
        let hibit = if full { 1u32 << 24 } else { 0 };
        let h0 = self.h0.wrapping_add(load_le_u32(block, 0) & POLY_MASK);
        let h1 = self
            .h1
            .wrapping_add((load_le_u32(block, 3) >> 2) & POLY_MASK);
        let h2 = self
            .h2
            .wrapping_add((load_le_u32(block, 6) >> 4) & POLY_MASK);
        let h3 = self
            .h3
            .wrapping_add((load_le_u32(block, 9) >> 6) & POLY_MASK);
        let h4 = self.h4.wrapping_add((load_le_u32(block, 12) >> 8) | hibit);

        let h0 = h0 as u64;
        let h1 = h1 as u64;
        let h2 = h2 as u64;
        let h3 = h3 as u64;
        let h4 = h4 as u64;
        let r0 = self.r0 as u64;
        let r1 = self.r1 as u64;
        let r2 = self.r2 as u64;
        let r3 = self.r3 as u64;
        let r4 = self.r4 as u64;
        let s1 = self.s1 as u64;
        let s2 = self.s2 as u64;
        let s3 = self.s3 as u64;
        let s4 = self.s4 as u64;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut carry = d0 >> 26;
        let h0 = (d0 & POLY_MASK as u64) as u32;
        let d1 = d1 + carry;
        carry = d1 >> 26;
        let h1 = (d1 & POLY_MASK as u64) as u32;
        let d2 = d2 + carry;
        carry = d2 >> 26;
        let h2 = (d2 & POLY_MASK as u64) as u32;
        let d3 = d3 + carry;
        carry = d3 >> 26;
        let h3 = (d3 & POLY_MASK as u64) as u32;
        let d4 = d4 + carry;
        carry = d4 >> 26;
        let h4 = (d4 & POLY_MASK as u64) as u32;

        let mut h0 = h0.wrapping_add((carry as u32).wrapping_mul(5));
        carry = (h0 >> 26) as u64;
        h0 &= POLY_MASK;
        let h1 = h1.wrapping_add(carry as u32);

        self.h0 = h0;
        self.h1 = h1;
        self.h2 = h2;
        self.h3 = h3;
        self.h4 = h4;
    }
}

impl core::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Poly1305")
            .field("buffer_len", &self.buffer_len)
            .finish_non_exhaustive()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        write_zero_u32(&mut self.r0);
        write_zero_u32(&mut self.r1);
        write_zero_u32(&mut self.r2);
        write_zero_u32(&mut self.r3);
        write_zero_u32(&mut self.r4);
        write_zero_u32(&mut self.s1);
        write_zero_u32(&mut self.s2);
        write_zero_u32(&mut self.s3);
        write_zero_u32(&mut self.s4);
        write_zero_u32(&mut self.pad0);
        write_zero_u32(&mut self.pad1);
        write_zero_u32(&mut self.pad2);
        write_zero_u32(&mut self.pad3);
        write_zero_u32(&mut self.h0);
        write_zero_u32(&mut self.h1);
        write_zero_u32(&mut self.h2);
        write_zero_u32(&mut self.h3);
        write_zero_u32(&mut self.h4);
        self.buffer_len = 0;
        zeroize(&mut self.buffer);
    }
}

/// One-shot Poly1305 MAC over `data` with a 32-byte one-time key.
pub(crate) fn poly1305_mac(key: &[u8; 32], data: &[u8]) -> Tag16 {
    let mut mac = Poly1305::new(key);
    mac.update(data);
    mac.finalize()
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 AEAD (RFC 8439 section 2.8)
// ---------------------------------------------------------------------------

fn aead_length_ok(len: usize) -> Result<(), CryptoError> {
    // Data uses block counters starting at 1, so at most u32::MAX blocks fit.
    let blocks = (len as u64).div_ceil(64);
    if blocks > u32::MAX as u64 {
        return Err(CryptoError::MessageTooLong);
    }
    Ok(())
}

fn aead_poly_key(key: &Key32, nonce: &Nonce12) -> [u8; 32] {
    let mut block = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    for (dst, src) in poly_key.iter_mut().zip(block.iter()) {
        *dst = *src;
    }
    zeroize(&mut block);
    poly_key
}

fn pad16(mac: &mut Poly1305, len: usize) {
    let remainder = len & 15;
    if remainder != 0 {
        let zeros = [0u8; 16];
        let pad = 16 - remainder;
        if let Some(slice) = zeros.get(..pad) {
            mac.update(slice);
        }
    }
}

fn aead_tag(poly_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> Tag16 {
    let mut mac = Poly1305::new(poly_key);
    mac.update(aad);
    pad16(&mut mac, aad.len());
    mac.update(ciphertext);
    pad16(&mut mac, ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Encrypt `plaintext` and authenticate `aad` with ChaCha20-Poly1305.
///
/// `ciphertext` must have the same length as `plaintext`. The 16-byte tag is
/// written to `tag`.
pub(crate) fn chacha20_poly1305_encrypt(
    key: &Key32,
    nonce: &Nonce12,
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut Tag16,
) -> Result<(), CryptoError> {
    if plaintext.len() != ciphertext.len() {
        return Err(CryptoError::LengthMismatch);
    }
    aead_length_ok(plaintext.len())?;

    let mut poly_key = aead_poly_key(key, nonce);
    ciphertext.copy_from_slice(plaintext);
    let result = {
        let mut cipher = ChaCha20::new(key, 1, nonce);
        cipher.apply_keystream(ciphertext)
    };
    if let Err(error) = result {
        zeroize(&mut poly_key);
        return Err(error);
    }
    let computed = aead_tag(&poly_key, aad, ciphertext);
    *tag = computed;
    zeroize(&mut poly_key);
    Ok(())
}

/// Verify `tag` and decrypt `ciphertext` with ChaCha20-Poly1305.
///
/// The tag is checked in constant time before `plaintext` is written. On
/// failure, `plaintext` is left untouched and
/// [`CryptoError::AuthenticationFailed`] is returned.
pub(crate) fn chacha20_poly1305_decrypt(
    key: &Key32,
    nonce: &Nonce12,
    aad: &[u8],
    ciphertext: &[u8],
    tag: &Tag16,
    plaintext: &mut [u8],
) -> Result<(), CryptoError> {
    if ciphertext.len() != plaintext.len() {
        return Err(CryptoError::LengthMismatch);
    }
    aead_length_ok(ciphertext.len())?;

    let mut poly_key = aead_poly_key(key, nonce);
    let expected = aead_tag(&poly_key, aad, ciphertext);
    let valid = constant_time_eq(&expected, tag);
    if !valid {
        zeroize(&mut poly_key);
        return Err(CryptoError::AuthenticationFailed);
    }

    plaintext.copy_from_slice(ciphertext);
    let result = {
        let mut cipher = ChaCha20::new(key, 1, nonce);
        cipher.apply_keystream(plaintext)
    };
    zeroize(&mut poly_key);
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            zeroize(plaintext);
            Err(error)
        }
    }
}

// ---------------------------------------------------------------------------
// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha)
// ---------------------------------------------------------------------------

/// Compute the HChaCha20 subkey from a 32-byte key and 16-byte nonce block.
pub(crate) fn hchacha20(key: &Key32, nonce: &[u8; 16]) -> Key32 {
    let mut state = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        load_le_u32(key, 0),
        load_le_u32(key, 4),
        load_le_u32(key, 8),
        load_le_u32(key, 12),
        load_le_u32(key, 16),
        load_le_u32(key, 20),
        load_le_u32(key, 24),
        load_le_u32(key, 28),
        load_le_u32(nonce, 0),
        load_le_u32(nonce, 4),
        load_le_u32(nonce, 8),
        load_le_u32(nonce, 12),
    ];
    chacha20_permute(&mut state);

    let [mut x0, mut x1, mut x2, mut x3, _, _, _, _, _, _, _, _, mut x12, mut x13, mut x14, mut x15] =
        state;
    let mut words = [x0, x1, x2, x3, x12, x13, x14, x15];
    let mut subkey = [0u8; 32];
    for (chunk, word) in subkey.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    write_zero_u32(&mut x0);
    write_zero_u32(&mut x1);
    write_zero_u32(&mut x2);
    write_zero_u32(&mut x3);
    write_zero_u32(&mut x12);
    write_zero_u32(&mut x13);
    write_zero_u32(&mut x14);
    write_zero_u32(&mut x15);
    zeroize_words(&mut words);
    zeroize_words(&mut state);
    subkey
}

fn xchacha_derive(key: &Key32, nonce: &Nonce24) -> (Key32, Nonce12) {
    let mut hnonce = [0u8; 16];
    for (dst, src) in hnonce.iter_mut().zip(nonce.iter()) {
        *dst = *src;
    }
    let subkey = hchacha20(key, &hnonce);

    let mut nonce12 = [0u8; 12];
    if let Some(tail) = nonce.get(16..) {
        for (dst, src) in nonce12.iter_mut().skip(4).zip(tail.iter()) {
            *dst = *src;
        }
    }
    (subkey, nonce12)
}

/// Encrypt `plaintext` and authenticate `aad` with XChaCha20-Poly1305.
///
/// `ciphertext` must have the same length as `plaintext`.
pub(crate) fn xchacha20_poly1305_encrypt(
    key: &Key32,
    nonce: &Nonce24,
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut Tag16,
) -> Result<(), CryptoError> {
    let (mut subkey, nonce12) = xchacha_derive(key, nonce);
    let result = chacha20_poly1305_encrypt(&subkey, &nonce12, aad, plaintext, ciphertext, tag);
    zeroize(&mut subkey);
    result
}

/// Verify `tag` and decrypt `ciphertext` with XChaCha20-Poly1305.
///
/// The tag is checked in constant time before `plaintext` is written.
pub(crate) fn xchacha20_poly1305_decrypt(
    key: &Key32,
    nonce: &Nonce24,
    aad: &[u8],
    ciphertext: &[u8],
    tag: &Tag16,
    plaintext: &mut [u8],
) -> Result<(), CryptoError> {
    let (mut subkey, nonce12) = xchacha_derive(key, nonce);
    let result = chacha20_poly1305_decrypt(&subkey, &nonce12, aad, ciphertext, tag, plaintext);
    zeroize(&mut subkey);
    result
}

// ---------------------------------------------------------------------------
// Entropy-fed fixed-size keys, nonces, and deterministic key handling
// ---------------------------------------------------------------------------

fn take_entropy<const N: usize>(entropy: &[u8]) -> Result<[u8; N], CryptoError> {
    if entropy.len() < N {
        return Err(CryptoError::InsufficientEntropy);
    }
    let mut out = [0u8; N];
    if let Some(slice) = entropy.get(..N) {
        for (dst, src) in out.iter_mut().zip(slice.iter()) {
            *dst = *src;
        }
    }
    Ok(out)
}

fn fill_from_callback<const N: usize>(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    match fill(&mut out) {
        Ok(()) => Ok(out),
        Err(error) => {
            zeroize(&mut out);
            Err(error)
        }
    }
}

/// Take a deterministic 16-byte key from the first 16 bytes of `entropy`.
pub(crate) fn key16_from_entropy(entropy: &[u8]) -> Result<Key16, CryptoError> {
    take_entropy::<16>(entropy)
}

/// Take a deterministic 32-byte key from the first 32 bytes of `entropy`.
pub(crate) fn key32_from_entropy(entropy: &[u8]) -> Result<Key32, CryptoError> {
    take_entropy::<32>(entropy)
}

/// Take a 12-byte nonce from the first 12 bytes of caller-supplied entropy.
pub(crate) fn nonce12_from_entropy(entropy: &[u8]) -> Result<Nonce12, CryptoError> {
    take_entropy::<12>(entropy)
}

/// Take a 24-byte nonce from the first 24 bytes of caller-supplied entropy.
pub(crate) fn nonce24_from_entropy(entropy: &[u8]) -> Result<Nonce24, CryptoError> {
    take_entropy::<24>(entropy)
}

/// Ask `fill` for 16 bytes of entropy and return a key.
///
/// `fill` may read a kernel virtio-rng buffer or a deterministic test source.
/// If it fails, any partially written material is zeroized.
pub(crate) fn random_key16(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<Key16, CryptoError> {
    fill_from_callback::<16>(fill)
}

/// Ask `fill` for 32 bytes of entropy and return a key.
pub(crate) fn random_key32(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<Key32, CryptoError> {
    fill_from_callback::<32>(fill)
}

/// Ask `fill` for 12 bytes of entropy and return a nonce.
pub(crate) fn random_nonce12(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<Nonce12, CryptoError> {
    fill_from_callback::<12>(fill)
}

/// Ask `fill` for 24 bytes of entropy and return a nonce.
pub(crate) fn random_nonce24(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<Nonce24, CryptoError> {
    fill_from_callback::<24>(fill)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex_nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in text.as_bytes().as_chunks::<2>().0 {
            let [hi, lo] = *chunk;
            if let (Some(high), Some(low)) = (hex_nibble(hi), hex_nibble(lo)) {
                out.push((high << 4) | low);
            }
        }
        out
    }

    fn hex_arr<const N: usize>(text: &str) -> [u8; N] {
        let bytes = hex(text);
        let mut out = [0u8; N];
        for (dst, src) in out.iter_mut().zip(bytes.iter()) {
            *dst = *src;
        }
        out
    }

    #[test]
    fn sha256_rfc_vectors() {
        assert_eq!(
            sha256(b"").as_slice(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").as_slice()
        );
        assert_eq!(
            sha256(b"abc").as_slice(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").as_slice()
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").as_slice(),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1").as_slice()
        );

        let mut hasher = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            hasher.update(&chunk);
        }
        assert_eq!(
            hasher.finalize().as_slice(),
            hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0").as_slice()
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256(&key1, b"Hi There").as_slice(),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7").as_slice()
        );

        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").as_slice(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843").as_slice()
        );

        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        assert_eq!(
            hmac_sha256(&key3, &data3).as_slice(),
            hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe").as_slice()
        );

        let key4: [u8; 25] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ];
        let data4 = [0xcdu8; 50];
        assert_eq!(
            hmac_sha256(&key4, &data4).as_slice(),
            hex("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b").as_slice()
        );

        let key6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .as_slice(),
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54").as_slice()
        );

        let msg7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            hmac_sha256(&key6, msg7).as_slice(),
            hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2").as_slice()
        );
    }

    #[test]
    fn pbkdf2_hmac_sha256_rfc7914_vectors() {
        let first = pbkdf2_hmac_sha256(b"passwd", b"salt", 1);
        assert!(first.is_ok());
        if let Ok(key) = first {
            assert_eq!(
                key.as_slice(),
                hex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc").as_slice()
            );
        }

        let second = pbkdf2_hmac_sha256(b"Password", b"NaCl", 80_000);
        assert!(second.is_ok());
        if let Ok(key) = second {
            assert_eq!(
                key.as_slice(),
                hex("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56").as_slice()
            );
        }

        assert_eq!(
            pbkdf2_hmac_sha256(b"passwd", b"salt", 0),
            Err(CryptoError::InvalidIterations)
        );
    }

    #[test]
    fn chacha20_rfc8439_block_and_cipher_vectors() {
        let key: Key32 =
            hex_arr("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

        let block_nonce: Nonce12 = hex_arr("000000090000004a00000000");
        let block = chacha20_block(&key, 1, &block_nonce);
        assert_eq!(
            block.as_slice(),
            hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e").as_slice()
        );

        let cipher_nonce: Nonce12 = hex_arr("000000000000004a00000000");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ciphertext = [0u8; 114];
        assert!(chacha20_xor(&key, 1, &cipher_nonce, plaintext, &mut ciphertext).is_ok());
        assert_eq!(
            ciphertext.as_slice(),
            hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d").as_slice()
        );

        let mut recovered = ciphertext;
        assert!(chacha20_xor_in_place(&key, 1, &cipher_nonce, &mut recovered).is_ok());
        assert_eq!(recovered.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn poly1305_rfc8439_vector() {
        let key: [u8; 32] =
            hex_arr("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let expected = hex("a8061dc1305136c6c22b8baf0c0127a9");
        assert_eq!(
            poly1305_mac(&key, b"Cryptographic Forum Research Group").as_slice(),
            expected.as_slice()
        );

        let mut mac = Poly1305::new(&key);
        mac.update(b"Cryptographic ");
        mac.update(b"Forum Research Group");
        assert_eq!(mac.finalize().as_slice(), expected.as_slice());
    }

    #[test]
    fn chacha20_poly1305_rfc8439_aead_vector() {
        let key: Key32 =
            hex_arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: Nonce12 = hex_arr("070000004041424344454647");
        let aad: [u8; 12] = hex_arr("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ciphertext = hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116");
        let expected_tag = hex("1ae10b594f09e26a7e902ecbd0600691");

        let mut ciphertext = [0u8; 114];
        let mut tag = [0u8; 16];
        assert!(chacha20_poly1305_encrypt(
            &key,
            &nonce,
            &aad,
            plaintext,
            &mut ciphertext,
            &mut tag
        )
        .is_ok());
        assert_eq!(ciphertext.as_slice(), expected_ciphertext.as_slice());
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let mut recovered = [0u8; 114];
        assert!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &ciphertext, &tag, &mut recovered)
                .is_ok()
        );
        assert_eq!(recovered.as_slice(), plaintext.as_slice());

        let mut bad_tag = tag;
        if let Some(first) = bad_tag.first_mut() {
            *first ^= 1;
        }
        let mut untouched = [0xffu8; 114];
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &ciphertext, &bad_tag, &mut untouched),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(untouched.iter().all(|&byte| byte == 0xff));
    }

    #[test]
    fn hchacha20_and_xchacha20_poly1305_draft_vectors() {
        let key: Key32 =
            hex_arr("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let hnonce: [u8; 16] = hex_arr("000000090000004a0000000031415927");
        let subkey = hchacha20(&key, &hnonce);
        assert_eq!(
            subkey.as_slice(),
            hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc").as_slice()
        );

        let aead_key: Key32 =
            hex_arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: Nonce24 = hex_arr("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad: [u8; 12] = hex_arr("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ciphertext = hex("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e");
        let expected_tag = hex("c0875924c1c7987947deafd8780acf49");

        let mut ciphertext = [0u8; 114];
        let mut tag = [0u8; 16];
        assert!(xchacha20_poly1305_encrypt(
            &aead_key,
            &nonce,
            &aad,
            plaintext,
            &mut ciphertext,
            &mut tag
        )
        .is_ok());
        assert_eq!(ciphertext.as_slice(), expected_ciphertext.as_slice());
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        let mut recovered = [0u8; 114];
        assert!(xchacha20_poly1305_decrypt(
            &aead_key,
            &nonce,
            &aad,
            &ciphertext,
            &tag,
            &mut recovered
        )
        .is_ok());
        assert_eq!(recovered.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn entropy_keys_nonces_and_helpers() {
        let entropy: [u8; 32] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        assert_eq!(
            key16_from_entropy(&entropy),
            Ok(hex_arr::<16>("000102030405060708090a0b0c0d0e0f"))
        );
        assert_eq!(
            nonce12_from_entropy(&entropy),
            Ok(hex_arr::<12>("000102030405060708090a0b"))
        );
        assert_eq!(
            nonce24_from_entropy(&entropy),
            Ok(hex_arr::<24>(
                "000102030405060708090a0b0c0d0e0f1011121314151617"
            ))
        );
        assert_eq!(
            key32_from_entropy(&entropy[..31]),
            Err(CryptoError::InsufficientEntropy)
        );
        assert_eq!(key32_from_entropy(&entropy), Ok(entropy));

        let mut counter = 0u8;
        let nonce = random_nonce12(&mut |out: &mut [u8]| {
            for byte in out.iter_mut() {
                *byte = counter;
                counter = counter.wrapping_add(1);
            }
            Ok(())
        });
        assert_eq!(nonce, Ok([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]));

        let failed = random_key32(&mut |_out: &mut [u8]| Err(CryptoError::InsufficientEntropy));
        assert_eq!(failed, Err(CryptoError::InsufficientEntropy));

        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"samf"));
        assert!(!constant_time_eq(b"short", b"longer"));

        let mut secret = [0x55u8; 8];
        zeroize(&mut secret);
        assert_eq!(secret, [0u8; 8]);
    }
}
