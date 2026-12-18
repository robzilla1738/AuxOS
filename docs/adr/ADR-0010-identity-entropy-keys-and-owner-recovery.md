# ADR-0010: Fail-Closed Entropy, Session-Scoped Credentials, Encrypted Key Storage, and Owner Recovery

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `KEYS` (Release 0)
- **Owners**: Identity & Key Management

## Problem

AuxOS requires entropy readiness, identity/login, scoped credentials, encrypted key
storage, and an owner recovery path that cannot silently fall back to weak randomness or
allow one session/user to cross scope boundaries. Session logout, key rotation, and
independent recovery must be testable deterministically using test keys in VM fixtures
without those test keys entering production builds.

## Decision

1. **Reviewed primitive suite with known-answer tests (`services/identity/src/crypto.rs`)**:
   - Zero third-party crates, `#![forbid(unsafe_code)]`, `no_std` core.
   - Reuses `auxos-boot-handoff::sha256::Sha256`; implements RFC 2104 HMAC-SHA256,
     RFC 5869 HKDF-SHA256, RFC 8018 PBKDF2-HMAC-SHA256, RFC 8439 ChaCha20, and an
     Encrypt-then-MAC AEAD (ChaCha20 stream + HMAC-SHA256 domain-separated MAC with
     constant-time tag compare). Unit tests pin RFC 4231, RFC 5869, RFC 8018, and
     RFC 8439 vectors plus tamper/wrong-key/nonce/AAD rejection.
2. **Fail-closed trusted entropy**:
   - `IdentityService::new(entropy, kdf_iterations)` accepts only a caller-supplied
     `EntropySource`; it requires 48 bytes and returns `EntropyUnavailable` on any
     failure (and `InvalidParameters` outside 1,000..=4,000,000 PBKDF2 iterations).
     A ChaCha20 CSPRNG is derived from that seed; there is no deterministic or zero-seed
     fallback in the library.
3. **Identity envelopes and master-key hierarchy**:
   - Users have random 32-byte master keys generated from the CSPRNG. User records store
     only password and recovery AEAD envelopes (fresh random salts/nonces/tags, AAD bound
     to principal and domain), never the plaintext master key.
   - Login verifies the password by PBKDF2 + AEAD unwrap into a bounded session record
     (unique monotonic session IDs, max 8). Logout zeroizes/removes only that session and
     invalidates only its credentials.
   - Stored secrets (max 64 bytes) are encrypted with a per-key random nonce under an
     HKDF-derived storage key with owner/key-ID AAD. `read_key` re-verifies the tag and
     reports corruption as `DecryptionFailed`; cross-user reads return `KeyNotFound`.
4. **Session-scoped credentials**:
   - Credentials bind session ID, principal, scope ID, rights bitmask, expiry tick, and
     revocation. Validation checks active session, ownership, revocation, monotonic-tick
     expiry, exact scope match, and required rights; clock regression is refused.
5. **Master-key rotation and independent owner recovery**:
   - `rotate_master_key` generates a new master key, decrypts/re-encrypts all keys owned
     by that principal under the new storage key with fresh nonces, rewraps password and
     recovery envelopes with fresh salts/nonces, and invalidates all that principal's old
     sessions/credentials while leaving other principals untouched.
   - `recover_owner` unwraps the master key from the recovery envelope using only the
     recovery secret (no password or old session), rewraps it under a new password,
     invalidates old user sessions, and returns a fresh session. Wrong recovery secrets
     fail without mutating live sessions or keys.
6. **VM test-key fixture**:
   - `services/identity/fixtures/test_keys.json` is explicitly labeled
     `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`; `verify_fixtures.py` validates classification
     and exact key/secret lengths, and contract tests assert these test identities/keys
     are the values exercised by the drill. No fixture file or test entropy source is
     compiled into the production library; test fixtures live only in `tests/` and
     `fixtures/`.

## Rejected Alternatives

- **Insecure fallback RNG when entropy is unavailable**: Rejected; fail closed with
  `EntropyUnavailable` rather than ever generating predictable salts/keys/nonces.
- **Storing plaintext master keys or secrets in records**: Rejected; only wrapped
  envelopes and AEAD ciphertext exist at rest, and logout/login rotation zeroizes live
  session keys.
- **Password hash equality only (no key encryption binding)**: Rejected; password
  verification and master-key unwrap use the same PBKDF2+AEAD envelope, so a wrong
  password cannot recover a key or authenticate.
- **Poly1305 AEAD hand-rolled implementation**: Rejected in favor of the simpler,
  standard Encrypt-then-MAC composition over two reviewed primitives (ChaCha20 +
  HMAC-SHA256), with constant-time tag verification and full negative tests.
- **AES/OS keystore or external crypto crates**: Rejected for Release 0 zero-dependency
  offline builds; external crates would expand supply chain before the kernel can host
  services. The primitive module and vectors remain replaceable behind the service API.
- **Test secrets compiled into production**: Rejected; test keys are confined to test
  code and the labeled JSON VM fixture validated by a separate Python check.

## Invariant

- No identity service exists unless 48 bytes were obtained from a trusted
  `EntropySource`; otherwise construction fails closed.
- A session's credentials never validate in another session or principal; logout only
  invalidates its own session/credentials; key reads/decryption require the owning
  session's unwrapped master key and AEAD verification.
- Rotation/recovery invalidate all prior sessions for the affected principal and leave
  stored key plaintext intact under re-encryption/new envelope wrapping; other principals
  and their sessions are unaffected.
- Corrupt/tampered ciphertext/tags/nonces/AAD never return plaintext bytes.

## Verification Method

- `./build/verify.py verify-keys --out-dir target/verify-out/KEYS`
  - `python3 -B services/identity/verify_fixtures.py` validates the test-key fixture
    label/classification/lengths.
  - `cargo fmt`/`clippy -D warnings` and 6 crypto unit tests + 4 identity contract tests
    print/assert `KEYS_FIXTURE_CHECK status=pass ...` and
    `KEYS_DRILL status=pass test_keys=fixture fail_closed_entropy=1 session_isolation=1
    credential_scope=1 key_rotation=1 owner_recovery=1 encrypted_storage=1`.
- `./build/verify.py verify-r0` reruns KEYS with the Release 0 gate set.

## Migration Trigger

Revisit this ADR when:
- Release 1 `IO`/`STORE` provide kernel/hardware entropy, TPM-backed sealing, or native
  encrypted volume/key services; replace caller-supplied test entropy with the hardware
  source and seal mirrors/replicas with device keys.
- Reviewed external cryptographic libraries are vendored/blessed; swap the primitive
  module behind known-answer tests and constant-time API contracts.
- `NET`/`UPDATE` require hardware-backed signing key rotation or recovery key ceremony;
  extend the owner recovery envelope with offline recovery keys and audit records.
