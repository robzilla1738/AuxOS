# AuxOS Release 0 — Identity, Keys, and Owner Recovery (`services/identity`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity identity
service implementing task **KEYS** (Release 0): trusted entropy readiness, enrollment,
password login, separate sessions, scoped/expiring credentials, encrypted key storage,
master-key rotation, and independent owner recovery using test keys in VM fixtures.

## Cryptographic Primitives

Zero third-party crates; reviewed standard primitives implemented in `src/crypto.rs` and
tested against standard vectors:

- SHA-256 (`auxos-boot-handoff::sha256`), RFC 2104 HMAC-SHA256 (RFC 4231 vectors),
  RFC 5869 HKDF-SHA256 (RFC 5869 case 1), RFC 8018 PBKDF2-HMAC-SHA256 (RFC 8018 vector),
  RFC 8439 ChaCha20 block/stream (RFC 8439 §2.3.2 vector), and an Encrypt-then-MAC
  AEAD construction (ChaCha20 + HMAC-SHA256 over domain/AAD/nonce/ciphertext, constant-
  time tag compare) with tamper/wrong-key/wrong-nonce/wrong-AAD rejection tests.
- ChaCha20 CSPRNG seeded exclusively from 48 bytes supplied by `EntropySource::fill`;
  the constructor fails closed with `EntropyUnavailable` when the source returns an error
  or parameters are out of range. There is no insecure fallback.

## Identity and Key Behavior

- `enroll_user(principal, password, recovery_secret)` creates a random 32-byte master key
  wrapped under a PBKDF2-derived password key and an HKDF-derived recovery key; only the
  wrapped envelopes/salts/nonces/tags are stored (no plaintext master key at rest).
- `login` unwraps the master key into a bounded `SessionRecord` (up to 8 sessions,
  globally unique monotonic session IDs). Wrong password/unknown principal returns
  `InvalidCredentials`. `logout` zeroizes and removes only that session and invalidates
  only its credentials; other sessions/user sessions remain active.
- `issue_credential`/`validate_credential`/`revoke_credential` enforce session ownership,
  scope equality, required rights bits (`CRED_*`), monotonic-tick expiry, and revocation
  (`CredentialExpired`/`InsufficientRights`/`InsufficientScope`/`Unauthorized`/
  `CredentialRevoked`). Clock regression returns `MonotonicRegression`.
- `store_key`/`read_key` encrypt secrets up to 64 bytes under an HKDF-derived storage key
  with ChaCha20+HMAC-SHA256 AEAD, per-key random nonce, and AAD binding owner/key ID.
  Reads re-verify AEAD tags and return `DecryptionFailed` on corruption/tampering;
  cross-user key reads return `KeyNotFound`; bounds return `KeyStoreFull`,
  `KeyAlreadyExists`, `SecretTooLong`, `BufferTooSmall`.
- `rotate_master_key(session, new_password, new_recovery_secret)` decrypts and
  re-encrypts every stored key under a fresh random master key, rewraps both password and
  recovery envelopes with fresh salts/nonces, and invalidates all sessions/credentials
  for that principal; other principals are unaffected.
- `recover_owner(principal, recovery_secret, new_password)` independently unwraps the
  master key using the recovery envelope (no password or prior session), rewraps it under
  a new password, invalidates old user sessions, and returns a fresh session; wrong
  recovery keys fail closed without disturbing live sessions or keys.

## VM Test-Key Fixture

`fixtures/test_keys.json` is explicitly classified `TEST_KEYS_ONLY_NOT_FOR_PRODUCTION`
and carries deterministic test entropy, two test users, recovery keys, stored secrets,
and rotated keys. `verify_fixtures.py` validates the label and key/secret lengths;
`tests/identity_contract.rs` asserts the fixture is used for these test identities and
never treats it as production material.

## Verification

```sh
./build/verify.py verify-keys --out-dir target/verify-out/KEYS
python3 -B services/identity/verify_fixtures.py
cargo +stable clippy -p auxos-identity-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-identity-service --offline --locked -- --nocapture
```

Prints:

```
KEYS_FIXTURE_CHECK status=pass classification=TEST_KEYS_ONLY_NOT_FOR_PRODUCTION users=2 entropy_bytes=48
KEYS_DRILL status=pass test_keys=fixture fail_closed_entropy=1 session_isolation=1 credential_scope=1 key_rotation=1 owner_recovery=1 encrypted_storage=1
```

## Temporary Scaffolding / Removal Plan

The test-only `EntropySource` fixtures live exclusively in test modules/fixtures; the
production constructor only accepts a caller-provided trusted entropy source and fails
closed if unavailable. On physical/VMs in Release 1, wire entropy readiness to the kernel
RNG/hardware entropy source and test keys only in isolated VM fixtures; replace raw test
fixture files with generated per-VM ephemeral test keys while keeping the fixture schema.
When hardware-backed key storage/reviewed external crypto services exist (`STORE`,
`KEYS` follow-up), keep this module's contract and known-answer tests as the conformance
oracle.
