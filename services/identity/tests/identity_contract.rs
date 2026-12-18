//! Identity, login, scoped credentials, encrypted key storage, key rotation, owner
//! recovery, fail-closed entropy, and VM test-key fixture checks.

use auxos_identity_service::{
    CRED_MANAGE, CRED_READ, CRED_SIGN, CRED_WRITE, EntropyError, EntropySource, IdentityError,
    IdentityService, MAX_CREDENTIALS, MAX_KEYS, MAX_SESSIONS, MAX_USERS, PrincipalId,
};

const FIXTURE: &str = include_str!("../fixtures/test_keys.json");

const ALICE: PrincipalId = 1;
const BOB: PrincipalId = 2;
const ALICE_PASSWORD: &str = "alice-test-password";
const BOB_PASSWORD: &str = "bob-test-password";
const ALICE_RECOVERY: [u8; 32] = [0x11; 32];
const BOB_RECOVERY: [u8; 32] = [0x22; 32];
const ROTATED_PASSWORD: &str = "alice-rotated-password";
const ROTATED_RECOVERY: [u8; 32] = [0x33; 32];
const RECOVERED_PASSWORD: &str = "bob-recovered-password";
const ALICE_SECRET: [u8; 32] = [0xaa; 32];
const BOB_SECRET: [u8; 32] = [0xbb; 32];

struct FixtureEntropy {
    seed: [u8; 48],
}

impl EntropySource for FixtureEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.seed.len() {
            return Err(EntropyError::Unavailable);
        }
        out.copy_from_slice(&self.seed[..out.len()]);
        Ok(())
    }
}

struct FailingEntropy;

impl EntropySource for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError::Unavailable)
    }
}

fn fixture_entropy() -> FixtureEntropy {
    let mut seed = [0u8; 48];
    let mut index = 0usize;
    while index < 48 {
        seed[index] = index as u8;
        index += 1;
    }
    FixtureEntropy { seed }
}

fn must_ok<T>(result: Result<T, IdentityError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, IdentityError>) -> IdentityError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn hex32(value: u8) -> String {
    let mut out = String::new();
    for _ in 0..32 {
        out.push_str(&format!("{value:02x}"));
    }
    out
}

#[test]
fn vm_test_key_fixture_and_entropy_fail_closed() {
    assert!(FIXTURE.contains("TEST_KEYS_ONLY_NOT_FOR_PRODUCTION"));
    assert!(FIXTURE.contains("auxos_keys_vm_test_fixture_v1"));
    assert!(FIXTURE.contains(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    ));
    assert!(FIXTURE.contains(ALICE_PASSWORD));
    assert!(FIXTURE.contains(BOB_PASSWORD));
    assert!(FIXTURE.contains(&hex32(0x11)));
    assert!(FIXTURE.contains(&hex32(0x22)));
    assert!(FIXTURE.contains(&hex32(0x33)));
    assert!(FIXTURE.contains(&hex32(0xaa)));
    assert!(FIXTURE.contains(&hex32(0xbb)));
    assert!(FIXTURE.contains(ROTATED_PASSWORD));
    assert!(FIXTURE.contains(RECOVERED_PASSWORD));

    assert_eq!(
        must_err(IdentityService::new(FailingEntropy, 1000)).to_string(),
        "entropy_unavailable"
    );
    assert_eq!(
        must_err(IdentityService::new(fixture_entropy(), 999)).to_string(),
        "invalid_parameters"
    );
    assert_eq!(
        must_err(IdentityService::new(fixture_entropy(), 4_000_001)).to_string(),
        "invalid_parameters"
    );
    let service = must_ok(IdentityService::new(fixture_entropy(), 1000));
    assert_eq!(service.now_ticks(), 0);
    assert_eq!(service.active_session_count(), 0);
}

#[test]
fn login_sessions_scoped_credentials_logout_and_expiry() {
    let mut service = must_ok(IdentityService::new(fixture_entropy(), 1000));
    must_ok(service.enroll_user(ALICE, ALICE_PASSWORD.as_bytes(), &ALICE_RECOVERY));
    must_ok(service.enroll_user(BOB, BOB_PASSWORD.as_bytes(), &BOB_RECOVERY));
    assert_eq!(
        must_err(service.enroll_user(ALICE, b"other", &ALICE_RECOVERY)),
        IdentityError::PrincipalExists
    );
    assert_eq!(
        must_err(service.enroll_user(3, b"", &ALICE_RECOVERY)),
        IdentityError::InvalidParameters
    );
    assert_eq!(
        must_err(service.login(ALICE, b"wrong-password")),
        IdentityError::InvalidCredentials
    );
    assert_eq!(
        must_err(service.login(99, b"anything")),
        IdentityError::InvalidCredentials
    );

    let alice_s1 = must_ok(service.login(ALICE, ALICE_PASSWORD.as_bytes()));
    let alice_s2 = must_ok(service.login(ALICE, ALICE_PASSWORD.as_bytes()));
    let bob_s1 = must_ok(service.login(BOB, BOB_PASSWORD.as_bytes()));
    assert_eq!(must_ok(service.session_principal(alice_s1)), ALICE);
    assert_eq!(must_ok(service.session_principal(bob_s1)), BOB);
    assert_eq!(service.active_session_count(), 3);

    let credential = must_ok(service.issue_credential(alice_s1, 10, CRED_READ | CRED_WRITE, 100));
    must_ok(service.validate_credential(alice_s1, credential, 10, CRED_READ));
    must_ok(service.validate_credential(alice_s1, credential, 10, CRED_WRITE));
    assert_eq!(
        must_err(service.validate_credential(alice_s1, credential, 10, CRED_READ | CRED_MANAGE)),
        IdentityError::InsufficientRights
    );
    assert_eq!(
        must_err(service.validate_credential(alice_s1, credential, 11, CRED_READ)),
        IdentityError::InsufficientScope
    );
    assert_eq!(
        must_err(service.validate_credential(alice_s2, credential, 10, CRED_READ)),
        IdentityError::Unauthorized
    );
    assert_eq!(
        must_err(service.validate_credential(bob_s1, credential, 10, CRED_READ)),
        IdentityError::Unauthorized
    );
    let bob_credential = must_ok(service.issue_credential(bob_s1, 10, CRED_READ, 50));
    must_ok(service.validate_credential(bob_s1, bob_credential, 10, CRED_READ));
    assert_eq!(
        must_err(service.validate_credential(alice_s1, bob_credential, 10, CRED_READ)),
        IdentityError::Unauthorized
    );

    // Logout invalidates only that session and its credentials.
    must_ok(service.logout(alice_s1));
    assert_eq!(
        must_err(service.validate_credential(alice_s1, credential, 10, CRED_READ)),
        IdentityError::SessionNotFound
    );
    assert_eq!(
        must_err(service.logout(alice_s1)),
        IdentityError::SessionNotFound
    );
    assert_eq!(
        must_err(service.validate_credential(alice_s2, bob_credential, 10, CRED_READ)),
        IdentityError::Unauthorized
    );
    assert_eq!(service.active_session_count(), 2);
    let s2_credential = must_ok(service.issue_credential(alice_s2, 20, CRED_SIGN, 50));
    must_ok(service.validate_credential(alice_s2, s2_credential, 20, CRED_SIGN));

    // Monotonic clock and credential expiry/revocation.
    must_ok(service.advance_clock(40));
    assert_eq!(
        must_err(service.advance_clock(39)),
        IdentityError::MonotonicRegression
    );
    must_ok(service.validate_credential(bob_s1, bob_credential, 10, CRED_READ));
    must_ok(service.advance_clock(50));
    assert_eq!(
        must_err(service.validate_credential(bob_s1, bob_credential, 10, CRED_READ)),
        IdentityError::CredentialExpired
    );
    let immediate = must_ok(service.issue_credential(alice_s2, 20, CRED_SIGN, 0));
    assert_eq!(
        must_err(service.validate_credential(alice_s2, immediate, 20, CRED_SIGN)),
        IdentityError::CredentialExpired
    );
    must_ok(service.revoke_credential(alice_s2, s2_credential));
    assert_eq!(
        must_err(service.validate_credential(alice_s2, s2_credential, 20, CRED_SIGN)),
        IdentityError::CredentialRevoked
    );
    assert_eq!(
        must_err(service.issue_credential(alice_s2, 20, 0, 10)),
        IdentityError::InvalidParameters
    );
    // Bob's session remains isolated and usable after Alice's expiration/logout.
    let fresh_bob = must_ok(service.issue_credential(bob_s1, 10, CRED_READ, 100));
    must_ok(service.validate_credential(bob_s1, fresh_bob, 10, CRED_READ));
    assert_eq!(must_ok(service.session_principal(bob_s1)), BOB);
}

#[test]
fn encrypted_key_storage_rotation_and_independent_owner_recovery() {
    let mut service = must_ok(IdentityService::new(fixture_entropy(), 1000));
    must_ok(service.enroll_user(ALICE, ALICE_PASSWORD.as_bytes(), &ALICE_RECOVERY));
    must_ok(service.enroll_user(BOB, BOB_PASSWORD.as_bytes(), &BOB_RECOVERY));
    let alice_s1 = must_ok(service.login(ALICE, ALICE_PASSWORD.as_bytes()));
    let alice_s2 = must_ok(service.login(ALICE, ALICE_PASSWORD.as_bytes()));
    let bob_s1 = must_ok(service.login(BOB, BOB_PASSWORD.as_bytes()));

    must_ok(service.store_key(alice_s1, 101, &ALICE_SECRET));
    must_ok(service.store_key(alice_s1, 102, &[1, 2, 3, 4, 5]));
    assert_eq!(
        must_err(service.store_key(alice_s1, 101, &ALICE_SECRET)),
        IdentityError::KeyAlreadyExists
    );
    assert_eq!(
        must_err(service.store_key(alice_s1, 103, b"")),
        IdentityError::InvalidParameters
    );
    assert_eq!(
        must_err(service.store_key(alice_s1, 104, &[0u8; 65])),
        IdentityError::SecretTooLong
    );
    let mut out = [0u8; 32];
    assert_eq!(must_ok(service.read_key(alice_s1, 101, &mut out)), 32);
    assert_eq!(out, ALICE_SECRET);
    let mut short_secret = [0u8; 5];
    assert_eq!(
        must_ok(service.read_key(alice_s1, 102, &mut short_secret)),
        5
    );
    assert_eq!(short_secret, [1, 2, 3, 4, 5]);
    assert_eq!(
        must_err(service.read_key(alice_s1, 102, &mut [0u8; 2])),
        IdentityError::BufferTooSmall
    );
    assert_eq!(
        must_err(service.read_key(alice_s1, 999, &mut out)),
        IdentityError::KeyNotFound
    );
    // Cross-user isolation: Bob cannot see Alice's key ids.
    must_ok(service.store_key(bob_s1, 202, &BOB_SECRET));
    assert_eq!(
        must_err(service.read_key(bob_s1, 101, &mut out)),
        IdentityError::KeyNotFound
    );
    assert_eq!(must_ok(service.read_key(bob_s1, 202, &mut out)), 32);
    assert_eq!(out, BOB_SECRET);

    // Rotate Alice's master key: re-encrypts stored keys and rewraps both envelopes,
    // invalidating Alice's old sessions but not Bob's.
    must_ok(service.rotate_master_key(alice_s1, ROTATED_PASSWORD.as_bytes(), &ROTATED_RECOVERY));
    assert_eq!(
        must_err(service.read_key(alice_s1, 101, &mut out)),
        IdentityError::SessionNotFound
    );
    assert_eq!(
        must_err(service.read_key(alice_s2, 101, &mut out)),
        IdentityError::SessionNotFound
    );
    assert_eq!(
        must_err(service.login(ALICE, ALICE_PASSWORD.as_bytes())),
        IdentityError::InvalidCredentials
    );
    assert_eq!(
        must_err(service.login(ALICE, b"nope")),
        IdentityError::InvalidCredentials
    );
    assert_eq!(must_ok(service.read_key(bob_s1, 202, &mut out)), 32);
    assert_eq!(out, BOB_SECRET);
    let alice_rotated = must_ok(service.login(ALICE, ROTATED_PASSWORD.as_bytes()));
    assert_eq!(must_ok(service.read_key(alice_rotated, 101, &mut out)), 32);
    assert_eq!(out, ALICE_SECRET);
    let mut short = [0u8; 5];
    assert_eq!(must_ok(service.read_key(alice_rotated, 102, &mut short)), 5);
    assert_eq!(short, [1, 2, 3, 4, 5]);
    assert_eq!(
        must_err(service.recover_owner(ALICE, &ALICE_RECOVERY, b"unused")),
        IdentityError::InvalidRecoveryKey
    );

    // Independent owner recovery for Bob without the old password or session.
    assert_eq!(
        must_err(service.recover_owner(BOB, &[0x99; 32], b"unused")),
        IdentityError::InvalidRecoveryKey
    );
    // Failure must not disturb the live Bob session.
    assert_eq!(must_ok(service.read_key(bob_s1, 202, &mut out)), 32);
    assert_eq!(out, BOB_SECRET);
    assert_eq!(
        must_err(service.recover_owner(99, &BOB_RECOVERY, RECOVERED_PASSWORD.as_bytes())),
        IdentityError::PrincipalNotFound
    );
    let bob_recovered =
        must_ok(service.recover_owner(BOB, &BOB_RECOVERY, RECOVERED_PASSWORD.as_bytes()));
    assert_eq!(must_ok(service.session_principal(bob_recovered)), BOB);
    assert_eq!(
        must_err(service.read_key(bob_s1, 202, &mut out)),
        IdentityError::SessionNotFound
    );
    assert_eq!(
        must_err(service.login(BOB, BOB_PASSWORD.as_bytes())),
        IdentityError::InvalidCredentials
    );
    let bob_relogin = must_ok(service.login(BOB, RECOVERED_PASSWORD.as_bytes()));
    assert_eq!(must_ok(service.read_key(bob_relogin, 202, &mut out)), 32);
    assert_eq!(out, BOB_SECRET);
    // Alice still cannot read Bob's key after Bob recovery.
    assert_eq!(
        must_err(service.read_key(alice_rotated, 202, &mut out)),
        IdentityError::KeyNotFound
    );

    // Key store capacity bound.
    let mut key_id = 300u32;
    let mut stored = 3usize;
    while stored < MAX_KEYS {
        must_ok(service.store_key(bob_relogin, key_id, b"k"));
        key_id += 1;
        stored += 1;
    }
    assert_eq!(
        must_err(service.store_key(bob_relogin, key_id, b"overflow")),
        IdentityError::KeyStoreFull
    );

    println!(
        "KEYS_DRILL status=pass test_keys=fixture fail_closed_entropy=1 session_isolation=1 credential_scope=1 key_rotation=1 owner_recovery=1 encrypted_storage=1"
    );
}

#[test]
fn bounded_table_limits_for_users_sessions_and_credentials() {
    let mut service = must_ok(IdentityService::new(fixture_entropy(), 1000));
    let mut principal = 1u32;
    while principal <= MAX_USERS as u32 {
        must_ok(service.enroll_user(principal, b"pw", &[principal as u8; 32]));
        principal += 1;
    }
    assert_eq!(
        must_err(service.enroll_user(99, b"pw", &[9u8; 32])),
        IdentityError::UserLimitReached
    );

    let mut sessions = [0u32; MAX_SESSIONS];
    let mut index = 0usize;
    while index < MAX_SESSIONS {
        sessions[index] = must_ok(service.login(1, b"pw"));
        index += 1;
    }
    assert_eq!(
        must_err(service.login(1, b"pw")),
        IdentityError::SessionLimitReached
    );
    must_ok(service.logout(sessions[0]));
    let replacement = must_ok(service.login(1, b"pw"));
    assert_eq!(service.active_session_count(), MAX_SESSIONS);

    let mut credentials = [0u32; MAX_CREDENTIALS];
    let mut index = 0usize;
    while index < MAX_CREDENTIALS {
        credentials[index] = must_ok(service.issue_credential(replacement, 1, CRED_READ, 100));
        index += 1;
    }
    assert_eq!(
        must_err(service.issue_credential(replacement, 1, CRED_READ, 100)),
        IdentityError::CredentialLimitReached
    );
    must_ok(service.revoke_credential(replacement, credentials[0]));
    let reused = must_ok(service.issue_credential(replacement, 2, CRED_WRITE, 100));
    assert!(
        must_err(service.validate_credential(replacement, credentials[0], 1, CRED_READ))
            .to_string()
            .contains("credential")
    );
    must_ok(service.validate_credential(replacement, reused, 2, CRED_WRITE));
}
