//! Deterministic login and session state machine for the AuxOS VM preview.
//!
//! The module is `no_std` + `alloc`, owns no cryptographic material, and never
//! stores plaintext passphrases. The caller validates the new-passphrase policy
//! with [`validate_new_passphrase`], stores the derived verifier via `vm_crypto`,
//! and later asks `vm_crypto` to check an entered passphrase before passing the
//! boolean result to [`Session::submit_password`].
//!
//! Time is supplied by the caller in milliseconds. [`Session::tick`] advances the
//! internal monotonic clock (it never moves backwards) and enforces the idle
//! timeout. Failed unlocks after [`MAX_FREE_ATTEMPTS`] trigger deterministic,
//! capped lockouts so there is no permanent-lockout denial of service, and a
//! successful unlock resets the attempt counter. The audit ring and all owned
//! strings are bounded.

use alloc::collections::VecDeque;
use alloc::string::String;

/// Username reported by the single-user VM preview session.
pub(crate) const DEFAULT_USER: &str = "owner";
/// Minimum accepted passphrase length in ASCII bytes.
pub(crate) const MIN_PASSPHRASE_LEN: usize = 8;
/// Maximum accepted passphrase length in ASCII bytes.
pub(crate) const MAX_PASSPHRASE_LEN: usize = 128;
/// Failed unlocks allowed without a lockout.
pub(crate) const MAX_FREE_ATTEMPTS: u32 = 3;
/// First lockout duration once the free attempts are exhausted.
pub(crate) const BASE_LOCKOUT_MS: u64 = 30_000;
/// Upper bound on a single lockout, so repeated failures cannot lock out forever.
pub(crate) const MAX_LOCKOUT_MS: u64 = 300_000;
/// Idle time after which an unlocked session locks itself.
pub(crate) const IDLE_TIMEOUT_MS: u64 = 300_000;
/// Maximum number of auth events retained in the audit ring.
pub(crate) const MAX_AUDIT_EVENTS: usize = 32;

/// Policy violation returned when choosing a new passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassphraseError {
    TooShort,
    TooLong,
    Mismatch,
    NonAscii,
}

/// Error returned by state-machine transitions that are not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionError {
    /// The transition is not valid from the current state.
    InvalidState,
    /// Password submission is blocked by an active lockout.
    LockedOut { retry_after_ms: u64 },
    /// New passphrase failed policy validation.
    Passphrase(PassphraseError),
}

/// Result of a password-verification submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthOutcome {
    /// Verification succeeded and the session is now unlocked.
    Unlocked,
    /// Verification failed; `locked_until_ms` is non-zero when a lockout began.
    Failed { attempts: u32, locked_until_ms: u64 },
}

/// Why the session was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockReason {
    Explicit,
    IdleTimeout,
}

/// Kind of recorded authentication event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthEventKind {
    SetupCompleted,
    UnlockSucceeded,
    UnlockFailed { attempts: u32, locked_until_ms: u64 },
    Locked { reason: LockReason },
    LoggedOut,
}

/// One timestamped entry in the bounded auth audit ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthEvent {
    pub seq: u64,
    pub at_ms: u64,
    pub kind: AuthEventKind,
}

/// Login/session state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionState {
    FirstRunSetup,
    Login {
        attempts: u32,
        locked_until_ms: u64,
    },
    Unlocked {
        user: String,
        since_ms: u64,
    },
    /// Screen-locked / screen-saver state; password entry returns to `Unlocked`.
    Locked {
        since_ms: u64,
        attempts: u32,
        locked_until_ms: u64,
    },
}

/// Coarse state label for desktop UI rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionPhase {
    FirstRunSetup,
    Login,
    Unlocked,
    Locked,
}

/// App-visible snapshot of session state for the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionStatus {
    pub phase: SessionPhase,
    pub user: String,
    pub attempts: u32,
    pub locked_out: bool,
    pub retry_after_ms: u64,
    pub idle_remaining_ms: u64,
    /// Start of the current unlocked/locked period when applicable.
    pub state_since_ms: Option<u64>,
    pub last_event: Option<AuthEvent>,
    pub audit_len: usize,
}

/// Validate a new passphrase and its confirmation against the policy.
///
/// Checks run in order: ASCII-only, minimum length, maximum length, match.
pub(crate) fn validate_new_passphrase(
    passphrase: &str,
    confirm: &str,
) -> Result<(), PassphraseError> {
    if !passphrase.is_ascii() || !confirm.is_ascii() {
        return Err(PassphraseError::NonAscii);
    }
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(PassphraseError::TooShort);
    }
    if passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(PassphraseError::TooLong);
    }
    if passphrase != confirm {
        return Err(PassphraseError::Mismatch);
    }
    Ok(())
}

/// Deterministic lockout duration for a failed-attempt count.
///
/// The first [`MAX_FREE_ATTEMPTS`] failures return zero; later failures double
/// from [`BASE_LOCKOUT_MS`] and cap at [`MAX_LOCKOUT_MS`].
pub(crate) const fn lockout_ms_for_attempts(attempts: u32) -> u64 {
    if attempts <= MAX_FREE_ATTEMPTS {
        return 0;
    }
    let mut lockout = if BASE_LOCKOUT_MS < MAX_LOCKOUT_MS {
        BASE_LOCKOUT_MS
    } else {
        MAX_LOCKOUT_MS
    };
    let mut extra = attempts - MAX_FREE_ATTEMPTS - 1;
    while extra > 0 && lockout < MAX_LOCKOUT_MS {
        if lockout > MAX_LOCKOUT_MS / 2 {
            lockout = MAX_LOCKOUT_MS;
        } else {
            lockout = lockout.saturating_mul(2);
            extra -= 1;
        }
    }
    lockout
}

/// Deterministic login/session state holder.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    state: SessionState,
    user: String,
    now_ms: u64,
    last_activity_ms: u64,
    audit: VecDeque<AuthEvent>,
    next_seq: u64,
}

impl Session {
    /// Start the session in [`SessionState::FirstRunSetup`] at `now_ms`.
    pub(crate) fn new(now_ms: u64) -> Self {
        Self {
            state: SessionState::FirstRunSetup,
            user: String::from(DEFAULT_USER),
            now_ms,
            last_activity_ms: now_ms,
            audit: VecDeque::with_capacity(MAX_AUDIT_EVENTS),
            next_seq: 0,
        }
    }

    /// Current state.
    pub(crate) fn state(&self) -> &SessionState {
        &self.state
    }

    /// Recorded auth events, oldest first, at most [`MAX_AUDIT_EVENTS`].
    pub(crate) fn audit(&self) -> &VecDeque<AuthEvent> {
        &self.audit
    }

    /// Complete first-run setup with a validated passphrase.
    ///
    /// The caller is responsible for deriving and persisting the verifier with
    /// `vm_crypto` before calling this. On success the session is unlocked and a
    /// `SetupCompleted` event is recorded. The passphrase is never stored.
    pub(crate) fn complete_setup(
        &mut self,
        passphrase: &str,
        confirm: &str,
    ) -> Result<(), SessionError> {
        if !matches!(&self.state, SessionState::FirstRunSetup) {
            return Err(SessionError::InvalidState);
        }
        match validate_new_passphrase(passphrase, confirm) {
            Ok(()) => {
                let now = self.now_ms;
                let user = self.user.clone();
                self.last_activity_ms = now;
                self.state = SessionState::Unlocked {
                    user,
                    since_ms: now,
                };
                self.push_event(AuthEventKind::SetupCompleted);
                Ok(())
            }
            Err(err) => Err(SessionError::Passphrase(err)),
        }
    }

    /// Submit the boolean result of verifying a password with `vm_crypto`.
    ///
    /// Valid in `Login` and `Locked`. During an active lockout the submission is
    /// rejected without changing state, counting an attempt, or calling back
    /// into verification. A successful result unlocks the session and resets the
    /// attempt counter; a failed result increments attempts and applies the
    /// deterministic lockout described by [`lockout_ms_for_attempts`].
    pub(crate) fn submit_password(
        &mut self,
        password_ok: bool,
    ) -> Result<AuthOutcome, SessionError> {
        let (attempts, locked_until_ms, locked_since) = match &self.state {
            SessionState::Login {
                attempts,
                locked_until_ms,
            } => (*attempts, *locked_until_ms, None),
            SessionState::Locked {
                since_ms,
                attempts,
                locked_until_ms,
            } => (*attempts, *locked_until_ms, Some(*since_ms)),
            _ => return Err(SessionError::InvalidState),
        };
        if self.now_ms < locked_until_ms {
            return Err(SessionError::LockedOut {
                retry_after_ms: locked_until_ms - self.now_ms,
            });
        }
        if password_ok {
            let now = self.now_ms;
            let user = self.user.clone();
            self.last_activity_ms = now;
            self.state = SessionState::Unlocked {
                user,
                since_ms: now,
            };
            self.push_event(AuthEventKind::UnlockSucceeded);
            Ok(AuthOutcome::Unlocked)
        } else {
            let attempts = attempts.saturating_add(1);
            let lockout_ms = lockout_ms_for_attempts(attempts);
            let locked_until_ms = if lockout_ms == 0 {
                0
            } else {
                self.now_ms.saturating_add(lockout_ms)
            };
            self.state = match locked_since {
                Some(since_ms) => SessionState::Locked {
                    since_ms,
                    attempts,
                    locked_until_ms,
                },
                None => SessionState::Login {
                    attempts,
                    locked_until_ms,
                },
            };
            self.push_event(AuthEventKind::UnlockFailed {
                attempts,
                locked_until_ms,
            });
            Ok(AuthOutcome::Failed {
                attempts,
                locked_until_ms,
            })
        }
    }

    /// Explicitly lock an unlocked session and record the event at `now_ms`.
    pub(crate) fn lock(&mut self, now_ms: u64) -> Result<(), SessionError> {
        if !matches!(&self.state, SessionState::Unlocked { .. }) {
            return Err(SessionError::InvalidState);
        }
        let now = self.advance_clock(now_ms);
        self.state = SessionState::Locked {
            since_ms: now,
            attempts: 0,
            locked_until_ms: 0,
        };
        self.push_event(AuthEventKind::Locked {
            reason: LockReason::Explicit,
        });
        Ok(())
    }

    /// Log out from an unlocked session, returning to a fresh `Login` state.
    ///
    /// Not accepted from `Locked`, so logging out cannot clear an active lockout.
    pub(crate) fn logout(&mut self) -> Result<(), SessionError> {
        if !matches!(&self.state, SessionState::Unlocked { .. }) {
            return Err(SessionError::InvalidState);
        }
        self.state = SessionState::Login {
            attempts: 0,
            locked_until_ms: 0,
        };
        self.push_event(AuthEventKind::LoggedOut);
        Ok(())
    }

    /// Advance the session clock and apply the idle timeout while unlocked.
    ///
    /// Returns `true` when this call locked the session due to inactivity.
    pub(crate) fn tick(&mut self, now_ms: u64) -> bool {
        let now = self.advance_clock(now_ms);
        if !matches!(&self.state, SessionState::Unlocked { .. }) {
            return false;
        }
        if now.saturating_sub(self.last_activity_ms) < IDLE_TIMEOUT_MS {
            return false;
        }
        self.state = SessionState::Locked {
            since_ms: now,
            attempts: 0,
            locked_until_ms: 0,
        };
        self.push_event(AuthEventKind::Locked {
            reason: LockReason::IdleTimeout,
        });
        true
    }

    /// Record user activity at `now_ms`, refreshing the idle timer when unlocked.
    ///
    /// Activity arriving after the full idle interval still locks the session
    /// first instead of silently extending it.
    pub(crate) fn record_activity(&mut self, now_ms: u64) {
        let _ = self.tick(now_ms);
        if matches!(&self.state, SessionState::Unlocked { .. }) {
            self.last_activity_ms = self.now_ms;
        }
    }

    /// Whether password submission is currently blocked by a lockout.
    pub(crate) fn is_locked_out(&self) -> bool {
        self.lockout_remaining_ms() > 0
    }

    /// Remaining lockout time at the current internal clock, or zero.
    pub(crate) fn lockout_remaining_ms(&self) -> u64 {
        let locked_until_ms = match &self.state {
            SessionState::Login {
                locked_until_ms, ..
            }
            | SessionState::Locked {
                locked_until_ms, ..
            } => *locked_until_ms,
            _ => 0,
        };
        locked_until_ms.saturating_sub(self.now_ms)
    }

    /// Remaining idle time before an automatic lock, or zero when not unlocked.
    pub(crate) fn idle_remaining_ms(&self) -> u64 {
        match &self.state {
            SessionState::Unlocked { .. } => {
                IDLE_TIMEOUT_MS.saturating_sub(self.now_ms.saturating_sub(self.last_activity_ms))
            }
            _ => 0,
        }
    }

    /// Build an app-visible status summary for the desktop UI.
    pub(crate) fn status_summary(&self) -> SessionStatus {
        let (phase, attempts, retry_after_ms, state_since_ms) = match &self.state {
            SessionState::FirstRunSetup => (SessionPhase::FirstRunSetup, 0, 0, None),
            SessionState::Login {
                attempts,
                locked_until_ms,
            } => (
                SessionPhase::Login,
                *attempts,
                locked_until_ms.saturating_sub(self.now_ms),
                None,
            ),
            SessionState::Unlocked { since_ms, .. } => {
                (SessionPhase::Unlocked, 0, 0, Some(*since_ms))
            }
            SessionState::Locked {
                since_ms,
                attempts,
                locked_until_ms,
            } => (
                SessionPhase::Locked,
                *attempts,
                locked_until_ms.saturating_sub(self.now_ms),
                Some(*since_ms),
            ),
        };
        SessionStatus {
            phase,
            user: self.user.clone(),
            attempts,
            locked_out: retry_after_ms > 0,
            retry_after_ms,
            idle_remaining_ms: self.idle_remaining_ms(),
            state_since_ms,
            last_event: self.audit.back().copied(),
            audit_len: self.audit.len(),
        }
    }

    fn advance_clock(&mut self, now_ms: u64) -> u64 {
        if now_ms > self.now_ms {
            self.now_ms = now_ms;
        }
        self.now_ms
    }

    fn push_event(&mut self, kind: AuthEventKind) {
        if self.audit.len() >= MAX_AUDIT_EVENTS {
            let _ = self.audit.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.audit.push_back(AuthEvent {
            seq,
            at_ms: self.now_ms,
            kind,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    const GOOD_PASS: &str = "correct horse battery";

    fn unlocked_session(now_ms: u64) -> Session {
        let mut session = Session::new(now_ms);
        assert_eq!(session.complete_setup(GOOD_PASS, GOOD_PASS), Ok(()));
        session
    }

    #[test]
    fn passphrase_policy_validation() {
        assert_eq!(
            validate_new_passphrase("short", "short"),
            Err(PassphraseError::TooShort)
        );
        assert_eq!(
            validate_new_passphrase("", ""),
            Err(PassphraseError::TooShort)
        );

        let mut max = String::new();
        for _ in 0..MAX_PASSPHRASE_LEN {
            max.push('a');
        }
        assert_eq!(validate_new_passphrase(&max, &max), Ok(()));
        max.push('a');
        assert_eq!(
            validate_new_passphrase(&max, &max),
            Err(PassphraseError::TooLong)
        );

        assert_eq!(
            validate_new_passphrase("correct horse", "correct horsf"),
            Err(PassphraseError::Mismatch)
        );
        assert_eq!(
            validate_new_passphrase("pässwörd123", "pässwörd123"),
            Err(PassphraseError::NonAscii)
        );
        assert_eq!(
            validate_new_passphrase("correct horse", "correct hörse"),
            Err(PassphraseError::NonAscii)
        );
        assert_eq!(validate_new_passphrase(GOOD_PASS, GOOD_PASS), Ok(()));
    }

    #[test]
    fn first_run_setup_transitions_to_unlocked() {
        let mut session = Session::new(1_000);
        assert_eq!(session.state(), &SessionState::FirstRunSetup);
        assert_eq!(
            session.submit_password(true),
            Err(SessionError::InvalidState)
        );
        assert_eq!(session.lock(2_000), Err(SessionError::InvalidState));
        assert_eq!(session.logout(), Err(SessionError::InvalidState));

        assert_eq!(
            session.complete_setup("short", "short"),
            Err(SessionError::Passphrase(PassphraseError::TooShort))
        );
        assert_eq!(session.state(), &SessionState::FirstRunSetup);
        assert!(session.audit().is_empty());

        assert_eq!(session.complete_setup(GOOD_PASS, GOOD_PASS), Ok(()));
        assert_eq!(
            session.state(),
            &SessionState::Unlocked {
                user: String::from(DEFAULT_USER),
                since_ms: 1_000,
            }
        );
        assert_eq!(
            session.complete_setup(GOOD_PASS, GOOD_PASS),
            Err(SessionError::InvalidState)
        );
        assert_eq!(session.audit().len(), 1);
        assert_eq!(
            session
                .audit()
                .front()
                .map(|event| (event.seq, event.at_ms, event.kind)),
            Some((0, 1_000, AuthEventKind::SetupCompleted))
        );
    }

    #[test]
    fn lockout_is_deterministic_and_capped() {
        assert_eq!(lockout_ms_for_attempts(0), 0);
        assert_eq!(lockout_ms_for_attempts(1), 0);
        assert_eq!(lockout_ms_for_attempts(2), 0);
        assert_eq!(lockout_ms_for_attempts(MAX_FREE_ATTEMPTS), 0);
        assert_eq!(lockout_ms_for_attempts(4), BASE_LOCKOUT_MS);
        assert_eq!(lockout_ms_for_attempts(5), BASE_LOCKOUT_MS * 2);
        assert_eq!(lockout_ms_for_attempts(6), BASE_LOCKOUT_MS * 4);
        assert_eq!(lockout_ms_for_attempts(7), 240_000);
        assert_eq!(lockout_ms_for_attempts(8), MAX_LOCKOUT_MS);
        assert_eq!(lockout_ms_for_attempts(64), MAX_LOCKOUT_MS);
        assert_eq!(lockout_ms_for_attempts(u32::MAX), MAX_LOCKOUT_MS);

        let mut session = unlocked_session(0);
        let mut now = 1_000;
        assert_eq!(session.lock(now), Ok(()));
        for expected_attempt in 1u32..=3 {
            assert_eq!(
                session.submit_password(false),
                Ok(AuthOutcome::Failed {
                    attempts: expected_attempt,
                    locked_until_ms: 0,
                })
            );
            assert!(!session.is_locked_out());
        }

        assert_eq!(
            session.submit_password(false),
            Ok(AuthOutcome::Failed {
                attempts: 4,
                locked_until_ms: now + BASE_LOCKOUT_MS,
            })
        );
        assert!(session.is_locked_out());
        assert_eq!(session.lockout_remaining_ms(), BASE_LOCKOUT_MS);

        let _ = session.tick(now + BASE_LOCKOUT_MS - 1);
        assert_eq!(
            session.submit_password(true),
            Err(SessionError::LockedOut { retry_after_ms: 1 })
        );
        assert!(matches!(
            &session.state,
            SessionState::Locked { attempts: 4, .. }
        ));

        now += BASE_LOCKOUT_MS;
        let _ = session.tick(now);
        assert!(!session.is_locked_out());
        assert_eq!(
            session.submit_password(false),
            Ok(AuthOutcome::Failed {
                attempts: 5,
                locked_until_ms: now + BASE_LOCKOUT_MS * 2,
            })
        );

        // Keep failing after each lockout expires; the delay caps and never
        // becomes permanent.
        let mut last_lockout = BASE_LOCKOUT_MS * 2;
        for attempts in 6u32..=12 {
            now = now.saturating_add(last_lockout);
            let _ = session.tick(now);
            assert!(!session.is_locked_out());
            let expected = lockout_ms_for_attempts(attempts);
            assert_eq!(
                session.submit_password(false),
                Ok(AuthOutcome::Failed {
                    attempts,
                    locked_until_ms: now + expected,
                })
            );
            last_lockout = expected;
        }
        assert_eq!(last_lockout, MAX_LOCKOUT_MS);
        assert_eq!(session.lockout_remaining_ms(), MAX_LOCKOUT_MS);

        // Successful verification after expiry unlocks and resets attempts.
        now = now.saturating_add(MAX_LOCKOUT_MS);
        let _ = session.tick(now);
        assert_eq!(session.submit_password(true), Ok(AuthOutcome::Unlocked));
        assert_eq!(
            session.state(),
            &SessionState::Unlocked {
                user: String::from(DEFAULT_USER),
                since_ms: now,
            }
        );
        assert!(!session.is_locked_out());
        assert_eq!(session.lock(now + 10), Ok(()));
        assert_eq!(
            session.submit_password(false),
            Ok(AuthOutcome::Failed {
                attempts: 1,
                locked_until_ms: 0,
            })
        );
    }

    #[test]
    fn idle_timeout_locks_and_activity_extends() {
        let mut session = unlocked_session(0);
        assert_eq!(session.idle_remaining_ms(), IDLE_TIMEOUT_MS);
        assert!(!session.tick(IDLE_TIMEOUT_MS - 1));
        assert_eq!(session.idle_remaining_ms(), 1);

        session.record_activity(IDLE_TIMEOUT_MS - 1);
        assert_eq!(session.idle_remaining_ms(), IDLE_TIMEOUT_MS);
        assert!(!session.tick(IDLE_TIMEOUT_MS - 1 + IDLE_TIMEOUT_MS - 1));

        let lock_at = IDLE_TIMEOUT_MS - 1 + IDLE_TIMEOUT_MS;
        assert!(session.tick(lock_at));
        assert_eq!(
            session.state(),
            &SessionState::Locked {
                since_ms: lock_at,
                attempts: 0,
                locked_until_ms: 0,
            }
        );
        assert!(!session.tick(lock_at + 10_000));
        assert_eq!(
            session
                .audit()
                .back()
                .map(|event| (event.at_ms, event.kind)),
            Some((
                lock_at,
                AuthEventKind::Locked {
                    reason: LockReason::IdleTimeout,
                },
            ))
        );
        assert_eq!(session.audit().len(), 2);
        assert_eq!(session.idle_remaining_ms(), 0);

        assert_eq!(session.submit_password(true), Ok(AuthOutcome::Unlocked));
        let unlocked_at = lock_at + 10_000;
        assert!(matches!(
            &session.state,
            SessionState::Unlocked { since_ms, .. } if *since_ms == unlocked_at
        ));
        let activity_time = unlocked_at + IDLE_TIMEOUT_MS;
        session.record_activity(activity_time);
        assert!(matches!(
            &session.state,
            SessionState::Locked { since_ms, .. } if *since_ms == activity_time
        ));
        assert_eq!(session.audit().len(), 4);
    }

    #[test]
    fn logout_and_login_flow() {
        let mut session = unlocked_session(100);
        let _ = session.tick(5_100);
        assert_eq!(session.logout(), Ok(()));
        assert_eq!(
            session.state(),
            &SessionState::Login {
                attempts: 0,
                locked_until_ms: 0,
            }
        );
        assert_eq!(
            session
                .audit()
                .back()
                .map(|event| (event.at_ms, event.kind)),
            Some((5_100, AuthEventKind::LoggedOut))
        );
        assert_eq!(session.logout(), Err(SessionError::InvalidState));
        assert_eq!(session.lock(6_000), Err(SessionError::InvalidState));

        assert_eq!(
            session.submit_password(false),
            Ok(AuthOutcome::Failed {
                attempts: 1,
                locked_until_ms: 0,
            })
        );
        assert_eq!(session.submit_password(true), Ok(AuthOutcome::Unlocked));
        assert_eq!(
            session.state(),
            &SessionState::Unlocked {
                user: String::from(DEFAULT_USER),
                since_ms: 5_100,
            }
        );

        assert_eq!(session.lock(5_200), Ok(()));
        assert_eq!(session.logout(), Err(SessionError::InvalidState));
    }

    #[test]
    fn audit_ring_is_bounded_and_sequenced() {
        let mut session = unlocked_session(0);
        let mut now = 1_000;
        let mut total_events = 1u64;
        for _ in 0..20 {
            let _ = session.tick(now);
            assert_eq!(session.lock(now), Ok(()));
            assert_eq!(session.submit_password(true), Ok(AuthOutcome::Unlocked));
            total_events += 2;
            now += 1_000;
        }
        assert_eq!(session.audit().len(), MAX_AUDIT_EVENTS);
        let events: Vec<AuthEvent> = session.audit().iter().copied().collect();
        assert_eq!(events.len(), MAX_AUDIT_EVENTS);
        let first_seq = total_events - MAX_AUDIT_EVENTS as u64;
        assert_eq!(events.first().map(|event| event.seq), Some(first_seq));
        assert_eq!(events.last().map(|event| event.seq), Some(total_events - 1));
        let mut previous_at = 0u64;
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event.seq, first_seq + index as u64);
            assert!(event.at_ms >= previous_at);
            previous_at = event.at_ms;
        }
        let status = session.status_summary();
        assert_eq!(status.phase, SessionPhase::Unlocked);
        assert_eq!(status.audit_len, MAX_AUDIT_EVENTS);
        assert_eq!(
            status.last_event.map(|event| event.kind),
            Some(AuthEventKind::UnlockSucceeded)
        );
        assert_eq!(
            status.last_event.map(|event| event.seq),
            Some(total_events - 1)
        );
    }

    #[test]
    fn status_summary_reports_ui_fields() {
        let mut session = Session::new(500);
        let status = session.status_summary();
        assert_eq!(status.phase, SessionPhase::FirstRunSetup);
        assert_eq!(status.user, DEFAULT_USER);
        assert_eq!(status.attempts, 0);
        assert!(!status.locked_out);
        assert_eq!(status.retry_after_ms, 0);
        assert_eq!(status.idle_remaining_ms, 0);
        assert_eq!(status.state_since_ms, None);
        assert_eq!(status.last_event, None);
        assert_eq!(status.audit_len, 0);

        assert_eq!(session.complete_setup(GOOD_PASS, GOOD_PASS), Ok(()));
        let status = session.status_summary();
        assert_eq!(status.phase, SessionPhase::Unlocked);
        assert_eq!(status.user, DEFAULT_USER);
        assert_eq!(status.idle_remaining_ms, IDLE_TIMEOUT_MS);
        assert_eq!(status.state_since_ms, Some(500));
        assert_eq!(
            status.last_event.map(|event| event.kind),
            Some(AuthEventKind::SetupCompleted)
        );

        let _ = session.tick(1_500);
        assert_eq!(session.logout(), Ok(()));
        for expected_attempt in 1u32..=3 {
            assert_eq!(
                session.submit_password(false),
                Ok(AuthOutcome::Failed {
                    attempts: expected_attempt,
                    locked_until_ms: 0,
                })
            );
        }
        let locked_until = 1_500 + BASE_LOCKOUT_MS;
        assert_eq!(
            session.submit_password(false),
            Ok(AuthOutcome::Failed {
                attempts: 4,
                locked_until_ms: locked_until,
            })
        );
        let status = session.status_summary();
        assert_eq!(status.phase, SessionPhase::Login);
        assert_eq!(status.attempts, 4);
        assert!(status.locked_out);
        assert_eq!(status.retry_after_ms, BASE_LOCKOUT_MS);
        assert_eq!(status.idle_remaining_ms, 0);
        assert_eq!(status.state_since_ms, None);
        assert_eq!(status.audit_len, 6);
        assert_eq!(
            status.last_event.map(|event| event.kind),
            Some(AuthEventKind::UnlockFailed {
                attempts: 4,
                locked_until_ms: locked_until,
            })
        );
    }
}
