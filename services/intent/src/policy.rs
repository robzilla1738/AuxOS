//! Bounded standing policies: explicit scope, expiry, rate, and budget limits.
//!
//! A successful receipt can supply evidence for a proposal, but never installs or
//! widens authority itself; installation requires an explicit approval bound to that
//! exact proposal digest, and successful redemptions only consume limits.

use crate::approval::Receipt;
use crate::types::{Digest, DigestWriter, IntentError, Name, PrincipalId, Privacy, Rights};

/// Maximum simultaneously installed standing policies.
pub const MAX_POLICIES: usize = 8;

/// Standing policy slot identifier (`1..=MAX_POLICIES`).
pub type PolicyId = u16;

/// Explicit scope a standing policy may authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyScope {
    /// Rights subset the policy may authorize.
    pub rights: Rights,
    /// Exact destination identity the policy is limited to.
    pub destination: Name,
    /// Maximum permitted data exposure.
    pub max_privacy: Privacy,
}

/// Explicit expiry, rate, and budget bounds of a standing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyLimits {
    /// Absolute expiry tick (exclusive).
    pub expires_at_tick: u64,
    /// Maximum successful uses per rate window.
    pub rate_limit: u16,
    /// Length of one rate window in ticks.
    pub rate_window_ticks: u64,
    /// Maximum cumulative spend credits.
    pub budget_limit: u32,
}

/// Inactive evidence-backed proposal for a standing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyProposal {
    scope: PolicyScope,
    limits: PolicyLimits,
    evidence_receipt_digest: Digest,
    issued_at_tick: u64,
    digest: Digest,
}

impl PolicyProposal {
    /// Proposed explicit scope.
    pub const fn scope(&self) -> PolicyScope {
        self.scope
    }

    /// Proposed explicit limits.
    pub const fn limits(&self) -> PolicyLimits {
        self.limits
    }

    /// Digest of the successful receipt used as performance evidence.
    pub const fn evidence_receipt_digest(&self) -> Digest {
        self.evidence_receipt_digest
    }

    /// Proposal creation tick.
    pub const fn issued_at_tick(&self) -> u64 {
        self.issued_at_tick
    }

    /// Canonical proposal digest bound by `PolicyApproval`.
    pub const fn digest(&self) -> Digest {
        self.digest
    }
}

/// Explicit approval bound to one exact policy proposal digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyApproval {
    proposal_digest: Digest,
    approver: PrincipalId,
    expires_at_tick: u64,
    binding_digest: Digest,
}

impl PolicyApproval {
    /// Grant an explicit approval for one proposal.
    pub fn grant(
        proposal: &PolicyProposal,
        approver: PrincipalId,
        expires_at_tick: u64,
        now_tick: u64,
    ) -> Result<Self, IntentError> {
        if approver == 0 {
            return Err(IntentError::PolicyApprovalPrincipalInvalid);
        }
        if expires_at_tick <= now_tick {
            return Err(IntentError::PolicyApprovalExpired);
        }
        let binding_digest =
            compute_policy_approval_digest(proposal.digest, approver, expires_at_tick);
        Ok(Self {
            proposal_digest: proposal.digest,
            approver,
            expires_at_tick,
            binding_digest,
        })
    }

    /// Bound proposal digest.
    pub const fn proposal_digest(&self) -> Digest {
        self.proposal_digest
    }

    /// Approving principal.
    pub const fn approver(&self) -> PrincipalId {
        self.approver
    }

    /// Approval expiry tick (exclusive).
    pub const fn expires_at_tick(&self) -> u64 {
        self.expires_at_tick
    }
}

/// Installed bounded standing policy with monotonic usage counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandingPolicy {
    id: PolicyId,
    version: u32,
    scope: PolicyScope,
    limits: PolicyLimits,
    evidence_receipt_digest: Digest,
    issued_at_tick: u64,
    activated_at_tick: u64,
    window_started_tick: u64,
    rate_used: u16,
    budget_used: u32,
    last_used_tick: u64,
    active: bool,
}

impl StandingPolicy {
    /// Policy slot identifier.
    pub const fn id(&self) -> PolicyId {
        self.id
    }

    /// Policy version (starts at `1`; successful work never changes it upward).
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Explicit scope (immutable after installation).
    pub const fn scope(&self) -> PolicyScope {
        self.scope
    }

    /// Explicit limits (immutable after installation).
    pub const fn limits(&self) -> PolicyLimits {
        self.limits
    }

    /// Evidence receipt digest from the proposal.
    pub const fn evidence_receipt_digest(&self) -> Digest {
        self.evidence_receipt_digest
    }

    /// Whether the policy is still active.
    pub const fn active(&self) -> bool {
        self.active
    }

    /// Successful uses consumed in the current rate window.
    pub const fn rate_used(&self) -> u16 {
        self.rate_used
    }

    /// Spend credits consumed cumulatively.
    pub const fn budget_used(&self) -> u32 {
        self.budget_used
    }

    /// Last successful use tick.
    pub const fn last_used_tick(&self) -> u64 {
        self.last_used_tick
    }

    /// Current rate-window start tick.
    pub const fn window_started_tick(&self) -> u64 {
        self.window_started_tick
    }
}

/// Request to redeem a standing policy for one bounded use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyUse {
    /// Requested rights.
    pub rights: Rights,
    /// Requested destination identity.
    pub destination: Name,
    /// Requested data exposure.
    pub privacy: Privacy,
    /// Requested spend credits.
    pub spend: u32,
}

/// Result of a successful standing-policy redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyUseReceipt {
    /// Policy id used.
    pub policy_id: PolicyId,
    /// Policy version used.
    pub policy_version: u32,
    /// Authorized rights.
    pub rights: Rights,
    /// Spend credits charged.
    pub spend: u32,
    /// Cumulative rate count after this use.
    pub rate_used: u16,
    /// Cumulative budget used after this use.
    pub budget_used: u32,
    /// Tick of this use.
    pub used_at_tick: u64,
    /// Current rate window start after this use.
    pub window_started_tick: u64,
}

fn validate_policy_parts(
    scope: PolicyScope,
    limits: PolicyLimits,
    now_tick: u64,
) -> Result<(), IntentError> {
    if scope.rights.is_empty()
        || limits.expires_at_tick <= now_tick
        || limits.rate_limit == 0
        || limits.rate_window_ticks == 0
        || limits.budget_limit == 0
    {
        return Err(IntentError::InvalidPolicy);
    }
    Ok(())
}

fn compute_proposal_digest(
    scope: PolicyScope,
    limits: PolicyLimits,
    evidence_receipt_digest: Digest,
    issued_at_tick: u64,
) -> Digest {
    let mut writer = DigestWriter::new(b"auxos.intent.policy-proposal.v1\0");
    writer.u16(scope.rights.bits());
    writer.bytes(scope.destination.as_bytes());
    writer.u8(scope.max_privacy.code());
    writer.u64(limits.expires_at_tick);
    writer.u16(limits.rate_limit);
    writer.u64(limits.rate_window_ticks);
    writer.u32(limits.budget_limit);
    writer.bytes(evidence_receipt_digest.as_bytes());
    writer.u64(issued_at_tick);
    writer.finish()
}

/// Turn a successful sealed receipt into an inactive, explicit policy proposal.
///
/// This never installs or widens any authority; installation requires a separate
/// `PolicyApproval` bound to the returned proposal digest.
pub fn propose_policy_from_receipt(
    receipt: &Receipt,
    scope: PolicyScope,
    limits: PolicyLimits,
    now_tick: u64,
) -> Result<PolicyProposal, IntentError> {
    validate_policy_parts(scope, limits, now_tick)?;
    let evidence_receipt_digest = receipt.digest();
    let digest = compute_proposal_digest(scope, limits, evidence_receipt_digest, now_tick);
    Ok(PolicyProposal {
        scope,
        limits,
        evidence_receipt_digest,
        issued_at_tick: now_tick,
        digest,
    })
}

fn compute_policy_approval_digest(
    proposal_digest: Digest,
    approver: PrincipalId,
    expires_at_tick: u64,
) -> Digest {
    let mut writer = DigestWriter::new(b"auxos.intent.policy-approval.v1\0");
    writer.bytes(proposal_digest.as_bytes());
    writer.u32(approver);
    writer.u64(expires_at_tick);
    writer.finish()
}

/// Fixed-capacity store of installed standing policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStore {
    policies: [Option<StandingPolicy>; MAX_POLICIES],
    installed_proposals: [Option<Digest>; MAX_POLICIES],
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyStore {
    /// Empty policy store.
    pub const fn new() -> Self {
        Self {
            policies: [None; MAX_POLICIES],
            installed_proposals: [None; MAX_POLICIES],
        }
    }

    /// Install a proposal after verifying an explicit approval bound to its exact digest.
    pub fn install(
        &mut self,
        proposal: &PolicyProposal,
        approval: &PolicyApproval,
        now_tick: u64,
    ) -> Result<PolicyId, IntentError> {
        if approval.approver == 0 {
            return Err(IntentError::PolicyApprovalPrincipalInvalid);
        }
        let expected = compute_policy_approval_digest(
            approval.proposal_digest,
            approval.approver,
            approval.expires_at_tick,
        );
        if expected != approval.binding_digest {
            return Err(IntentError::PolicyApprovalMismatch);
        }
        if now_tick >= approval.expires_at_tick {
            return Err(IntentError::PolicyApprovalExpired);
        }
        if approval.proposal_digest != proposal.digest {
            return Err(IntentError::PolicyApprovalMismatch);
        }
        if now_tick < proposal.issued_at_tick {
            return Err(IntentError::PolicyClockRegression);
        }
        if now_tick >= proposal.limits.expires_at_tick {
            return Err(IntentError::PolicyExpired);
        }
        let mut used_index = 0usize;
        while used_index < MAX_POLICIES {
            if let Some(used) = self.installed_proposals[used_index]
                && used == proposal.digest
            {
                return Err(IntentError::PolicyAlreadyInstalled);
            }
            used_index += 1;
        }
        let mut slot = 0usize;
        while slot < MAX_POLICIES {
            if self.policies[slot].is_none() {
                let id = (slot + 1) as PolicyId;
                self.installed_proposals[slot] = Some(proposal.digest);
                self.policies[slot] = Some(StandingPolicy {
                    id,
                    version: 1,
                    scope: proposal.scope,
                    limits: proposal.limits,
                    evidence_receipt_digest: proposal.evidence_receipt_digest,
                    issued_at_tick: proposal.issued_at_tick,
                    activated_at_tick: now_tick,
                    window_started_tick: now_tick,
                    rate_used: 0,
                    budget_used: 0,
                    last_used_tick: now_tick,
                    active: true,
                });
                return Ok(id);
            }
            slot += 1;
        }
        Err(IntentError::PolicyLimitReached)
    }

    /// Inspect an installed policy.
    pub fn policy(&self, id: PolicyId) -> Option<&StandingPolicy> {
        if id == 0 || id as usize > MAX_POLICIES {
            return None;
        }
        self.policies[(id - 1) as usize].as_ref()
    }

    /// Authorize one bounded use, consuming rate and budget limits on success.
    pub fn authorize(
        &mut self,
        id: PolicyId,
        request: PolicyUse,
        now_tick: u64,
    ) -> Result<PolicyUseReceipt, IntentError> {
        if id == 0 || id as usize > MAX_POLICIES {
            return Err(IntentError::PolicyNotFound);
        }
        let Some(policy) = self.policies[(id - 1) as usize].as_mut() else {
            return Err(IntentError::PolicyNotFound);
        };
        if !policy.active {
            return Err(IntentError::PolicyRevoked);
        }
        if now_tick < policy.last_used_tick || now_tick < policy.activated_at_tick {
            return Err(IntentError::PolicyClockRegression);
        }
        if now_tick >= policy.limits.expires_at_tick {
            return Err(IntentError::PolicyExpired);
        }
        if !policy.scope.rights.contains(request.rights)
            || request.destination != policy.scope.destination
            || request.privacy.rank() > policy.scope.max_privacy.rank()
        {
            return Err(IntentError::PolicyOutOfScope);
        }
        let window_end = policy
            .window_started_tick
            .checked_add(policy.limits.rate_window_ticks);
        let rolled = match window_end {
            Some(end) => now_tick >= end,
            None => false,
        };
        if rolled {
            policy.window_started_tick = now_tick;
            policy.rate_used = 0;
        }
        if policy.rate_used >= policy.limits.rate_limit {
            return Err(IntentError::PolicyRateLimited);
        }
        let Some(new_budget) = policy.budget_used.checked_add(request.spend) else {
            return Err(IntentError::PolicyBudgetExceeded);
        };
        if new_budget > policy.limits.budget_limit {
            return Err(IntentError::PolicyBudgetExceeded);
        }
        policy.rate_used += 1;
        policy.budget_used = new_budget;
        policy.last_used_tick = now_tick;
        Ok(PolicyUseReceipt {
            policy_id: policy.id,
            policy_version: policy.version,
            rights: request.rights,
            spend: request.spend,
            rate_used: policy.rate_used,
            budget_used: policy.budget_used,
            used_at_tick: now_tick,
            window_started_tick: policy.window_started_tick,
        })
    }

    /// Revoke an active policy; usage after revocation is rejected.
    pub fn revoke(&mut self, id: PolicyId) -> Result<(), IntentError> {
        if id == 0 || id as usize > MAX_POLICIES {
            return Err(IntentError::PolicyNotFound);
        }
        let Some(policy) = self.policies[(id - 1) as usize].as_mut() else {
            return Err(IntentError::PolicyNotFound);
        };
        if !policy.active {
            return Err(IntentError::PolicyRevoked);
        }
        policy.active = false;
        Ok(())
    }
}
