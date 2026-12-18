//! Approval binding contexts, dispatch rechecks, and deterministic receipts.

use crate::plan::ValidatedPlan;
use crate::types::{Digest, DigestWriter, IntentError, Name, PrincipalId, Rights};

/// Maximum input versions bound into one approval context.
pub const MAX_INPUT_VERSIONS: usize = 4;

/// One pinned input name and version bound into an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputVersion {
    name: Name,
    version: u64,
}

impl InputVersion {
    /// Construct a non-zero input version pin.
    pub fn new(name: Name, version: u64) -> Result<Self, IntentError> {
        if version == 0 {
            return Err(IntentError::InvalidInputVersions);
        }
        Ok(Self { name, version })
    }
}

/// Values bound by an approval at preview time and rechecked at dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalContext {
    /// Digest of the effectful payload to execute.
    pub payload_digest: Digest,
    /// Destination identity.
    pub destination: Name,
    /// Canonical digest of the pinned current input versions.
    pub inputs_digest: Digest,
    /// Absolute expiry tick (exclusive).
    pub expires_at_tick: u64,
    /// Policy version current when approved.
    pub policy_version: u32,
}

impl ApprovalContext {
    /// Build a context and digest the current input versions.
    pub fn new(
        payload_digest: Digest,
        destination: Name,
        inputs: &[InputVersion],
        expires_at_tick: u64,
        policy_version: u32,
    ) -> Result<Self, IntentError> {
        if inputs.len() > MAX_INPUT_VERSIONS || expires_at_tick == 0 || policy_version == 0 {
            return Err(IntentError::InvalidApprovalContext);
        }
        let mut index = 0usize;
        while index < inputs.len() {
            let mut other = index + 1;
            while other < inputs.len() {
                if inputs[index].name == inputs[other].name {
                    return Err(IntentError::InvalidInputVersions);
                }
                other += 1;
            }
            index += 1;
        }
        let mut writer = DigestWriter::new(b"auxos.intent.inputs.v1\0");
        writer.u8(inputs.len() as u8);
        for input in inputs {
            writer.bytes(input.name.as_bytes());
            writer.u64(input.version);
        }
        Ok(Self {
            payload_digest,
            destination,
            inputs_digest: writer.finish(),
            expires_at_tick,
            policy_version,
        })
    }
}

/// Approval bound to plan digest, payload, destination, input versions, expiry, and policy version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    plan_digest: Digest,
    payload_digest: Digest,
    destination: Name,
    inputs_digest: Digest,
    expires_at_tick: u64,
    policy_version: u32,
    approver: PrincipalId,
    binding_digest: Digest,
}

impl Approval {
    /// Bind an approval to a validated plan and current approval context.
    pub fn grant(
        validated: &ValidatedPlan,
        context: &ApprovalContext,
        approver: PrincipalId,
    ) -> Result<Self, IntentError> {
        if approver == 0 {
            return Err(IntentError::ApprovalPrincipalInvalid);
        }
        if context.expires_at_tick == 0 || context.policy_version == 0 {
            return Err(IntentError::InvalidApprovalContext);
        }
        let binding_digest = compute_binding_digest(
            validated.digest(),
            context.payload_digest,
            context.destination,
            context.inputs_digest,
            context.expires_at_tick,
            context.policy_version,
            approver,
        );
        Ok(Self {
            plan_digest: validated.digest(),
            payload_digest: context.payload_digest,
            destination: context.destination,
            inputs_digest: context.inputs_digest,
            expires_at_tick: context.expires_at_tick,
            policy_version: context.policy_version,
            approver,
            binding_digest,
        })
    }

    /// Canonical approval binding digest.
    pub const fn digest(&self) -> Digest {
        self.binding_digest
    }

    /// Bound canonical plan digest.
    pub const fn plan_digest(&self) -> Digest {
        self.plan_digest
    }

    /// Approved approver principal.
    pub const fn approver(&self) -> PrincipalId {
        self.approver
    }

    /// Bound expiry tick.
    pub const fn expires_at_tick(&self) -> u64 {
        self.expires_at_tick
    }

    /// Bound policy version.
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// Recheck every bound value at the dispatch boundary.
    pub fn verify_dispatch(
        &self,
        validated: &ValidatedPlan,
        current: &ApprovalContext,
        now_tick: u64,
    ) -> Result<(), IntentError> {
        let expected = compute_binding_digest(
            self.plan_digest,
            self.payload_digest,
            self.destination,
            self.inputs_digest,
            self.expires_at_tick,
            self.policy_version,
            self.approver,
        );
        if expected != self.binding_digest {
            return Err(IntentError::ApprovalTampered);
        }
        if self.approver == 0 {
            return Err(IntentError::ApprovalPrincipalInvalid);
        }
        if now_tick >= self.expires_at_tick {
            return Err(IntentError::ApprovalExpired);
        }
        if self.plan_digest != validated.digest() {
            return Err(IntentError::ApprovalPlanMismatch);
        }
        if self.payload_digest != current.payload_digest {
            return Err(IntentError::ApprovalPayloadMismatch);
        }
        if self.destination != current.destination {
            return Err(IntentError::ApprovalDestinationMismatch);
        }
        if self.inputs_digest != current.inputs_digest {
            return Err(IntentError::ApprovalInputsMismatch);
        }
        if self.policy_version != current.policy_version {
            return Err(IntentError::ApprovalPolicyMismatch);
        }
        if self.expires_at_tick != current.expires_at_tick {
            return Err(IntentError::ApprovalExpiryMismatch);
        }
        Ok(())
    }
}

fn compute_binding_digest(
    plan_digest: Digest,
    payload_digest: Digest,
    destination: Name,
    inputs_digest: Digest,
    expires_at_tick: u64,
    policy_version: u32,
    approver: PrincipalId,
) -> Digest {
    let mut writer = DigestWriter::new(b"auxos.intent.approval.v1\0");
    writer.bytes(plan_digest.as_bytes());
    writer.bytes(payload_digest.as_bytes());
    writer.bytes(destination.as_bytes());
    writer.bytes(inputs_digest.as_bytes());
    writer.u64(expires_at_tick);
    writer.u32(policy_version);
    writer.u32(approver);
    writer.finish()
}

/// Immutable success record of one approved, validated task execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    plan_digest: Digest,
    approval_digest: Digest,
    payload_digest: Digest,
    destination: Name,
    inputs_digest: Digest,
    rights: Rights,
    spent: u32,
    ticks: u32,
    policy_version: u32,
    completed_at_tick: u64,
    sealed_digest: Digest,
}

impl Receipt {
    /// Canonical plan digest that produced this receipt.
    pub const fn plan_digest(&self) -> Digest {
        self.plan_digest
    }

    /// Approval binding digest presented at dispatch.
    pub const fn approval_digest(&self) -> Digest {
        self.approval_digest
    }

    /// Payload digest presented at dispatch.
    pub const fn payload_digest(&self) -> Digest {
        self.payload_digest
    }

    /// Destination identity.
    pub const fn destination(&self) -> Name {
        self.destination
    }

    /// Input versions digest.
    pub const fn inputs_digest(&self) -> Digest {
        self.inputs_digest
    }

    /// Effective rights exercised by the plan.
    pub const fn rights(&self) -> Rights {
        self.rights
    }

    /// Spend credits charged by the validated plan.
    pub const fn spent(&self) -> u32 {
        self.spent
    }

    /// Estimated ticks exercised by the validated plan.
    pub const fn ticks(&self) -> u32 {
        self.ticks
    }

    /// Policy version bound at approval.
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// Execution completion tick.
    pub const fn completed_at_tick(&self) -> u64 {
        self.completed_at_tick
    }

    /// Sealed canonical receipt digest used as policy-proposal evidence.
    pub const fn digest(&self) -> Digest {
        self.sealed_digest
    }
}

fn seal_receipt(receipt: &Receipt) -> Digest {
    let mut writer = DigestWriter::new(b"auxos.intent.receipt.v1\0");
    writer.bytes(receipt.plan_digest.as_bytes());
    writer.bytes(receipt.approval_digest.as_bytes());
    writer.bytes(receipt.payload_digest.as_bytes());
    writer.bytes(receipt.destination.as_bytes());
    writer.bytes(receipt.inputs_digest.as_bytes());
    writer.u16(receipt.rights.bits());
    writer.u32(receipt.spent);
    writer.u32(receipt.ticks);
    writer.u32(receipt.policy_version);
    writer.u64(receipt.completed_at_tick);
    writer.finish()
}

/// Execute an approved validated plan at the dispatch boundary and return a sealed receipt.
///
/// The function takes no mutable authority or policy state: a successful receipt cannot
/// widen grants or standing policies.
pub fn execute_approved_plan(
    validated: &ValidatedPlan,
    approval: &Approval,
    current: &ApprovalContext,
    now_tick: u64,
) -> Result<Receipt, IntentError> {
    approval.verify_dispatch(validated, current, now_tick)?;
    let summary = validated.summary();
    let mut receipt = Receipt {
        plan_digest: validated.digest(),
        approval_digest: approval.digest(),
        payload_digest: current.payload_digest,
        destination: current.destination,
        inputs_digest: current.inputs_digest,
        rights: validated.required_rights(),
        spent: summary.total_spend,
        ticks: summary.total_ticks,
        policy_version: current.policy_version,
        completed_at_tick: now_tick,
        sealed_digest: Digest::default(),
    };
    receipt.sealed_digest = seal_receipt(&receipt);
    Ok(receipt)
}
