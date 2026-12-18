//! AuxOS Release 3 collaboration service (`SHARE`, `services/collaboration`).
//!
//! Implements fixed-capacity per-person document views, shared branches, deterministic
//! sequence-CRDT text convergence, explicit three-way merges that present field conflicts,
//! local-only approvals, and designated external commit ownership with pending-effect
//! reconciliation before reassignment.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub mod crdt;
pub mod merge;
pub mod service;

pub use auxos_identity_service::PrincipalId;
pub use crdt::*;
pub use merge::*;
pub use service::*;

/// Errors returned by the collaboration service and its merge/CRDT primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollabError {
    InvalidArgument,
    InvalidPrincipal,
    BranchNotFound,
    BranchLimitReached,
    ViewNotFound,
    ViewLimitReached,
    ViewNotOwned,
    NotMember,
    MemberExists,
    MemberNotFound,
    MemberLimitReached,
    InsufficientRights,
    OwnerMustBeTransferred,
    InvalidIndex,
    InvalidOperation,
    IdCollision,
    DocumentFull,
    InvalidField,
    FieldLimitReached,
    BufferTooSmall,
    CounterExhausted,
    ApprovalLimitReached,
    ImportedApprovalRejected,
    ApprovalNotFound,
    ApprovalMismatch,
    ApprovalExpired,
    ApprovalUsed,
    ApproverUnauthorized,
    NotCommitOwner,
    NotEligibleOwner,
    PendingEffectsUnreconciled,
    EffectNotFound,
    EffectAlreadyReconciled,
    EffectLimitReached,
    CommitNotFound,
    CommitLimitReached,
}

impl fmt::Display for CollabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidArgument => "invalid_argument",
            Self::InvalidPrincipal => "invalid_principal",
            Self::BranchNotFound => "branch_not_found",
            Self::BranchLimitReached => "branch_limit_reached",
            Self::ViewNotFound => "view_not_found",
            Self::ViewLimitReached => "view_limit_reached",
            Self::ViewNotOwned => "view_not_owned",
            Self::NotMember => "not_member",
            Self::MemberExists => "member_exists",
            Self::MemberNotFound => "member_not_found",
            Self::MemberLimitReached => "member_limit_reached",
            Self::InsufficientRights => "insufficient_rights",
            Self::OwnerMustBeTransferred => "owner_must_be_transferred",
            Self::InvalidIndex => "invalid_index",
            Self::InvalidOperation => "invalid_operation",
            Self::IdCollision => "id_collision",
            Self::DocumentFull => "document_full",
            Self::InvalidField => "invalid_field",
            Self::FieldLimitReached => "field_limit_reached",
            Self::BufferTooSmall => "buffer_too_small",
            Self::CounterExhausted => "counter_exhausted",
            Self::ApprovalLimitReached => "approval_limit_reached",
            Self::ImportedApprovalRejected => "imported_approval_rejected",
            Self::ApprovalNotFound => "approval_not_found",
            Self::ApprovalMismatch => "approval_mismatch",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalUsed => "approval_used",
            Self::ApproverUnauthorized => "approver_unauthorized",
            Self::NotCommitOwner => "not_commit_owner",
            Self::NotEligibleOwner => "not_eligible_owner",
            Self::PendingEffectsUnreconciled => "pending_effects_unreconciled",
            Self::EffectNotFound => "effect_not_found",
            Self::EffectAlreadyReconciled => "effect_already_reconciled",
            Self::EffectLimitReached => "effect_limit_reached",
            Self::CommitNotFound => "commit_not_found",
            Self::CommitLimitReached => "commit_limit_reached",
        })
    }
}
