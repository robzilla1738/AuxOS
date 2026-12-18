//! Attenuated, machine-bound, epoch-scoped capability grants.

use alloc::vec::Vec;
use core::ops::BitOr;

use crate::error::ContinuityError;
use crate::types::{GrantId, MachineId, PrincipalId, WorkspaceId};
use crate::{MAX_GRANT_DEPTH, MAX_GRANTS};

/// Set of rights carried by a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    /// No rights.
    pub const NONE: Self = Self(0);
    /// Read the typed workspace.
    pub const READ: Self = Self(1 << 0);
    /// Edit typed workspace fields.
    pub const EDIT: Self = Self(1 << 1);
    /// Export the workspace for handoff.
    pub const EXPORT: Self = Self(1 << 2);
    /// Schedule and dispatch external effects.
    pub const EFFECT: Self = Self(1 << 3);
    /// Manage local grants for the workspace.
    pub const MANAGE: Self = Self(1 << 4);
    /// All defined rights.
    pub const ALL: Self = Self(0b1_1111);
    /// Rights that may be offered across a device handoff.
    pub const TRANSFERABLE: Self =
        Self(Self::READ.0 | Self::EDIT.0 | Self::EXPORT.0 | Self::EFFECT.0);

    /// Parses a raw bit mask, rejecting unknown bits.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Raw bit mask.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether this set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every right in `other` is present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Whether every right in `self` is present in `parent`.
    pub const fn is_subset_of(self, parent: Self) -> bool {
        (self.0 & !parent.0) == 0
    }

    /// Set union of two right sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for Rights {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// Structured capability token bound to one machine and authorization epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GrantToken {
    pub machine: MachineId,
    pub epoch: u64,
    pub nonce: u64,
}

/// A locally issued grant record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: GrantId,
    pub token: GrantToken,
    pub workspace: WorkspaceId,
    pub grantee: PrincipalId,
    pub rights: Rights,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub parent: Option<GrantId>,
}

/// Parameters for issuing one fresh local grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantRequest {
    pub grantee: PrincipalId,
    pub rights: Rights,
    pub now: u64,
    pub expires_at: u64,
}

impl GrantRequest {
    /// Creates a grant request.
    pub const fn new(grantee: PrincipalId, rights: Rights, now: u64, expires_at: u64) -> Self {
        Self {
            grantee,
            rights,
            now,
            expires_at,
        }
    }
}

#[derive(Debug, Clone)]
struct GrantRecord {
    grant: Grant,
    revoked: bool,
    depth: u8,
}

#[derive(Debug)]
pub(crate) struct GrantSpec {
    pub(crate) machine: MachineId,
    pub(crate) epoch: u64,
    pub(crate) workspace: WorkspaceId,
    pub(crate) grantee: PrincipalId,
    pub(crate) rights: Rights,
    pub(crate) now: u64,
    pub(crate) expires_at: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParentGrant {
    pub(crate) id: GrantId,
    pub(crate) rights: Rights,
    pub(crate) depth: u8,
}

/// Fixed-capacity grant table owned by one endpoint.
#[derive(Debug)]
pub(crate) struct GrantTable {
    next_id: GrantId,
    next_nonce: u64,
    records: Vec<GrantRecord>,
}

impl GrantTable {
    pub(crate) const fn new() -> Self {
        Self {
            next_id: 1,
            next_nonce: 1,
            records: Vec::new(),
        }
    }

    pub(crate) fn issue(
        &mut self,
        spec: GrantSpec,
        parent: Option<ParentGrant>,
    ) -> Result<Grant, ContinuityError> {
        if spec.machine == 0 || spec.epoch == 0 || spec.workspace == 0 || spec.grantee == 0 {
            return Err(ContinuityError::InvalidPrincipal);
        }
        if spec.rights.is_empty() {
            return Err(ContinuityError::InvalidRights);
        }
        if spec.expires_at <= spec.now {
            return Err(ContinuityError::InvalidExpiry);
        }
        if spec.rights.bits() & !Rights::ALL.bits() != 0 {
            return Err(ContinuityError::InvalidRights);
        }
        let depth = if let Some(parent) = parent {
            if !spec.rights.is_subset_of(parent.rights) {
                return Err(ContinuityError::RightsEscalation);
            }
            let Some(depth) = parent.depth.checked_add(1) else {
                return Err(ContinuityError::GrantDepthExceeded);
            };
            if depth > MAX_GRANT_DEPTH {
                return Err(ContinuityError::GrantDepthExceeded);
            }
            depth
        } else {
            0
        };
        if self.records.len() >= MAX_GRANTS {
            return Err(ContinuityError::GrantLimitReached);
        }
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(ContinuityError::CounterExhausted)?;
        let nonce = self.next_nonce;
        self.next_nonce = self
            .next_nonce
            .checked_add(1)
            .ok_or(ContinuityError::CounterExhausted)?;
        let grant = Grant {
            id,
            token: GrantToken {
                machine: spec.machine,
                epoch: spec.epoch,
                nonce,
            },
            workspace: spec.workspace,
            grantee: spec.grantee,
            rights: spec.rights,
            epoch: spec.epoch,
            issued_at: spec.now,
            expires_at: spec.expires_at,
            parent: parent.map(|parent| parent.id),
        };
        self.records.push(GrantRecord {
            grant: grant.clone(),
            revoked: false,
            depth,
        });
        Ok(grant)
    }

    pub(crate) fn authenticate(
        &self,
        token: &GrantToken,
        machine: MachineId,
        workspace: WorkspaceId,
        epoch: u64,
        required: Rights,
        now: u64,
    ) -> Result<Grant, ContinuityError> {
        if token.machine != machine {
            return Err(ContinuityError::WrongMachine);
        }
        let record = self
            .records
            .iter()
            .find(|record| record.grant.token == *token)
            .ok_or(ContinuityError::UnknownToken)?;
        if record.revoked {
            return Err(ContinuityError::GrantRevoked);
        }
        if record.grant.workspace != workspace {
            return Err(ContinuityError::GrantScopeMismatch);
        }
        if record.grant.epoch != epoch {
            return Err(ContinuityError::StaleGrant);
        }
        if now >= record.grant.expires_at {
            return Err(ContinuityError::GrantExpired);
        }
        if !record.grant.rights.contains(required) {
            return Err(ContinuityError::InsufficientRights);
        }
        Ok(record.grant.clone())
    }

    pub(crate) fn depth_of(&self, id: GrantId) -> Result<u8, ContinuityError> {
        self.records
            .iter()
            .find(|record| record.grant.id == id)
            .map(|record| record.depth)
            .ok_or(ContinuityError::UnknownToken)
    }

    pub(crate) fn revoke_token(&mut self, token: &GrantToken) -> Result<(), ContinuityError> {
        let target_id = self
            .records
            .iter()
            .find(|record| record.grant.token == *token)
            .map(|record| record.grant.id)
            .ok_or(ContinuityError::UnknownToken)?;
        let mut revoked_ids = Vec::new();
        revoked_ids.push(target_id);
        let mut index = 0usize;
        while index < revoked_ids.len() {
            let parent_id = revoked_ids[index];
            for record in &self.records {
                if record.grant.parent == Some(parent_id) && !revoked_ids.contains(&record.grant.id)
                {
                    revoked_ids.push(record.grant.id);
                }
            }
            index += 1;
        }
        for record in &mut self.records {
            if revoked_ids.contains(&record.grant.id) {
                record.revoked = true;
            }
        }
        Ok(())
    }

    pub(crate) fn revoke_workspace(&mut self, workspace: WorkspaceId) -> usize {
        let mut revoked = 0usize;
        for record in &mut self.records {
            if record.grant.workspace == workspace && !record.revoked {
                record.revoked = true;
                revoked += 1;
            }
        }
        revoked
    }

    pub(crate) fn count(&self, workspace: WorkspaceId) -> usize {
        self.records
            .iter()
            .filter(|record| record.grant.workspace == workspace)
            .count()
    }

    pub(crate) fn active_count(&self, workspace: WorkspaceId) -> usize {
        self.records
            .iter()
            .filter(|record| record.grant.workspace == workspace && !record.revoked)
            .count()
    }
}

impl Default for GrantTable {
    fn default() -> Self {
        Self::new()
    }
}
