//! Shared branches, personal replicas, approvals, and external commit ownership.

use auxos_boot_handoff::sha256::Sha256;

use crate::crdt::{MAX_DOC_OPS, TextOp};
use crate::merge::{BranchState, DataField, MergeOutcome, three_way_merge};
use crate::{CollabError, PrincipalId};

/// Maximum shared branches in one service instance.
pub const MAX_BRANCHES: usize = 4;
/// Maximum open personal views.
pub const MAX_VIEWS: usize = 8;
/// Maximum members per branch.
pub const MAX_MEMBERS: usize = 4;
/// Maximum tracked external effects per branch.
pub const MAX_EFFECTS: usize = 8;
/// Maximum retained commit records per branch.
pub const MAX_COMMITS: usize = 8;
/// Maximum issued local approvals held by the service.
pub const MAX_APPROVALS: usize = 8;

pub type BranchId = u16;
pub type ViewId = u16;
pub type ApprovalId = u64;
pub type EffectId = u64;
pub type CommitId = u64;

/// Branch-local authorization rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    pub const READ: Self = Self(0x01);
    pub const EDIT: Self = Self(0x02);
    pub const MERGE: Self = Self(0x04);
    pub const MANAGE: Self = Self(0x08);
    pub const ALL: Self = Self(0x0F);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Public branch metadata returned to authorized members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchInfo {
    pub id: BranchId,
    pub revision: u64,
    pub commit_owner: PrincipalId,
    pub member_count: usize,
    pub pending_effects: usize,
    pub state_digest: [u8; 32],
}

/// Public metadata for a personal view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewInfo {
    pub id: ViewId,
    pub viewer: PrincipalId,
    pub branch_id: BranchId,
    pub revision: u64,
    pub visible_len: usize,
    pub operation_count: usize,
}

/// Receipt from synchronizing a personal view with its shared branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReceipt {
    pub branch_id: BranchId,
    pub view_id: ViewId,
    pub applied_to_branch: usize,
    pub duplicates: usize,
    pub branch_revision: u64,
}

/// Where an approval was created; only locally issued approvals can authorize effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOrigin {
    Local,
    Imported,
}

/// An approval token bound to one branch, action digest, approver, and expiry tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    id: ApprovalId,
    approver: PrincipalId,
    branch_id: BranchId,
    action_digest: [u8; 32],
    expires_at: u64,
    origin: ApprovalOrigin,
}

impl Approval {
    /// Construct an imported (remote) approval record. Such approvals are retained only as
    /// rejected input and can never authorize a local action.
    pub fn imported(
        id: ApprovalId,
        approver: PrincipalId,
        branch_id: BranchId,
        action_digest: [u8; 32],
        expires_at: u64,
    ) -> Self {
        Self {
            id,
            approver,
            branch_id,
            action_digest,
            expires_at,
            origin: ApprovalOrigin::Imported,
        }
    }

    pub const fn id(&self) -> ApprovalId {
        self.id
    }

    pub const fn approver(&self) -> PrincipalId {
        self.approver
    }

    pub const fn branch_id(&self) -> BranchId {
        self.branch_id
    }

    pub const fn action_digest(&self) -> [u8; 32] {
        self.action_digest
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub const fn origin(&self) -> ApprovalOrigin {
        self.origin
    }
}

/// Explicit terminal result for an external effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectResolution {
    Committed,
    Failed,
    Cancelled,
}

/// Reconciliation state of an external effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectStatus {
    Pending,
    Reconciled(EffectResolution),
}

/// One tracked external effect (currently created by an external commit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectRecord {
    pub id: EffectId,
    pub branch_id: BranchId,
    pub commit_id: Option<CommitId>,
    pub digest: [u8; 32],
    pub status: EffectStatus,
}

/// Retained record of a designated external commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitRecord {
    pub commit_id: CommitId,
    pub branch_id: BranchId,
    pub owner: PrincipalId,
    pub revision: u64,
    pub state_digest: [u8; 32],
    pub effect_digest: [u8; 32],
    pub approval_id: ApprovalId,
}

/// Receipt returned for a successful designated external commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitReceipt {
    pub commit_id: CommitId,
    pub branch_id: BranchId,
    pub owner: PrincipalId,
    pub revision: u64,
    pub state_digest: [u8; 32],
    pub effect_digest: [u8; 32],
    pub effect_id: EffectId,
    pub approval_id: ApprovalId,
}

/// Receipt returned after transferring commit ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferReceipt {
    pub branch_id: BranchId,
    pub previous_owner: PrincipalId,
    pub new_owner: PrincipalId,
    pub revision: u64,
    pub approval_id: ApprovalId,
}

/// Canonical action digest for an external commit approval.
pub fn commit_action_digest(
    branch_id: BranchId,
    revision: u64,
    effect_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.share.commit_approval.v1");
    hasher.update(&branch_id.to_le_bytes());
    hasher.update(&revision.to_le_bytes());
    hasher.update(effect_digest);
    hasher.finalize()
}

/// Canonical action digest for a commit-owner transfer approval.
pub fn transfer_action_digest(
    branch_id: BranchId,
    from: PrincipalId,
    to: PrincipalId,
    revision: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"auxos.share.transfer_approval.v1");
    hasher.update(&branch_id.to_le_bytes());
    hasher.update(&from.to_le_bytes());
    hasher.update(&to.to_le_bytes());
    hasher.update(&revision.to_le_bytes());
    hasher.finalize()
}

#[derive(Debug, Clone, Copy)]
struct Member {
    principal: PrincipalId,
    rights: Rights,
}

#[derive(Debug, Clone, Copy)]
struct IssuedApproval {
    approval: Approval,
    consumed: bool,
}

#[derive(Debug, Clone)]
struct Branch {
    state: BranchState,
    revision: u64,
    members: [Option<Member>; MAX_MEMBERS],
    commit_owner: PrincipalId,
    effects: [Option<EffectRecord>; MAX_EFFECTS],
    next_effect_id: u64,
    commits: [Option<CommitRecord>; MAX_COMMITS],
    next_commit_id: u64,
}

impl Branch {
    fn new(state: BranchState, creator: PrincipalId) -> Self {
        let mut members = [None; MAX_MEMBERS];
        members[0] = Some(Member {
            principal: creator,
            rights: Rights::ALL,
        });
        Self {
            state,
            revision: 1,
            members,
            commit_owner: creator,
            effects: [None; MAX_EFFECTS],
            next_effect_id: 1,
            commits: [None; MAX_COMMITS],
            next_commit_id: 1,
        }
    }

    fn member(&self, principal: PrincipalId) -> Option<Member> {
        for member in self.members.iter().flatten() {
            if member.principal == principal {
                return Some(*member);
            }
        }
        None
    }

    fn member_count(&self) -> usize {
        let mut count = 0usize;
        for slot in &self.members {
            if slot.is_some() {
                count += 1;
            }
        }
        count
    }

    fn pending_effect_count(&self) -> usize {
        let mut count = 0usize;
        for record in self.effects.iter().flatten() {
            if record.status == EffectStatus::Pending {
                count += 1;
            }
        }
        count
    }

    fn first_empty_effect(&self) -> Option<usize> {
        for (index, slot) in self.effects.iter().enumerate() {
            if slot.is_none() {
                return Some(index);
            }
        }
        None
    }

    fn first_empty_commit(&self) -> Option<usize> {
        for (index, slot) in self.commits.iter().enumerate() {
            if slot.is_none() {
                return Some(index);
            }
        }
        None
    }

    fn effect(&self, effect_id: EffectId) -> Option<EffectRecord> {
        for record in self.effects.iter().flatten() {
            if record.id == effect_id {
                return Some(*record);
            }
        }
        None
    }

    fn commit(&self, commit_id: CommitId) -> Option<CommitRecord> {
        for record in self.commits.iter().flatten() {
            if record.commit_id == commit_id {
                return Some(*record);
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
struct PersonView {
    viewer: PrincipalId,
    branch_id: BranchId,
    state: BranchState,
    revision: u64,
}

/// Fixed-capacity collaboration service with personal views and shared branches.
#[derive(Debug, Clone)]
pub struct CollaborationService {
    branches: [Option<Branch>; MAX_BRANCHES],
    views: [Option<PersonView>; MAX_VIEWS],
    approvals: [Option<IssuedApproval>; MAX_APPROVALS],
    next_approval_id: u64,
    next_replica_id: u32,
}

impl CollaborationService {
    pub fn new() -> Self {
        Self {
            branches: core::array::from_fn(|_| None),
            views: core::array::from_fn(|_| None),
            approvals: core::array::from_fn(|_| None),
            next_approval_id: 1,
            next_replica_id: 1,
        }
    }

    fn allocate_replica(&mut self) -> Result<u32, CollabError> {
        let replica = self.next_replica_id;
        if replica == 0 {
            return Err(CollabError::CounterExhausted);
        }
        self.next_replica_id = replica
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        Ok(replica)
    }

    fn branch_index(&self, branch_id: BranchId) -> Result<usize, CollabError> {
        if branch_id == 0 || branch_id as usize > MAX_BRANCHES {
            return Err(CollabError::BranchNotFound);
        }
        let index = branch_id as usize - 1;
        if self.branches[index].is_some() {
            Ok(index)
        } else {
            Err(CollabError::BranchNotFound)
        }
    }

    fn branch_ref(&self, branch_id: BranchId) -> Result<&Branch, CollabError> {
        let index = self.branch_index(branch_id)?;
        self.branches[index]
            .as_ref()
            .ok_or(CollabError::BranchNotFound)
    }

    fn view_index(&self, view_id: ViewId) -> Result<usize, CollabError> {
        if view_id == 0 || view_id as usize > MAX_VIEWS {
            return Err(CollabError::ViewNotFound);
        }
        let index = view_id as usize - 1;
        if self.views[index].is_some() {
            Ok(index)
        } else {
            Err(CollabError::ViewNotFound)
        }
    }

    fn first_empty_branch(&self) -> Option<usize> {
        for (index, slot) in self.branches.iter().enumerate() {
            if slot.is_none() {
                return Some(index);
            }
        }
        None
    }

    fn first_empty_view(&self) -> Option<usize> {
        for (index, slot) in self.views.iter().enumerate() {
            if slot.is_none() {
                return Some(index);
            }
        }
        None
    }

    fn first_empty_approval(&self) -> Option<usize> {
        for (index, slot) in self.approvals.iter().enumerate() {
            if slot.is_none() {
                return Some(index);
            }
        }
        None
    }

    fn require_member(
        branch: &Branch,
        actor: PrincipalId,
        required: Rights,
    ) -> Result<Member, CollabError> {
        let member = branch.member(actor).ok_or(CollabError::NotMember)?;
        if !member.rights.contains(required) {
            return Err(CollabError::InsufficientRights);
        }
        Ok(member)
    }

    fn check_approval(
        &self,
        approval: &Approval,
        branch_id: BranchId,
        action_digest: [u8; 32],
        tick: u64,
    ) -> Result<usize, CollabError> {
        if approval.origin != ApprovalOrigin::Local {
            return Err(CollabError::ImportedApprovalRejected);
        }
        if approval.branch_id != branch_id || approval.action_digest != action_digest {
            return Err(CollabError::ApprovalMismatch);
        }
        let branch = self.branch_ref(branch_id)?;
        let mut found = None;
        for (index, slot) in self.approvals.iter().enumerate() {
            if let Some(issued) = slot
                && issued.approval.id == approval.id
            {
                found = Some((index, *issued));
                break;
            }
        }
        let Some((slot, issued)) = found else {
            return Err(CollabError::ApprovalNotFound);
        };
        if issued.consumed {
            return Err(CollabError::ApprovalUsed);
        }
        if issued.approval != *approval {
            return Err(CollabError::ApprovalMismatch);
        }
        if tick >= approval.expires_at {
            return Err(CollabError::ApprovalExpired);
        }
        let approver = branch
            .member(approval.approver)
            .ok_or(CollabError::ApproverUnauthorized)?;
        if !approver.rights.contains(Rights::MANAGE) {
            return Err(CollabError::ApproverUnauthorized);
        }
        Ok(slot)
    }

    fn consume_approval(&mut self, slot: usize) {
        if let Some(Some(issued)) = self.approvals.get_mut(slot) {
            issued.consumed = true;
        }
    }

    /// Create a shared branch with explicit membership for `creator`, designated as its
    /// commit owner. Initial text is converted into CRDT insert operations.
    pub fn create_branch(
        &mut self,
        creator: PrincipalId,
        initial_text: &str,
    ) -> Result<BranchId, CollabError> {
        if creator == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        if initial_text.chars().count() > MAX_DOC_OPS {
            return Err(CollabError::DocumentFull);
        }
        let slot = self
            .first_empty_branch()
            .ok_or(CollabError::BranchLimitReached)?;
        let replica = self.allocate_replica()?;
        let mut state = BranchState::from_text(replica, initial_text)?;
        state.text_mut().set_replica(0);
        self.branches[slot] = Some(Branch::new(state, creator));
        Ok((slot + 1) as BranchId)
    }

    /// Fork a shared branch's state into a new branch. Only the actor receives fresh local
    /// membership; other source members must be granted access explicitly.
    pub fn fork_branch(
        &mut self,
        actor: PrincipalId,
        source_id: BranchId,
    ) -> Result<BranchId, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let source = self.branch_ref(source_id)?;
        let _membership = Self::require_member(source, actor, Rights::READ)?;
        let mut state = source.state.clone();
        state.text_mut().set_replica(0);
        let slot = self
            .first_empty_branch()
            .ok_or(CollabError::BranchLimitReached)?;
        self.branches[slot] = Some(Branch::new(state, actor));
        Ok((slot + 1) as BranchId)
    }

    /// Grant explicit membership rights on a branch.
    pub fn add_member(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        principal: PrincipalId,
        rights: Rights,
    ) -> Result<(), CollabError> {
        if actor == 0 || principal == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        if rights.is_empty() {
            return Err(CollabError::InvalidArgument);
        }
        let index = self.branch_index(branch_id)?;
        let (already_member, full) = {
            let branch = self.branch_ref(branch_id)?;
            let _actor = Self::require_member(branch, actor, Rights::MANAGE)?;
            (
                branch.member(principal).is_some(),
                branch.member_count() >= MAX_MEMBERS,
            )
        };
        if already_member {
            return Err(CollabError::MemberExists);
        }
        if full {
            return Err(CollabError::MemberLimitReached);
        }
        let branch = self
            .branches
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        for slot in &mut branch.members {
            if slot.is_none() {
                *slot = Some(Member { principal, rights });
                return Ok(());
            }
        }
        Err(CollabError::MemberLimitReached)
    }

    /// Revoke membership immediately. The commit owner must be transferred first.
    pub fn revoke_member(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        principal: PrincipalId,
    ) -> Result<(), CollabError> {
        if actor == 0 || principal == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let index = self.branch_index(branch_id)?;
        {
            let branch = self.branch_ref(branch_id)?;
            let _actor = Self::require_member(branch, actor, Rights::MANAGE)?;
            let _target = branch
                .member(principal)
                .ok_or(CollabError::MemberNotFound)?;
            if branch.commit_owner == principal {
                return Err(CollabError::OwnerMustBeTransferred);
            }
        }
        let branch = self
            .branches
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        for slot in &mut branch.members {
            if let Some(member) = slot
                && member.principal == principal
            {
                *slot = None;
                return Ok(());
            }
        }
        Err(CollabError::MemberNotFound)
    }

    /// Open an independent personal replica of a shared branch for `actor`.
    pub fn open_view(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
    ) -> Result<ViewId, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        let mut state = branch.state.clone();
        let branch_revision = branch.revision;
        let slot = self
            .first_empty_view()
            .ok_or(CollabError::ViewLimitReached)?;
        let replica = self.allocate_replica()?;
        state.text_mut().set_replica(replica);
        self.views[slot] = Some(PersonView {
            viewer: actor,
            branch_id,
            state,
            revision: branch_revision,
        });
        Ok((slot + 1) as ViewId)
    }

    /// Insert a character into the caller's own view at visible index `index`.
    pub fn view_insert(
        &mut self,
        actor: PrincipalId,
        view_id: ViewId,
        index: usize,
        ch: char,
    ) -> Result<TextOp, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let view_index = self.view_index(view_id)?;
        let branch_id = {
            let view = self
                .views
                .get(view_index)
                .and_then(|slot| slot.as_ref())
                .ok_or(CollabError::ViewNotFound)?;
            if view.viewer != actor {
                return Err(CollabError::ViewNotOwned);
            }
            view.branch_id
        };
        {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
        }
        let view = self
            .views
            .get_mut(view_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::ViewNotFound)?;
        view.state.text_mut().local_insert(index, ch)
    }

    /// Delete visible character `index` in the caller's own view.
    pub fn view_delete(
        &mut self,
        actor: PrincipalId,
        view_id: ViewId,
        index: usize,
    ) -> Result<TextOp, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let view_index = self.view_index(view_id)?;
        let branch_id = {
            let view = self
                .views
                .get(view_index)
                .and_then(|slot| slot.as_ref())
                .ok_or(CollabError::ViewNotFound)?;
            if view.viewer != actor {
                return Err(CollabError::ViewNotOwned);
            }
            view.branch_id
        };
        {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
        }
        let view = self
            .views
            .get_mut(view_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::ViewNotFound)?;
        view.state.text_mut().local_delete(index)
    }

    /// Render the caller's own view. Other collaborators (even branch members) cannot read it.
    pub fn view_text(
        &self,
        actor: PrincipalId,
        view_id: ViewId,
        out: &mut [u8],
    ) -> Result<usize, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let view_index = self.view_index(view_id)?;
        let view = self
            .views
            .get(view_index)
            .and_then(|slot| slot.as_ref())
            .ok_or(CollabError::ViewNotFound)?;
        if view.viewer != actor {
            return Err(CollabError::ViewNotOwned);
        }
        let branch = self.branch_ref(view.branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        view.state.text().render(out)
    }

    /// Inspect metadata for the caller's own view.
    pub fn view_info(&self, actor: PrincipalId, view_id: ViewId) -> Result<ViewInfo, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let view_index = self.view_index(view_id)?;
        let view = self
            .views
            .get(view_index)
            .and_then(|slot| slot.as_ref())
            .ok_or(CollabError::ViewNotFound)?;
        if view.viewer != actor {
            return Err(CollabError::ViewNotOwned);
        }
        let branch = self.branch_ref(view.branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        Ok(ViewInfo {
            id: view_id,
            viewer: view.viewer,
            branch_id: view.branch_id,
            revision: view.revision,
            visible_len: view.state.text().visible_len(),
            operation_count: view.state.text().operation_count(),
        })
    }

    /// Exchange all CRDT operations between one personal view and its shared branch.
    ///
    /// The union is computed before either side is mutated, so capacity or ID-collision
    /// failures leave both replicas unchanged.
    pub fn sync_view(
        &mut self,
        actor: PrincipalId,
        view_id: ViewId,
    ) -> Result<SyncReceipt, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let view_index = self.view_index(view_id)?;
        let (branch_id, view_replica, view_text) = {
            let view = self
                .views
                .get(view_index)
                .and_then(|slot| slot.as_ref())
                .ok_or(CollabError::ViewNotFound)?;
            if view.viewer != actor {
                return Err(CollabError::ViewNotOwned);
            }
            (
                view.branch_id,
                view.state.text().replica(),
                view.state.text().clone(),
            )
        };
        let branch_index = self.branch_index(branch_id)?;
        let (mut merged_text, branch_revision, branch_fields) = {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
            (
                branch.state.text().clone(),
                branch.revision,
                *branch.state.fields(),
            )
        };
        let stats = merged_text.merge(&view_text)?;
        let new_revision = if stats.applied > 0 {
            branch_revision
                .checked_add(1)
                .ok_or(CollabError::CounterExhausted)?
        } else {
            branch_revision
        };
        let mut new_view_text = merged_text.clone();
        new_view_text.set_replica(view_replica);

        let branch = self
            .branches
            .get_mut(branch_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        *branch.state.text_mut() = merged_text;
        branch.revision = new_revision;

        let view = self
            .views
            .get_mut(view_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::ViewNotFound)?;
        *view.state.text_mut() = new_view_text;
        view.state.set_fields(branch_fields);
        view.revision = new_revision;

        Ok(SyncReceipt {
            branch_id,
            view_id,
            applied_to_branch: stats.applied,
            duplicates: stats.duplicates,
            branch_revision: new_revision,
        })
    }

    /// Render shared branch text for an authorized member.
    pub fn read_branch_text(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
        out: &mut [u8],
    ) -> Result<usize, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        branch.state.text().render(out)
    }

    /// Clone the current branch state for three-way merge baselines.
    pub fn branch_snapshot(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
    ) -> Result<BranchState, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        Ok(branch.state.clone())
    }

    /// Read one named branch field.
    pub fn branch_field(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
        key: &[u8],
    ) -> Result<Option<DataField>, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        Ok(branch.state.field(key))
    }

    /// Read branch metadata including revision, commit owner, and pending-effect count.
    pub fn branch_info(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
    ) -> Result<BranchInfo, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        Ok(BranchInfo {
            id: branch_id,
            revision: branch.revision,
            commit_owner: branch.commit_owner,
            member_count: branch.member_count(),
            pending_effects: branch.pending_effect_count(),
            state_digest: branch.state.digest(),
        })
    }

    /// Set a named field on a branch and advance its revision.
    pub fn set_branch_field(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        key: &[u8],
        value: &[u8],
    ) -> Result<u64, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let index = self.branch_index(branch_id)?;
        {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
        }
        let branch = self
            .branches
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        let new_revision = branch
            .revision
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        branch.state.set_field(key, value)?;
        branch.revision = new_revision;
        Ok(new_revision)
    }

    /// Remove a named field from a branch; advances its revision only when removed.
    pub fn remove_branch_field(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        key: &[u8],
    ) -> Result<u64, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let index = self.branch_index(branch_id)?;
        {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
        }
        let branch = self
            .branches
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        let next_revision = branch
            .revision
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        let removed = branch.state.remove_field(key)?;
        if removed {
            branch.revision = next_revision;
            Ok(next_revision)
        } else {
            Ok(branch.revision)
        }
    }

    /// Explicit three-way merge of `source_id` into `target_id` against a supplied base.
    ///
    /// Clean outcomes update the target branch and advance its revision. Conflicts are
    /// returned in the outcome without mutating the target.
    pub fn merge_branches(
        &mut self,
        actor: PrincipalId,
        target_id: BranchId,
        source_id: BranchId,
        base: &BranchState,
    ) -> Result<MergeOutcome, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        if target_id == source_id {
            return Err(CollabError::InvalidArgument);
        }
        let target_index = self.branch_index(target_id)?;
        let target_state = {
            let target = self.branch_ref(target_id)?;
            let _membership = Self::require_member(target, actor, Rights::MERGE)?;
            target.state.clone()
        };
        let source_state = {
            let source = self.branch_ref(source_id)?;
            let _membership = Self::require_member(source, actor, Rights::READ)?;
            source.state.clone()
        };
        let outcome = three_way_merge(base, &target_state, &source_state)?;
        if let Some(merged) = outcome.merged() {
            let new_revision = self
                .branch_ref(target_id)?
                .revision
                .checked_add(1)
                .ok_or(CollabError::CounterExhausted)?;
            let target = self
                .branches
                .get_mut(target_index)
                .and_then(|slot| slot.as_mut())
                .ok_or(CollabError::BranchNotFound)?;
            target.state = merged.clone();
            target.revision = new_revision;
        }
        Ok(outcome)
    }

    /// Issue a local approval bound to one branch action digest. Only members with `MANAGE`
    /// may approve, and the expiry must be in the future relative to `tick`.
    pub fn grant_local_approval(
        &mut self,
        approver: PrincipalId,
        branch_id: BranchId,
        action_digest: [u8; 32],
        expires_at: u64,
        tick: u64,
    ) -> Result<Approval, CollabError> {
        if approver == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        {
            let branch = self.branch_ref(branch_id)?;
            let member = branch
                .member(approver)
                .ok_or(CollabError::ApproverUnauthorized)?;
            if !member.rights.contains(Rights::MANAGE) {
                return Err(CollabError::ApproverUnauthorized);
            }
        }
        if expires_at <= tick {
            return Err(CollabError::ApprovalExpired);
        }
        let slot = self
            .first_empty_approval()
            .ok_or(CollabError::ApprovalLimitReached)?;
        let id = self.next_approval_id;
        let next_id = id.checked_add(1).ok_or(CollabError::CounterExhausted)?;
        let approval = Approval {
            id,
            approver,
            branch_id,
            action_digest,
            expires_at,
            origin: ApprovalOrigin::Local,
        };
        self.approvals[slot] = Some(IssuedApproval {
            approval,
            consumed: false,
        });
        self.next_approval_id = next_id;
        Ok(approval)
    }

    /// Imported approvals are never accepted or stored; this always rejects.
    pub fn import_approval(&mut self, imported: &Approval) -> Result<(), CollabError> {
        let _origin = imported.origin;
        Err(CollabError::ImportedApprovalRejected)
    }

    /// Execute a designated external commit. Requires actor to be the branch's commit owner,
    /// an unconsumed local approval bound to the branch revision and effect digest, and
    /// creates one pending external effect that must be reconciled before reassignment.
    pub fn commit_external(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        effect_digest: [u8; 32],
        approval: &Approval,
        tick: u64,
    ) -> Result<CommitReceipt, CollabError> {
        if approval.origin != ApprovalOrigin::Local {
            return Err(CollabError::ImportedApprovalRejected);
        }
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch_index = self.branch_index(branch_id)?;
        let (revision, state_digest) = {
            let branch = self.branch_ref(branch_id)?;
            let member = branch.member(actor).ok_or(CollabError::NotMember)?;
            if !member.rights.contains(Rights::EDIT) {
                return Err(CollabError::InsufficientRights);
            }
            if branch.commit_owner != actor {
                return Err(CollabError::NotCommitOwner);
            }
            (branch.revision, branch.state.digest())
        };
        let action_digest = commit_action_digest(branch_id, revision, &effect_digest);
        let approval_slot = self.check_approval(approval, branch_id, action_digest, tick)?;
        let (effect_slot, commit_slot, effect_id, next_effect_id, commit_id, next_commit_id) = {
            let branch = self.branch_ref(branch_id)?;
            let effect_slot = branch
                .first_empty_effect()
                .ok_or(CollabError::EffectLimitReached)?;
            let commit_slot = branch
                .first_empty_commit()
                .ok_or(CollabError::CommitLimitReached)?;
            let effect_id = branch.next_effect_id;
            let next_effect_id = effect_id
                .checked_add(1)
                .ok_or(CollabError::CounterExhausted)?;
            let commit_id = branch.next_commit_id;
            let next_commit_id = commit_id
                .checked_add(1)
                .ok_or(CollabError::CounterExhausted)?;
            (
                effect_slot,
                commit_slot,
                effect_id,
                next_effect_id,
                commit_id,
                next_commit_id,
            )
        };
        let commit = CommitRecord {
            commit_id,
            branch_id,
            owner: actor,
            revision,
            state_digest,
            effect_digest,
            approval_id: approval.id,
        };
        let effect = EffectRecord {
            id: effect_id,
            branch_id,
            commit_id: Some(commit_id),
            digest: effect_digest,
            status: EffectStatus::Pending,
        };
        let branch = self
            .branches
            .get_mut(branch_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        branch.effects[effect_slot] = Some(effect);
        branch.commits[commit_slot] = Some(commit);
        branch.next_effect_id = next_effect_id;
        branch.next_commit_id = next_commit_id;
        self.consume_approval(approval_slot);
        Ok(CommitReceipt {
            commit_id,
            branch_id,
            owner: actor,
            revision,
            state_digest,
            effect_digest,
            effect_id,
            approval_id: approval.id,
        })
    }

    /// Return a retained external commit record.
    pub fn commit_record(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
        commit_id: CommitId,
    ) -> Result<CommitRecord, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        branch.commit(commit_id).ok_or(CollabError::CommitNotFound)
    }

    /// Reconcile one pending external effect as committed, failed, or cancelled.
    pub fn reconcile_effect(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        effect_id: EffectId,
        resolution: EffectResolution,
    ) -> Result<EffectRecord, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch_index = self.branch_index(branch_id)?;
        {
            let branch = self.branch_ref(branch_id)?;
            let _membership = Self::require_member(branch, actor, Rights::EDIT)?;
            let existing = branch
                .effect(effect_id)
                .ok_or(CollabError::EffectNotFound)?;
            if existing.status != EffectStatus::Pending {
                return Err(CollabError::EffectAlreadyReconciled);
            }
        }
        let branch = self
            .branches
            .get_mut(branch_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        for slot in &mut branch.effects {
            if let Some(record) = slot
                && record.id == effect_id
            {
                let updated = EffectRecord {
                    status: EffectStatus::Reconciled(resolution),
                    ..*record
                };
                *slot = Some(updated);
                return Ok(updated);
            }
        }
        Err(CollabError::EffectNotFound)
    }

    /// Read one effect record.
    pub fn effect_record(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
        effect_id: EffectId,
    ) -> Result<EffectRecord, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        branch.effect(effect_id).ok_or(CollabError::EffectNotFound)
    }

    /// Count unresolved external effects on a branch.
    pub fn pending_effect_count(
        &self,
        actor: PrincipalId,
        branch_id: BranchId,
    ) -> Result<usize, CollabError> {
        if actor == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch = self.branch_ref(branch_id)?;
        let _membership = Self::require_member(branch, actor, Rights::READ)?;
        Ok(branch.pending_effect_count())
    }

    /// Transfer designated external commit ownership to another active editor.
    ///
    /// Rejects imported approvals. Every pending external effect must be reconciled before
    /// reassignment; failed reassignment attempts do not consume the local approval.
    pub fn transfer_commit_owner(
        &mut self,
        actor: PrincipalId,
        branch_id: BranchId,
        new_owner: PrincipalId,
        approval: &Approval,
        tick: u64,
    ) -> Result<TransferReceipt, CollabError> {
        if approval.origin != ApprovalOrigin::Local {
            return Err(CollabError::ImportedApprovalRejected);
        }
        if actor == 0 || new_owner == 0 {
            return Err(CollabError::InvalidPrincipal);
        }
        let branch_index = self.branch_index(branch_id)?;
        let revision = {
            let branch = self.branch_ref(branch_id)?;
            let member = branch.member(actor).ok_or(CollabError::NotMember)?;
            if !member.rights.contains(Rights::EDIT) {
                return Err(CollabError::InsufficientRights);
            }
            if branch.commit_owner != actor {
                return Err(CollabError::NotCommitOwner);
            }
            if new_owner == branch.commit_owner {
                return Err(CollabError::NotEligibleOwner);
            }
            let new_member = branch
                .member(new_owner)
                .ok_or(CollabError::NotEligibleOwner)?;
            if !new_member.rights.contains(Rights::EDIT) {
                return Err(CollabError::NotEligibleOwner);
            }
            branch.revision
        };
        let action_digest = transfer_action_digest(branch_id, actor, new_owner, revision);
        let approval_slot = self.check_approval(approval, branch_id, action_digest, tick)?;
        if self.branch_ref(branch_id)?.pending_effect_count() > 0 {
            return Err(CollabError::PendingEffectsUnreconciled);
        }
        let new_revision = revision
            .checked_add(1)
            .ok_or(CollabError::CounterExhausted)?;
        let branch = self
            .branches
            .get_mut(branch_index)
            .and_then(|slot| slot.as_mut())
            .ok_or(CollabError::BranchNotFound)?;
        branch.commit_owner = new_owner;
        branch.revision = new_revision;
        self.consume_approval(approval_slot);
        Ok(TransferReceipt {
            branch_id,
            previous_owner: actor,
            new_owner,
            revision: new_revision,
            approval_id: approval.id,
        })
    }
}

impl Default for CollaborationService {
    fn default() -> Self {
        Self::new()
    }
}
