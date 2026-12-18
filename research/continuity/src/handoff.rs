//! Simulated handoff endpoints and the typed snapshot/export/resume protocol.

use alloc::string::String;
use alloc::vec::Vec;

use crate::effects::{
    DispatchOutcome, EffectDispatch, EffectLedger, EffectReconciliationReport, EffectState,
    ExternalEffect,
};
use crate::error::ContinuityError;
use crate::grants::{Grant, GrantRequest, GrantSpec, GrantTable, GrantToken, ParentGrant, Rights};
use crate::reconcile::{ConflictChoice, Reconciliation, three_way_reconcile};
use crate::sha256::Sha256;
use crate::types::{
    Architecture, ComponentVersion, MachineId, PrincipalId, ReplicaId, WorkspaceId,
    validate_component_list,
};
use crate::workspace::{EditOpId, EditRecord, Workspace};
use crate::{MAX_COMPONENTS, MAX_STAGED_HANDOFFS, SNAPSHOT_FORMAT_VERSION};

const SNAPSHOT_DOMAIN: &[u8] = b"auxos.continuity.snapshot.v1\0";
const PACKAGE_DOMAIN: &[u8] = b"auxos.continuity.handoff-package.v1\0";

/// Simulated link state of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Connected,
    Disconnected,
}

/// Target capabilities advertised by a simulated endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointCapabilities {
    pub architecture: Architecture,
    pub schema_version: u32,
    pub components: Vec<ComponentVersion>,
}

impl EndpointCapabilities {
    /// Creates validated capabilities with components sorted by unique name.
    pub fn new(
        architecture: Architecture,
        schema_version: u32,
        mut components: Vec<ComponentVersion>,
    ) -> Result<Self, ContinuityError> {
        if schema_version == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        validate_component_list(&mut components)?;
        Ok(Self {
            architecture,
            schema_version,
            components,
        })
    }

    /// Maximum components advertised by one endpoint.
    pub const fn max_components() -> usize {
        MAX_COMPONENTS
    }
}

/// Digest-verified immutable snapshot of a typed workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub format_version: u32,
    pub workspace: Workspace,
    pub source_machine: MachineId,
    pub source_architecture: Architecture,
    pub source_generation: u64,
    pub exported_at: u64,
    pub digest: [u8; 32],
}

impl WorkspaceSnapshot {
    /// Captures a workspace with a content digest binding all snapshot fields.
    pub fn new(
        workspace: &Workspace,
        source_machine: MachineId,
        source_architecture: Architecture,
        source_generation: u64,
        exported_at: u64,
    ) -> Self {
        let mut snapshot = Self {
            format_version: SNAPSHOT_FORMAT_VERSION,
            workspace: workspace.clone(),
            source_machine,
            source_architecture,
            source_generation,
            exported_at,
            digest: [0u8; 32],
        };
        snapshot.digest = snapshot.compute_digest();
        snapshot
    }

    /// Recomputes the canonical snapshot digest.
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(SNAPSHOT_DOMAIN);
        hasher.update(&self.format_version.to_be_bytes());
        hasher.update(&self.workspace.digest());
        hasher.update(&self.source_machine.to_be_bytes());
        hasher.update(&[self.source_architecture.tag()]);
        hasher.update(&self.source_generation.to_be_bytes());
        hasher.update(&self.exported_at.to_be_bytes());
        hasher.finalize()
    }

    /// Validates snapshot version and digest.
    pub fn verify(&self) -> Result<(), ContinuityError> {
        if self.format_version != SNAPSHOT_FORMAT_VERSION {
            return Err(ContinuityError::UnsupportedSnapshotVersion);
        }
        if self.digest != self.compute_digest() {
            return Err(ContinuityError::SnapshotIntegrity);
        }
        Ok(())
    }
}

/// Wire-style handoff package. It intentionally contains no grants or tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffPackage {
    pub snapshot: WorkspaceSnapshot,
    pub target_machine: MachineId,
    pub offered_rights: Rights,
    pub package_digest: [u8; 32],
}

impl HandoffPackage {
    /// Recomputes the canonical package digest binding snapshot, target, and offered rights.
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(PACKAGE_DOMAIN);
        hasher.update(&self.snapshot.digest);
        hasher.update(&self.target_machine.to_be_bytes());
        hasher.update(&[self.offered_rights.bits()]);
        hasher.finalize()
    }

    /// Validates snapshot integrity, package integrity, and offered rights policy.
    pub fn verify(&self) -> Result<(), ContinuityError> {
        self.snapshot.verify()?;
        if self.package_digest != self.compute_digest() {
            return Err(ContinuityError::HandoffIntegrity);
        }
        if self.offered_rights.is_empty() || !self.offered_rights.contains(Rights::READ) {
            return Err(ContinuityError::InvalidRights);
        }
        if !self.offered_rights.is_subset_of(Rights::TRANSFERABLE) {
            return Err(ContinuityError::RightsEscalation);
        }
        Ok(())
    }
}

/// Receipt returned when a destination accepts and stages a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedHandoff {
    pub handoff_id: u64,
    pub workspace_id: WorkspaceId,
    pub snapshot_digest: [u8; 32],
    pub source_machine: MachineId,
    pub source_architecture: Architecture,
    pub offered_rights: Rights,
    pub source_generation: u64,
}

/// Receipt returned when a destination resumes the staged workspace under a fresh epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReceipt {
    pub handoff_id: u64,
    pub workspace_id: WorkspaceId,
    pub snapshot_digest: [u8; 32],
    pub source_machine: MachineId,
    pub destination_machine: MachineId,
    pub destination_architecture: Architecture,
    pub generation: u64,
    pub pending_effect_count: u32,
    pub committed_effect_count: u32,
}

/// Digest-verified workspace state exchanged on reconnect for reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEnvelope {
    pub workspace: Workspace,
    pub digest: [u8; 32],
}

impl WorkspaceEnvelope {
    /// Wraps a workspace with its canonical content digest.
    pub fn new(workspace: Workspace) -> Self {
        let digest = workspace.digest();
        Self { workspace, digest }
    }

    /// Verifies the envelope content digest.
    pub fn verify(&self) -> Result<(), ContinuityError> {
        if self.digest != self.workspace.digest() {
            return Err(ContinuityError::WorkspaceIntegrity);
        }
        Ok(())
    }
}

/// Receipt returned when the destination commits reconciled state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReceipt {
    pub workspace_id: WorkspaceId,
    pub merged_digest: [u8; 32],
    pub conflicts_resolved: usize,
    pub edits_merged: usize,
    pub effects_merged: usize,
}

/// Receipt returned when the origin retires its old copy after reconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetireReceipt {
    pub workspace_id: WorkspaceId,
    pub revoked_grants: usize,
    pub retired: bool,
}

#[derive(Debug, Clone)]
struct LocalWorkspace {
    workspace: Workspace,
    generation: u64,
    source_machine: MachineId,
    source_architecture: Architecture,
    offered_rights: Option<Rights>,
    moved_out: bool,
    handoff_base: Option<Workspace>,
}

#[derive(Debug, Clone)]
struct StagedHandoff {
    accepted: AcceptedHandoff,
    package: HandoffPackage,
    resume_receipt: Option<ResumeReceipt>,
}

/// Simulated device endpoint holding workspaces, grants, and staged handoffs.
#[derive(Debug)]
pub struct Endpoint {
    machine: MachineId,
    architecture: Architecture,
    owner: PrincipalId,
    capabilities: EndpointCapabilities,
    replica: ReplicaId,
    link: LinkState,
    next_edit_seq: u64,
    next_handoff_id: u64,
    workspaces: Vec<LocalWorkspace>,
    staged: Vec<StagedHandoff>,
    grants: GrantTable,
}

impl Endpoint {
    /// Creates a simulated endpoint. `machine` is also used as its edit replica id.
    pub fn new(
        machine: MachineId,
        owner: PrincipalId,
        capabilities: EndpointCapabilities,
    ) -> Result<Self, ContinuityError> {
        if machine == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        if owner == 0 {
            return Err(ContinuityError::InvalidPrincipal);
        }
        let capabilities = EndpointCapabilities::new(
            capabilities.architecture,
            capabilities.schema_version,
            capabilities.components,
        )?;
        let architecture = capabilities.architecture;
        Ok(Self {
            machine,
            architecture,
            owner,
            capabilities,
            replica: machine,
            link: LinkState::Connected,
            next_edit_seq: 0,
            next_handoff_id: 0,
            workspaces: Vec::new(),
            staged: Vec::new(),
            grants: GrantTable::new(),
        })
    }

    /// Machine identifier.
    pub const fn machine(&self) -> MachineId {
        self.machine
    }

    /// Target architecture label of this simulated endpoint.
    pub const fn architecture(&self) -> Architecture {
        self.architecture
    }

    /// Local authority principal allowed to import and issue fresh grants.
    pub const fn owner(&self) -> PrincipalId {
        self.owner
    }

    /// Advertised target capabilities.
    pub const fn capabilities(&self) -> &EndpointCapabilities {
        &self.capabilities
    }

    /// Simulated link state.
    pub const fn link_state(&self) -> LinkState {
        self.link
    }

    /// Simulates network disconnection from the originating machine.
    pub fn disconnect(&mut self) {
        self.link = LinkState::Disconnected;
    }

    /// Simulates network reconnection.
    pub fn connect(&mut self) {
        self.link = LinkState::Connected;
    }

    /// Whether a local workspace with this id is active or retained.
    pub fn has_workspace(&self, workspace_id: WorkspaceId) -> bool {
        self.local_index(workspace_id).is_some()
    }

    /// Returns the local workspace state.
    pub fn workspace(&self, workspace_id: WorkspaceId) -> Result<&Workspace, ContinuityError> {
        self.local(workspace_id).map(|local| &local.workspace)
    }

    /// Current authorization epoch for a local workspace.
    pub fn workspace_generation(&self, workspace_id: WorkspaceId) -> Result<u64, ContinuityError> {
        self.local(workspace_id).map(|local| local.generation)
    }

    /// Source machine and architecture provenance recorded for a local workspace.
    pub fn workspace_origin(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<(MachineId, Architecture), ContinuityError> {
        let local = self.local(workspace_id)?;
        Ok((local.source_machine, local.source_architecture))
    }

    /// Total grant records retained for a workspace (active and revoked).
    pub fn grant_count(&self, workspace_id: WorkspaceId) -> usize {
        self.grants.count(workspace_id)
    }

    /// Active (non-revoked) grants for a workspace.
    pub fn active_grant_count(&self, workspace_id: WorkspaceId) -> usize {
        self.grants.active_count(workspace_id)
    }

    /// Number of staged handoffs.
    pub fn staged_handoff_count(&self) -> usize {
        self.staged.len()
    }

    /// Creates a local workspace owned by this endpoint's authority.
    pub fn create_workspace(
        &mut self,
        actor: PrincipalId,
        workspace: Workspace,
    ) -> Result<(), ContinuityError> {
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        if !workspace.check_invariants() {
            return Err(ContinuityError::WorkspaceIntegrity);
        }
        if self.local_index(workspace.id()).is_some()
            || self
                .staged
                .iter()
                .any(|staged| staged.accepted.workspace_id == workspace.id())
        {
            return Err(ContinuityError::WorkspaceAlreadyExists);
        }
        self.workspaces.push(LocalWorkspace {
            workspace,
            generation: 1,
            source_machine: self.machine,
            source_architecture: self.architecture,
            offered_rights: None,
            moved_out: false,
            handoff_base: None,
        });
        Ok(())
    }

    /// Authorizes a token for a workspace operation and returns the matched grant.
    pub fn authorize_grant(
        &self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        required: Rights,
        now: u64,
    ) -> Result<Grant, ContinuityError> {
        if token.machine != self.machine {
            return Err(ContinuityError::WrongMachine);
        }
        let local = self.local(workspace_id)?;
        let grant = self.grants.authenticate(
            token,
            self.machine,
            workspace_id,
            local.generation,
            required,
            now,
        )?;
        if local.moved_out {
            return Err(ContinuityError::WorkspaceMoved);
        }
        Ok(grant)
    }

    /// Issues a fresh local grant bound to this machine and current workspace epoch.
    ///
    /// For a workspace imported through handoff, requested rights must be attenuated to the
    /// package's offered rights. No token from the source machine is accepted or revived.
    pub fn issue_fresh_grant(
        &mut self,
        actor: PrincipalId,
        workspace_id: WorkspaceId,
        request: GrantRequest,
    ) -> Result<Grant, ContinuityError> {
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        let local = self.local(workspace_id)?;
        if local.moved_out {
            return Err(ContinuityError::WorkspaceMoved);
        }
        let generation = local.generation;
        if let Some(offered) = local.offered_rights
            && !request.rights.is_subset_of(offered)
        {
            return Err(ContinuityError::RightsEscalation);
        }
        let spec = GrantSpec {
            machine: self.machine,
            epoch: generation,
            workspace: workspace_id,
            grantee: request.grantee,
            rights: request.rights,
            now: request.now,
            expires_at: request.expires_at,
        };
        self.grants.issue(spec, None)
    }

    /// Issues a fresh grant derived from a parent grant, strictly attenuating its rights.
    pub fn attenuate_grant(
        &mut self,
        actor: PrincipalId,
        parent_token: &GrantToken,
        workspace_id: WorkspaceId,
        request: GrantRequest,
    ) -> Result<Grant, ContinuityError> {
        let parent = self.authorize_grant(parent_token, workspace_id, Rights::NONE, request.now)?;
        if actor != parent.grantee && actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        if request.expires_at > parent.expires_at {
            return Err(ContinuityError::InvalidExpiry);
        }
        let depth = self.grants.depth_of(parent.id)?;
        let spec = GrantSpec {
            machine: self.machine,
            epoch: parent.epoch,
            workspace: workspace_id,
            grantee: request.grantee,
            rights: request.rights,
            now: request.now,
            expires_at: request.expires_at,
        };
        self.grants.issue(
            spec,
            Some(ParentGrant {
                id: parent.id,
                rights: parent.rights,
                depth,
            }),
        )
    }

    /// Revokes one local grant token.
    pub fn revoke_grant(
        &mut self,
        actor: PrincipalId,
        token: &GrantToken,
    ) -> Result<(), ContinuityError> {
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        if token.machine != self.machine {
            return Err(ContinuityError::WrongMachine);
        }
        self.grants.revoke_token(token)
    }

    /// Applies a local typed workspace edit. Local edits remain available while disconnected.
    pub fn edit_workspace(
        &mut self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        key: &str,
        value: Option<crate::types::TypedValue>,
        now: u64,
    ) -> Result<EditRecord, ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::EDIT, now)?;
        let seq = self
            .next_edit_seq
            .checked_add(1)
            .ok_or(ContinuityError::CounterExhausted)?;
        let record = EditRecord {
            id: EditOpId {
                replica: self.replica,
                seq,
            },
            key: String::from(key),
            value,
        };
        let local = self.local_mut(workspace_id)?;
        let _ = local.workspace.apply_edit(record.clone())?;
        self.next_edit_seq = seq;
        Ok(record)
    }

    /// Declares a pending external effect in an active workspace.
    pub fn schedule_effect(
        &mut self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        effect: ExternalEffect,
        now: u64,
    ) -> Result<(), ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::EFFECT, now)?;
        if effect.state() != EffectState::Pending {
            return Err(ContinuityError::InvalidEffectState);
        }
        let local = self.local_mut(workspace_id)?;
        local.workspace.insert_effect(effect)
    }

    /// Exports a digest-bound snapshot package for another machine.
    pub fn export_handoff(
        &self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        target_machine: MachineId,
        offered_rights: Rights,
        now: u64,
    ) -> Result<HandoffPackage, ContinuityError> {
        if self.link != LinkState::Connected {
            return Err(ContinuityError::LinkDown);
        }
        if target_machine == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        let grant = self.authorize_grant(token, workspace_id, Rights::EXPORT, now)?;
        if offered_rights.is_empty() || !offered_rights.contains(Rights::READ) {
            return Err(ContinuityError::InvalidRights);
        }
        if !offered_rights.is_subset_of(grant.rights)
            || !offered_rights.is_subset_of(Rights::TRANSFERABLE)
        {
            return Err(ContinuityError::RightsEscalation);
        }
        let local = self.local(workspace_id)?;
        let snapshot = WorkspaceSnapshot::new(
            &local.workspace,
            self.machine,
            self.architecture,
            local.generation,
            now,
        );
        let mut package = HandoffPackage {
            snapshot,
            target_machine,
            offered_rights,
            package_digest: [0u8; 32],
        };
        package.package_digest = package.compute_digest();
        Ok(package)
    }

    /// Verifies, capability-checks, and stages a handoff package locally.
    pub fn accept_handoff(
        &mut self,
        actor: PrincipalId,
        package: &HandoffPackage,
        _now: u64,
    ) -> Result<AcceptedHandoff, ContinuityError> {
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        package.verify()?;
        if package.target_machine != self.machine {
            return Err(ContinuityError::WrongTargetMachine);
        }
        let workspace = &package.snapshot.workspace;
        if let Some(existing) = self.staged.iter().find(|staged| {
            staged.accepted.workspace_id == workspace.id()
                && staged.accepted.snapshot_digest == package.snapshot.digest
        }) {
            return Ok(existing.accepted.clone());
        }
        if self.local_index(workspace.id()).is_some()
            || self
                .staged
                .iter()
                .any(|staged| staged.accepted.workspace_id == workspace.id())
        {
            return Err(ContinuityError::WorkspaceAlreadyExists);
        }
        if self.staged.len() >= MAX_STAGED_HANDOFFS {
            return Err(ContinuityError::HandoffLimitReached);
        }
        if workspace.schema_version() != self.capabilities.schema_version {
            return Err(ContinuityError::IncompatibleSchema);
        }
        for requirement in workspace.required_components() {
            let mut name_present = false;
            let mut version_compatible = false;
            for component in &self.capabilities.components {
                if component.name == requirement.name {
                    name_present = true;
                    if requirement.accepts(&component.version) {
                        version_compatible = true;
                        break;
                    }
                }
            }
            if !name_present {
                return Err(ContinuityError::MissingComponent);
            }
            if !version_compatible {
                return Err(ContinuityError::IncompatibleComponentVersion);
            }
        }
        let handoff_id = self
            .next_handoff_id
            .checked_add(1)
            .ok_or(ContinuityError::CounterExhausted)?;
        self.next_handoff_id = handoff_id;
        let accepted = AcceptedHandoff {
            handoff_id,
            workspace_id: workspace.id(),
            snapshot_digest: package.snapshot.digest,
            source_machine: package.snapshot.source_machine,
            source_architecture: package.snapshot.source_architecture,
            offered_rights: package.offered_rights,
            source_generation: package.snapshot.source_generation,
        };
        self.staged.push(StagedHandoff {
            accepted: accepted.clone(),
            package: package.clone(),
            resume_receipt: None,
        });
        Ok(accepted)
    }

    /// Resumes a staged workspace under a new local generation with zero carried grants.
    ///
    /// Repeating resume with the same handoff id is idempotent and returns the original receipt
    /// without overwriting destination edits or effect state.
    pub fn resume_handoff(
        &mut self,
        actor: PrincipalId,
        handoff_id: u64,
        _now: u64,
    ) -> Result<ResumeReceipt, ContinuityError> {
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        let staged_index = self
            .staged
            .iter()
            .position(|staged| staged.accepted.handoff_id == handoff_id)
            .ok_or(ContinuityError::HandoffNotFound)?;
        if let Some(receipt) = &self.staged[staged_index].resume_receipt {
            return Ok(receipt.clone());
        }
        let package = self.staged[staged_index].package.clone();
        let accepted = self.staged[staged_index].accepted.clone();
        package.verify()?;
        if self.local_index(accepted.workspace_id).is_some() {
            return Err(ContinuityError::WorkspaceAlreadyExists);
        }
        let generation = package
            .snapshot
            .source_generation
            .checked_add(1)
            .ok_or(ContinuityError::GenerationOverflow)?;
        let workspace = package.snapshot.workspace.clone();
        let pending_effect_count = workspace
            .effects()
            .iter()
            .filter(|effect| !effect.state().is_committed())
            .count() as u32;
        let committed_effect_count = workspace
            .effects()
            .iter()
            .filter(|effect| effect.state().is_committed())
            .count() as u32;
        let handoff_base = workspace.clone();
        self.workspaces.push(LocalWorkspace {
            workspace,
            generation,
            source_machine: accepted.source_machine,
            source_architecture: accepted.source_architecture,
            offered_rights: Some(accepted.offered_rights),
            moved_out: false,
            handoff_base: Some(handoff_base),
        });
        let receipt = ResumeReceipt {
            handoff_id,
            workspace_id: accepted.workspace_id,
            snapshot_digest: accepted.snapshot_digest,
            source_machine: accepted.source_machine,
            destination_machine: self.machine,
            destination_architecture: self.architecture,
            generation,
            pending_effect_count,
            committed_effect_count,
        };
        self.staged[staged_index].resume_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    /// Exports the current local workspace state as a digest-verified reconnect envelope.
    pub fn export_state(
        &self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        now: u64,
    ) -> Result<WorkspaceEnvelope, ContinuityError> {
        if self.link != LinkState::Connected {
            return Err(ContinuityError::LinkDown);
        }
        let _ = self.authorize_grant(token, workspace_id, Rights::READ, now)?;
        let local = self.local(workspace_id)?;
        Ok(WorkspaceEnvelope::new(local.workspace.clone()))
    }

    /// Previews three-way reconciliation of a reconnected origin state against the destination.
    pub fn preview_reconciliation(
        &self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        envelope: &WorkspaceEnvelope,
        now: u64,
    ) -> Result<Reconciliation, ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::READ, now)?;
        envelope.verify()?;
        if envelope.workspace.id() != workspace_id {
            return Err(ContinuityError::WorkspaceMismatch);
        }
        let local = self.local(workspace_id)?;
        let base = local
            .handoff_base
            .as_ref()
            .ok_or(ContinuityError::NoHandoffBase)?;
        let destination = local.workspace.clone();
        three_way_reconcile(base, &envelope.workspace, &destination)
    }

    /// Deterministically commits reconciled state; unresolved conflicts fail closed.
    pub fn commit_reconciliation(
        &mut self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        envelope: &WorkspaceEnvelope,
        choices: &[ConflictChoice],
        now: u64,
    ) -> Result<ReconcileReceipt, ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::EDIT, now)?;
        envelope.verify()?;
        if envelope.workspace.id() != workspace_id {
            return Err(ContinuityError::WorkspaceMismatch);
        }
        let base = self
            .local(workspace_id)?
            .handoff_base
            .as_ref()
            .ok_or(ContinuityError::NoHandoffBase)?
            .clone();
        let destination = self.local(workspace_id)?.workspace.clone();
        let (merged, conflicts_resolved) =
            match three_way_reconcile(&base, &envelope.workspace, &destination)? {
                Reconciliation::Clean(merged) => {
                    if !choices.is_empty() {
                        return Err(ContinuityError::ConflictResolutionMismatch);
                    }
                    (merged, 0usize)
                }
                Reconciliation::Conflict(report) => {
                    let resolved =
                        report.resolve(&base, &envelope.workspace, &destination, choices)?;
                    (resolved, report.conflict_count())
                }
            };
        let receipt = ReconcileReceipt {
            workspace_id,
            merged_digest: merged.digest(),
            conflicts_resolved,
            edits_merged: merged.edit_log().len(),
            effects_merged: merged.effects().len(),
        };
        self.local_mut(workspace_id)?.workspace = merged;
        Ok(receipt)
    }

    /// Dispatches one pending workspace effect through the idempotent external ledger.
    pub fn dispatch_effect(
        &mut self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        effect_id: crate::types::EffectId,
        ledger: &mut EffectLedger,
        now: u64,
    ) -> Result<DispatchOutcome, ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::EFFECT, now)?;
        if self.link != LinkState::Connected {
            return Err(ContinuityError::LinkDown);
        }
        let (effect, generation) = {
            let local = self.local(workspace_id)?;
            let effect = local
                .workspace
                .effect(effect_id)
                .ok_or(ContinuityError::EffectNotFound)?
                .clone();
            (effect, local.generation)
        };
        if let EffectState::Committed { receipt_id } = effect.state() {
            return Ok(DispatchOutcome::AlreadyCommitted { receipt_id });
        }
        let request = EffectDispatch::from_effect(&effect, generation)?;
        match ledger.dispatch(&request) {
            Ok(result) => {
                let receipt = result.receipt;
                let executed = result.executed;
                self.local_mut(workspace_id)?.workspace.set_effect_state(
                    effect_id,
                    EffectState::Committed {
                        receipt_id: receipt.receipt_id,
                    },
                )?;
                Ok(DispatchOutcome::Committed { receipt, executed })
            }
            Err(ContinuityError::AckLost) => {
                self.local_mut(workspace_id)?
                    .workspace
                    .set_effect_state(effect_id, EffectState::Dispatched)?;
                Ok(DispatchOutcome::UnknownAck)
            }
            Err(error) => Err(error),
        }
    }

    /// Reconciles every pending/dispatched effect by fencing, querying, and idempotent retry.
    pub fn reconcile_effects(
        &mut self,
        token: &GrantToken,
        workspace_id: WorkspaceId,
        ledger: &mut EffectLedger,
        now: u64,
    ) -> Result<EffectReconciliationReport, ContinuityError> {
        let _ = self.authorize_grant(token, workspace_id, Rights::EFFECT, now)?;
        if self.link != LinkState::Connected {
            return Err(ContinuityError::LinkDown);
        }
        let (mut workspace, generation) = {
            let local = self.local(workspace_id)?;
            (local.workspace.clone(), local.generation)
        };
        let duplicate_before = ledger.duplicate_suppressed();
        let mut report = EffectReconciliationReport::default();
        let effects = workspace.effects().to_vec();
        for effect in effects {
            if effect.state().is_committed() {
                report.already_committed += 1;
                continue;
            }
            ledger.fence(effect.idempotency_key(), generation)?;
            if let Some(receipt) = ledger.query(effect.idempotency_key()) {
                if receipt.effect_id != effect.effect_id()
                    || receipt.request_digest != effect.request_digest()
                {
                    return Err(ContinuityError::IdempotencyConflict);
                }
                workspace.set_effect_state(
                    effect.effect_id(),
                    EffectState::Committed {
                        receipt_id: receipt.receipt_id,
                    },
                )?;
                report.reconciled_from_service += 1;
                continue;
            }
            let was_dispatched = effect.state() == EffectState::Dispatched;
            let request = EffectDispatch::from_effect(&effect, generation)?;
            match ledger.dispatch(&request) {
                Ok(result) => {
                    workspace.set_effect_state(
                        effect.effect_id(),
                        EffectState::Committed {
                            receipt_id: result.receipt.receipt_id,
                        },
                    )?;
                    if was_dispatched {
                        report.retried_after_dispatch += 1;
                    } else {
                        report.dispatched_pending += 1;
                    }
                }
                Err(ContinuityError::AckLost) => {
                    workspace.set_effect_state(effect.effect_id(), EffectState::Dispatched)?;
                    report.ack_unknown += 1;
                }
                Err(error) => return Err(error),
            }
        }
        report.pending_remaining = workspace
            .effects()
            .iter()
            .filter(|effect| !effect.state().is_committed())
            .count() as u32;
        report.duplicate_suppressed_delta =
            (ledger.duplicate_suppressed() - duplicate_before) as u32;
        report.total_executions = ledger.total_executions();
        self.local_mut(workspace_id)?.workspace = workspace;
        Ok(report)
    }

    /// Retires the originating copy after destination resume: revokes all old workspace grants
    /// and marks the local workspace moved out. Old tokens are never accepted again.
    pub fn finalize_handoff_reconnect(
        &mut self,
        actor: PrincipalId,
        workspace_id: WorkspaceId,
        resume: &ResumeReceipt,
        _now: u64,
    ) -> Result<RetireReceipt, ContinuityError> {
        if self.link != LinkState::Connected {
            return Err(ContinuityError::LinkDown);
        }
        if actor != self.owner {
            return Err(ContinuityError::Unauthorized);
        }
        let local = self.local(workspace_id)?;
        if resume.workspace_id != workspace_id
            || resume.source_machine != self.machine
            || resume.destination_machine == self.machine
        {
            return Err(ContinuityError::ReceiptMismatch);
        }
        if local.moved_out {
            return Ok(RetireReceipt {
                workspace_id,
                revoked_grants: 0,
                retired: false,
            });
        }
        let revoked_grants = self.grants.revoke_workspace(workspace_id);
        self.local_mut(workspace_id)?.moved_out = true;
        Ok(RetireReceipt {
            workspace_id,
            revoked_grants,
            retired: true,
        })
    }

    fn local_index(&self, workspace_id: WorkspaceId) -> Option<usize> {
        self.workspaces
            .iter()
            .position(|local| local.workspace.id() == workspace_id)
    }

    fn local(&self, workspace_id: WorkspaceId) -> Result<&LocalWorkspace, ContinuityError> {
        self.local_index(workspace_id)
            .map(|index| &self.workspaces[index])
            .ok_or(ContinuityError::WorkspaceNotFound)
    }

    fn local_mut(
        &mut self,
        workspace_id: WorkspaceId,
    ) -> Result<&mut LocalWorkspace, ContinuityError> {
        self.local_index(workspace_id)
            .map(|index| &mut self.workspaces[index])
            .ok_or(ContinuityError::WorkspaceNotFound)
    }
}
