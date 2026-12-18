//! Kernel capability facade for derivation, attenuation, generation validation,
//! branch revocation, depth limits, and deferred reclamation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use auxos_kernel_ipc::{KernelAuthority, RevocationProgress};

pub use auxos_kernel_ipc::{
    BootstrapGrant, Bounds, Epoch, Generation, GrantId, Handle, MessageId, ModelError, ObjectId,
    ObjectKind, Operation, Outcome, RevocationId, Rights, SlotIndex, TaskId, TransferMode,
};

/// Kernel-facing capability space with explicit revocation observation.
pub struct CapabilitySpace {
    authority: KernelAuthority,
}

impl core::fmt::Debug for CapabilitySpace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CapabilitySpace")
            .field("authority", &self.authority)
            .finish()
    }
}

impl CapabilitySpace {
    /// Construct a fixed-capacity capability space with a root task and budget.
    pub fn new(bounds: Bounds, root_budget: u64) -> Result<Self, ModelError> {
        let authority = KernelAuthority::new(bounds, root_budget)?;
        Ok(Self { authority })
    }

    /// Execute any authority transition while preserving exact `SPEC` semantics.
    pub fn step(&mut self, operation: Operation) -> Result<Outcome, ModelError> {
        self.authority.step(operation)
    }

    /// Derive an attenuated child handle (rights must be a subset; depth bounded).
    pub fn derive(
        &mut self,
        task: TaskId,
        source: Handle,
        new_rights: Rights,
    ) -> Result<Outcome, ModelError> {
        self.step(Operation::Derive {
            task,
            source,
            new_rights,
        })
    }

    /// Copy a transferable handle into another free slot with a child grant.
    pub fn copy(&mut self, task: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        self.step(Operation::Copy { task, source })
    }

    /// Move a handle between local slots, retiring/bumping the source generation.
    pub fn move_handle(&mut self, task: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        self.step(Operation::Move { task, source })
    }

    /// Close a handle, bumping its slot generation or retiring the slot.
    pub fn close_handle(&mut self, task: TaskId, handle: Handle) -> Result<Outcome, ModelError> {
        self.step(Operation::CloseHandle { task, handle })
    }

    /// Revoke an entire grant branch at one epoch, leaving sibling branches intact.
    pub fn revoke(&mut self, task: TaskId, handle: Handle) -> Result<Outcome, ModelError> {
        self.step(Operation::Revoke { task, handle })
    }

    /// Execute deferred reclamation of revoked branches and queued transfers.
    pub fn reclaim_revoked(&mut self) -> Result<Outcome, ModelError> {
        self.step(Operation::ReclaimRevoked)
    }

    /// Admit an operation against a live, non-revoked handle with sufficient rights/budget.
    pub fn admit(
        &mut self,
        task: TaskId,
        handle: Handle,
        required: Rights,
        cost: u64,
    ) -> Result<Outcome, ModelError> {
        self.step(Operation::Admit {
            task,
            handle,
            required,
            cost,
        })
    }

    pub const fn bounds(&self) -> Bounds {
        self.authority.bounds()
    }

    pub const fn epoch(&self) -> Epoch {
        self.authority.epoch()
    }

    pub const fn task_count(&self) -> usize {
        self.authority.task_count()
    }

    pub const fn object_count(&self) -> usize {
        self.authority.object_count()
    }

    pub const fn grant_count(&self) -> usize {
        self.authority.grant_count()
    }

    pub const fn revocation_count(&self) -> usize {
        self.authority.revocation_count()
    }

    /// Number of slots permanently retired after reaching `max_generation`.
    pub fn retired_slot_count(&self) -> u64 {
        self.authority.retired_slot_count()
    }

    /// Whether a live handle currently points into a revoked grant branch.
    pub fn handle_grant_revoked(&self, task: TaskId, handle: Handle) -> bool {
        self.authority.handle_grant_revoked(task, handle)
    }

    /// Deferred reclamation progress for one revocation receipt.
    pub fn revocation_progress(&self, id: RevocationId) -> Option<RevocationProgress> {
        self.authority.revocation_progress(id)
    }

    /// Count of revocation receipts awaiting deferred reclamation.
    pub fn pending_revocations(&self) -> usize {
        self.authority.pending_revocation_count()
    }
}
