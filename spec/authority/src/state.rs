use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::types::{
    Bounds, Epoch, Generation, GrantId, Handle, MessageId, ModelError, ObjectId, ObjectKind,
    RevocationId, Rights, SlotIndex, TaskId, TransferMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    /// Free slot; the next installation receives `next_generation`.
    Empty { next_generation: Generation },
    /// Live handle occupying this slot at `generation`.
    Occupied {
        generation: Generation,
        grant: GrantId,
    },
    /// Handle moved into a queued IPC transfer; held until receive commits or rollback restores it.
    PendingMove {
        generation: Generation,
        grant: GrantId,
        message_id: MessageId,
    },
    /// Receiving slot reserved by an in-flight IPC transfer; commits at `next_generation` on receive.
    Reserved {
        next_generation: Generation,
        message_id: MessageId,
    },
    /// Permanently retired after freeing a handle at `bounds.max_generation`.
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub state: SlotState,
    /// Highest generation ever issued from this slot (0 until first allocation).
    pub highest_issued: u16,
}

impl Slot {
    pub const fn new_empty() -> Self {
        Self {
            state: SlotState::Empty {
                next_generation: Generation(1),
            },
            highest_issued: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskLifecycle {
    Alive,
    Dying {
        killed_at: Epoch,
    },
    Dead {
        killed_at: Epoch,
        reclaimed_at: Epoch,
    },
}

impl TaskLifecycle {
    pub const fn is_alive(self) -> bool {
        matches!(self, TaskLifecycle::Alive)
    }

    pub const fn tag(self) -> u8 {
        match self {
            TaskLifecycle::Alive => 0,
            TaskLifecycle::Dying { .. } => 1,
            TaskLifecycle::Dead { .. } => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetAccount {
    pub limit: u64,
    pub reserved_self: u64,
    pub spent_self: u64,
    pub reserved_subtree: u64,
    pub spent_subtree: u64,
}

impl BudgetAccount {
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            reserved_self: 0,
            spent_self: 0,
            reserved_subtree: 0,
            spent_subtree: 0,
        }
    }

    pub const fn available(&self) -> u64 {
        self.limit
            .saturating_sub(self.reserved_subtree.saturating_add(self.spent_subtree))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub id: TaskId,
    pub parent: Option<TaskId>,
    pub lifecycle: TaskLifecycle,
    pub slots: Vec<Slot>,
    pub budget: BudgetAccount,
}

impl Task {
    pub(crate) fn new(
        id: TaskId,
        parent: Option<TaskId>,
        slots_per_task: u16,
        budget_limit: u64,
    ) -> Self {
        Self {
            id,
            parent,
            lifecycle: TaskLifecycle::Alive,
            slots: vec![Slot::new_empty(); slots_per_task as usize],
            budget: BudgetAccount::new(budget_limit),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: GrantId,
    pub object: ObjectId,
    pub rights: Rights,
    pub parent: Option<GrantId>,
    pub depth: u8,
    pub issued_at: Epoch,
    pub revoked_at: Option<Epoch>,
    pub last_admitted_at: Option<Epoch>,
    pub last_delivered_at: Option<Epoch>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedTransfer {
    pub id: MessageId,
    pub sender: TaskId,
    pub sender_slot: Option<SlotIndex>,
    pub receiver: TaskId,
    /// Handle the receiver will hold once `Receive` commits; its slot is `Reserved` until then.
    pub receiver_handle: Handle,
    pub send_endpoint_grant: GrantId,
    pub payload_grant: GrantId,
    pub mode: TransferMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointState {
    pub owner: TaskId,
    pub queue: VecDeque<QueuedTransfer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelObject {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub endpoint: Option<EndpointState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationReceipt {
    pub id: RevocationId,
    pub root_grant: GrantId,
    pub revoked_at: Epoch,
    pub reclaimed_at: Option<Epoch>,
    pub reclaimed_slots: u32,
    pub purged_messages: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityModel {
    pub bounds: Bounds,
    pub epoch: Epoch,
    pub tasks: Vec<Task>,
    pub objects: Vec<KernelObject>,
    pub grants: Vec<Grant>,
    pub revocations: Vec<RevocationReceipt>,
    pub next_message_id: u64,
}

impl AuthorityModel {
    pub fn new(bounds: Bounds, root_budget: u64) -> Result<Self, ModelError> {
        bounds.validate()?;
        let root = Task::new(TaskId(0), None, bounds.max_slots_per_task, root_budget);
        Ok(Self {
            bounds,
            epoch: Epoch(0),
            tasks: vec![root],
            objects: Vec::new(),
            grants: Vec::new(),
            revocations: Vec::new(),
            next_message_id: 1,
        })
    }

    pub fn task(&self, id: TaskId) -> Result<&Task, ModelError> {
        self.tasks
            .get(id.0 as usize)
            .ok_or(ModelError::TaskNotFound)
    }

    pub fn grant(&self, id: GrantId) -> Option<&Grant> {
        self.grants.get(id.0 as usize)
    }

    pub fn object(&self, id: ObjectId) -> Option<&KernelObject> {
        self.objects.get(id.0 as usize)
    }

    /// Returns the earliest revocation epoch along `grant`'s lineage (self or any ancestor).
    pub fn effective_revoked_epoch(&self, grant: GrantId) -> Option<Epoch> {
        effective_revoked_epoch_in(&self.grants, grant)
    }

    pub fn is_grant_revoked(&self, grant: GrantId) -> bool {
        self.effective_revoked_epoch(grant).is_some()
    }

    pub fn is_grant_in_branch(&self, grant: GrantId, root: GrantId) -> bool {
        is_grant_in_branch_in(&self.grants, grant, root)
    }

    /// Number of grants reserved for queued `Copy` transfers not yet committed by `Receive`.
    pub fn pending_copy_grants(&self) -> usize {
        self.objects
            .iter()
            .filter_map(|obj| obj.endpoint.as_ref())
            .flat_map(|ep| ep.queue.iter())
            .filter(|msg| msg.mode == TransferMode::Copy)
            .count()
    }

    /// The handle the next installation into `task_id` would mint (first `Empty` slot).
    pub fn next_free_handle(&self, task_id: TaskId) -> Option<Handle> {
        let task = self.tasks.get(task_id.0 as usize)?;
        task.slots
            .iter()
            .enumerate()
            .find_map(|(idx, slot)| match slot.state {
                SlotState::Empty { next_generation } => Some(Handle {
                    slot: SlotIndex(idx as u16),
                    generation: next_generation,
                }),
                _ => None,
            })
    }

    pub fn ancestor_chain(&self, task_id: TaskId) -> Result<Vec<TaskId>, ModelError> {
        let mut chain = Vec::new();
        let mut cursor = Some(task_id);
        while let Some(id) = cursor {
            let task = self.task(id)?;
            chain.push(id);
            cursor = task.parent;
        }
        Ok(chain)
    }

    pub(crate) fn check_budget_available(
        &self,
        chain: &[TaskId],
        amount: u64,
    ) -> Result<(), ModelError> {
        for &id in chain {
            let b = &self.tasks[id.0 as usize].budget;
            let used = b
                .reserved_subtree
                .checked_add(b.spent_subtree)
                .and_then(|sum| sum.checked_add(amount))
                .ok_or(ModelError::BudgetOverflow)?;
            if used > b.limit {
                return Err(ModelError::InsufficientBudget);
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_handle(
        &self,
        task_id: TaskId,
        handle: Handle,
    ) -> Result<GrantId, ModelError> {
        let task = self.task(task_id)?;
        if !task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        let slot = task
            .slots
            .get(handle.slot.0 as usize)
            .ok_or(ModelError::SlotOutOfRange)?;
        match slot.state {
            SlotState::Empty { .. } | SlotState::Reserved { .. } => {
                if slot.highest_issued > 0 && handle.generation.0 <= slot.highest_issued {
                    Err(ModelError::StaleGeneration)
                } else {
                    Err(ModelError::SlotEmpty)
                }
            }
            SlotState::Retired => Err(ModelError::SlotRetired),
            SlotState::PendingMove { generation, .. } => {
                if generation != handle.generation {
                    Err(ModelError::StaleGeneration)
                } else {
                    Err(ModelError::HandleInFlight)
                }
            }
            SlotState::Occupied { generation, grant } => {
                if generation != handle.generation {
                    return Err(ModelError::StaleGeneration);
                }
                if self.is_grant_revoked(grant) {
                    return Err(ModelError::GrantRevoked);
                }
                Ok(grant)
            }
        }
    }

    /// Free an occupied or pending-move slot, incrementing generation or permanently retiring it
    /// when `generation == bounds.max_generation`. Returns `true` if the slot retired.
    pub(crate) fn free_slot_at(&mut self, task_id: TaskId, slot_idx: SlotIndex) -> bool {
        let max_gen = self.bounds.max_generation;
        let slot = &mut self.tasks[task_id.0 as usize].slots[slot_idx.0 as usize];
        let current_gen = match slot.state {
            SlotState::Occupied { generation, .. } | SlotState::PendingMove { generation, .. } => {
                generation.0
            }
            _ => return false,
        };
        if current_gen >= max_gen {
            slot.state = SlotState::Retired;
            true
        } else {
            slot.state = SlotState::Empty {
                next_generation: Generation(current_gen + 1),
            };
            false
        }
    }

    /// Install `grant` at `handle`, which came from `next_free_handle` (or a `Reserved` slot
    /// minted from it) in the same transition.
    pub(crate) fn install_handle(&mut self, task_id: TaskId, handle: Handle, grant: GrantId) {
        let slot = &mut self.tasks[task_id.0 as usize].slots[handle.slot.0 as usize];
        slot.state = SlotState::Occupied {
            generation: handle.generation,
            grant,
        };
        slot.highest_issued = handle.generation.0;
    }

    /// Release a `Reserved` slot back to `Empty` without consuming its generation.
    pub(crate) fn release_reserved_slot(&mut self, task_id: TaskId, slot_idx: SlotIndex) {
        let slot = &mut self.tasks[task_id.0 as usize].slots[slot_idx.0 as usize];
        if let SlotState::Reserved {
            next_generation, ..
        } = slot.state
        {
            slot.state = SlotState::Empty { next_generation };
        }
    }

    /// Exact canonical structural state encoding for collision-free BFS visited-state tracking.
    /// Excludes monotonic timestamps/message IDs while preserving all authority, lineage,
    /// generation, retirement, queue, revocation, and budget structure.
    pub fn structural_state_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&(self.tasks.len() as u16).to_le_bytes());
        for task in &self.tasks {
            out.push(task.lifecycle.tag());
            match task.parent {
                None => out.extend_from_slice(&u16::MAX.to_le_bytes()),
                Some(p) => out.extend_from_slice(&p.0.to_le_bytes()),
            }
            out.extend_from_slice(&task.budget.limit.to_le_bytes());
            out.extend_from_slice(&task.budget.reserved_self.to_le_bytes());
            out.extend_from_slice(&task.budget.spent_self.to_le_bytes());
            out.extend_from_slice(&task.budget.reserved_subtree.to_le_bytes());
            out.extend_from_slice(&task.budget.spent_subtree.to_le_bytes());
            for slot in &task.slots {
                out.extend_from_slice(&slot.highest_issued.to_le_bytes());
                match slot.state {
                    SlotState::Empty { next_generation } => {
                        out.push(0);
                        out.extend_from_slice(&next_generation.0.to_le_bytes());
                    }
                    SlotState::Occupied { generation, grant } => {
                        out.push(1);
                        out.extend_from_slice(&generation.0.to_le_bytes());
                        out.extend_from_slice(&grant.0.to_le_bytes());
                    }
                    SlotState::PendingMove {
                        generation, grant, ..
                    } => {
                        out.push(2);
                        out.extend_from_slice(&generation.0.to_le_bytes());
                        out.extend_from_slice(&grant.0.to_le_bytes());
                    }
                    SlotState::Reserved {
                        next_generation, ..
                    } => {
                        out.push(3);
                        out.extend_from_slice(&next_generation.0.to_le_bytes());
                    }
                    SlotState::Retired => {
                        out.push(4);
                    }
                }
            }
        }
        out.extend_from_slice(&(self.objects.len() as u16).to_le_bytes());
        for obj in &self.objects {
            out.push(obj.kind.tag());
            if let Some(ep) = &obj.endpoint {
                out.extend_from_slice(&ep.owner.0.to_le_bytes());
                out.extend_from_slice(&(ep.queue.len() as u16).to_le_bytes());
                for msg in &ep.queue {
                    out.extend_from_slice(&msg.sender.0.to_le_bytes());
                    out.extend_from_slice(&msg.sender_slot.map_or(u16::MAX, |s| s.0).to_le_bytes());
                    out.extend_from_slice(&msg.receiver.0.to_le_bytes());
                    out.extend_from_slice(&msg.receiver_handle.slot.0.to_le_bytes());
                    out.extend_from_slice(&msg.receiver_handle.generation.0.to_le_bytes());
                    out.extend_from_slice(&msg.send_endpoint_grant.0.to_le_bytes());
                    out.extend_from_slice(&msg.payload_grant.0.to_le_bytes());
                    out.push(msg.mode.tag());
                }
            }
        }
        out.extend_from_slice(&(self.grants.len() as u32).to_le_bytes());
        for g in &self.grants {
            out.extend_from_slice(&g.object.0.to_le_bytes());
            out.push(g.rights.bits());
            out.extend_from_slice(&g.parent.map_or(u32::MAX, |p| p.0).to_le_bytes());
            out.push(g.depth);
            out.push(u8::from(g.revoked_at.is_some()));
        }
        out.extend_from_slice(&(self.revocations.len() as u32).to_le_bytes());
        for r in &self.revocations {
            out.extend_from_slice(&r.root_grant.0.to_le_bytes());
            out.push(u8::from(r.reclaimed_at.is_some()));
        }
        out
    }
}

pub(crate) fn effective_revoked_epoch_in(grants: &[Grant], grant: GrantId) -> Option<Epoch> {
    let mut earliest: Option<Epoch> = None;
    let mut cursor = Some(grant);
    let mut steps = 0usize;
    while let Some(id) = cursor {
        if steps > grants.len() {
            break;
        }
        steps += 1;
        let Some(node) = grants.get(id.0 as usize) else {
            break;
        };
        if let Some(rev) = node.revoked_at {
            earliest = Some(match earliest {
                Some(prev) if prev <= rev => prev,
                _ => rev,
            });
        }
        cursor = node.parent;
    }
    earliest
}

pub(crate) fn is_grant_in_branch_in(grants: &[Grant], grant: GrantId, root: GrantId) -> bool {
    let mut cursor = Some(grant);
    let mut steps = 0usize;
    while let Some(id) = cursor {
        if id == root {
            return true;
        }
        if steps > grants.len() {
            break;
        }
        steps += 1;
        cursor = grants.get(id.0 as usize).and_then(|g| g.parent);
    }
    false
}
