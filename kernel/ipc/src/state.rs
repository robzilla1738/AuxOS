//! Fixed-capacity kernel authority, endpoint, notification, and interrupt state.

use core::fmt;

use crate::types::{
    Bounds, Epoch, GrantId, Handle, MessageId, ModelError, ObjectId, ObjectKind, RevocationId,
    RevocationProgress, Rights, SlotIndex, TaskId, TransferMode,
};

/// Hard upper bounds of the zero-allocation kernel tables.
pub const MAX_TASKS: usize = 8;
pub const MAX_SLOTS_PER_TASK: usize = 8;
pub const MAX_OBJECTS: usize = 8;
pub const MAX_GRANTS: usize = 32;
pub const MAX_ENDPOINT_QUEUE: usize = 8;
pub const MAX_REVOCATIONS: usize = 32;
pub const MAX_WAITERS: usize = 4;
pub const MAX_INTERRUPTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotState {
    Empty {
        next_generation: u16,
    },
    Occupied {
        generation: u16,
        grant: GrantId,
    },
    PendingMove {
        generation: u16,
        grant: GrantId,
        message_id: MessageId,
    },
    Reserved {
        next_generation: u16,
        message_id: MessageId,
    },
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) state: SlotState,
    pub(crate) highest_issued: u16,
}

impl Slot {
    pub(crate) const fn new_empty() -> Self {
        Self {
            state: SlotState::Empty { next_generation: 1 },
            highest_issued: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskLifecycle {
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
    pub(crate) const fn is_alive(self) -> bool {
        matches!(self, Self::Alive)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetAccount {
    pub(crate) limit: u64,
    pub(crate) reserved_self: u64,
    pub(crate) spent_self: u64,
    pub(crate) reserved_subtree: u64,
    pub(crate) spent_subtree: u64,
}

impl BudgetAccount {
    const fn new(limit: u64) -> Self {
        Self {
            limit,
            reserved_self: 0,
            spent_self: 0,
            reserved_subtree: 0,
            spent_subtree: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Task {
    pub(crate) parent: Option<TaskId>,
    pub(crate) lifecycle: TaskLifecycle,
    pub(crate) slots: [Slot; MAX_SLOTS_PER_TASK],
    pub(crate) budget: BudgetAccount,
}

impl Task {
    pub(crate) const fn new(parent: Option<TaskId>, budget_limit: u64) -> Self {
        Self {
            parent,
            lifecycle: TaskLifecycle::Alive,
            slots: [Slot::new_empty(); MAX_SLOTS_PER_TASK],
            budget: BudgetAccount::new(budget_limit),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) id: GrantId,
    pub(crate) object: ObjectId,
    pub(crate) rights: Rights,
    pub(crate) parent: Option<GrantId>,
    pub(crate) depth: u8,
    pub(crate) issued_at: Epoch,
    pub(crate) revoked_at: Option<Epoch>,
    pub(crate) last_admitted_at: Option<Epoch>,
    pub(crate) last_delivered_at: Option<Epoch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueuedTransfer {
    pub(crate) id: MessageId,
    pub(crate) sender: TaskId,
    pub(crate) sender_slot: Option<SlotIndex>,
    pub(crate) receiver: TaskId,
    pub(crate) receiver_handle: Handle,
    pub(crate) send_endpoint_grant: GrantId,
    pub(crate) payload_grant: GrantId,
    pub(crate) mode: TransferMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EndpointState {
    pub(crate) owner: TaskId,
    pub(crate) queue: [QueuedTransfer; MAX_ENDPOINT_QUEUE],
    pub(crate) queue_len: usize,
}

impl EndpointState {
    pub(crate) const fn empty() -> Self {
        Self {
            owner: TaskId(0),
            queue: [QueuedTransfer {
                id: MessageId(0),
                sender: TaskId(0),
                sender_slot: None,
                receiver: TaskId(0),
                receiver_handle: Handle {
                    slot: SlotIndex(0),
                    generation: crate::types::Generation(0),
                },
                send_endpoint_grant: GrantId(0),
                payload_grant: GrantId(0),
                mode: TransferMode::Copy,
            }; MAX_ENDPOINT_QUEUE],
            queue_len: 0,
        }
    }

    pub(crate) fn push_back(&mut self, message: QueuedTransfer) -> bool {
        if self.queue_len >= MAX_ENDPOINT_QUEUE {
            return false;
        }
        self.queue[self.queue_len] = message;
        self.queue_len += 1;
        true
    }

    pub(crate) fn pop_front(&mut self) -> Option<QueuedTransfer> {
        if self.queue_len == 0 {
            return None;
        }
        let message = self.queue[0];
        let mut index = 1;
        while index < self.queue_len {
            self.queue[index - 1] = self.queue[index];
            index += 1;
        }
        self.queue_len -= 1;
        Some(message)
    }

    pub(crate) fn remove(&mut self, position: usize) -> Option<QueuedTransfer> {
        if position >= self.queue_len {
            return None;
        }
        let message = self.queue[position];
        let mut index = position + 1;
        while index < self.queue_len {
            self.queue[index - 1] = self.queue[index];
            index += 1;
        }
        self.queue_len -= 1;
        Some(message)
    }

    pub(crate) fn position_of(&self, message_id: MessageId) -> Option<usize> {
        let mut index = 0;
        while index < self.queue_len {
            if self.queue[index].id == message_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotificationState {
    pub(crate) owner: TaskId,
    pub(crate) pending: u32,
    pub(crate) waiters: [TaskId; MAX_WAITERS],
    pub(crate) waiter_count: usize,
}

impl NotificationState {
    pub(crate) const fn new(owner: TaskId) -> Self {
        Self {
            owner,
            pending: 0,
            waiters: [TaskId(0); MAX_WAITERS],
            waiter_count: 0,
        }
    }

    pub(crate) fn has_waiter(&self, task: TaskId) -> bool {
        let mut index = 0;
        while index < self.waiter_count {
            if self.waiters[index] == task {
                return true;
            }
            index += 1;
        }
        false
    }

    pub(crate) fn push_waiter(&mut self, task: TaskId) -> bool {
        if self.waiter_count >= MAX_WAITERS {
            return false;
        }
        self.waiters[self.waiter_count] = task;
        self.waiter_count += 1;
        true
    }

    pub(crate) fn pop_waiter(&mut self) -> Option<TaskId> {
        if self.waiter_count == 0 {
            return None;
        }
        let task = self.waiters[0];
        let mut index = 1;
        while index < self.waiter_count {
            self.waiters[index - 1] = self.waiters[index];
            index += 1;
        }
        self.waiter_count -= 1;
        Some(task)
    }

    pub(crate) fn remove_waiter(&mut self, task: TaskId) -> bool {
        let mut index = 0;
        while index < self.waiter_count {
            if self.waiters[index] == task {
                let mut shift = index + 1;
                while shift < self.waiter_count {
                    self.waiters[shift - 1] = self.waiters[shift];
                    shift += 1;
                }
                self.waiter_count -= 1;
                return true;
            }
            index += 1;
        }
        false
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct KernelObject {
    pub(crate) id: ObjectId,
    pub(crate) kind: ObjectKind,
    pub(crate) endpoint: Option<EndpointState>,
    pub(crate) notification: Option<NotificationState>,
}

impl KernelObject {
    const fn empty() -> Self {
        Self {
            id: ObjectId(0),
            kind: ObjectKind::Memory,
            endpoint: None,
            notification: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RevocationReceipt {
    pub(crate) id: RevocationId,
    pub(crate) root_grant: GrantId,
    pub(crate) revoked_at: Epoch,
    pub(crate) reclaimed_at: Option<Epoch>,
    pub(crate) reclaimed_slots: u32,
    pub(crate) purged_messages: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InterruptRoute {
    pub(crate) active: bool,
    pub(crate) enabled: bool,
    pub(crate) target_object: ObjectId,
    pub(crate) target_grant: GrantId,
    pub(crate) owner: TaskId,
    pub(crate) deliveries: u64,
    pub(crate) masked_count: u64,
}

impl InterruptRoute {
    const fn empty() -> Self {
        Self {
            active: false,
            enabled: false,
            target_object: ObjectId(0),
            target_grant: GrantId(0),
            owner: TaskId(0),
            deliveries: 0,
            masked_count: 0,
        }
    }
}

/// Bounded zero-allocation kernel authority and IPC state machine.
pub struct KernelAuthority {
    pub(crate) bounds: Bounds,
    pub(crate) epoch: Epoch,
    pub(crate) tasks: [Task; MAX_TASKS],
    pub(crate) task_count: usize,
    pub(crate) objects: [KernelObject; MAX_OBJECTS],
    pub(crate) object_count: usize,
    pub(crate) grants: [Grant; MAX_GRANTS],
    pub(crate) grant_count: usize,
    pub(crate) revocations: [RevocationReceipt; MAX_REVOCATIONS],
    pub(crate) revocation_count: usize,
    pub(crate) next_message_id: u64,
    pub(crate) routes: [InterruptRoute; MAX_INTERRUPTS],
}

impl fmt::Debug for KernelAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelAuthority")
            .field("bounds", &self.bounds)
            .field("epoch", &self.epoch)
            .field("task_count", &self.task_count)
            .field("object_count", &self.object_count)
            .field("grant_count", &self.grant_count)
            .field("revocation_count", &self.revocation_count)
            .finish()
    }
}

impl KernelAuthority {
    /// Create a kernel authority state with the same initial root task as the SPEC model.
    pub fn new(bounds: Bounds, root_budget: u64) -> Result<Self, ModelError> {
        bounds.validate()?;
        if usize::from(bounds.max_tasks) > MAX_TASKS
            || usize::from(bounds.max_slots_per_task) > MAX_SLOTS_PER_TASK
            || usize::from(bounds.max_objects) > MAX_OBJECTS
            || bounds.max_grants as usize > MAX_GRANTS
            || usize::from(bounds.max_endpoint_queue) > MAX_ENDPOINT_QUEUE
        {
            return Err(ModelError::InvalidBounds);
        }
        let root = Task::new(None, root_budget);
        let mut state = Self {
            bounds,
            epoch: Epoch(0),
            tasks: [const { Task::new(None, 0) }; MAX_TASKS],
            task_count: 1,
            objects: [const { KernelObject::empty() }; MAX_OBJECTS],
            object_count: 0,
            grants: [Grant {
                id: GrantId(0),
                object: ObjectId(0),
                rights: Rights::NONE,
                parent: None,
                depth: 0,
                issued_at: Epoch(0),
                revoked_at: None,
                last_admitted_at: None,
                last_delivered_at: None,
            }; MAX_GRANTS],
            grant_count: 0,
            revocations: [RevocationReceipt {
                id: RevocationId(0),
                root_grant: GrantId(0),
                revoked_at: Epoch(0),
                reclaimed_at: None,
                reclaimed_slots: 0,
                purged_messages: 0,
            }; MAX_REVOCATIONS],
            revocation_count: 0,
            next_message_id: 1,
            routes: [const { InterruptRoute::empty() }; MAX_INTERRUPTS],
        };
        state.tasks[0] = root;
        Ok(state)
    }

    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub const fn task_count(&self) -> usize {
        self.task_count
    }

    pub const fn object_count(&self) -> usize {
        self.object_count
    }

    pub const fn grant_count(&self) -> usize {
        self.grant_count
    }

    pub const fn revocation_count(&self) -> usize {
        self.revocation_count
    }

    /// Count slots currently permanently retired across all tasks.
    pub fn retired_slot_count(&self) -> u64 {
        let mut count = 0u64;
        let mut task_index = 0usize;
        while task_index < self.task_count {
            let mut slot_index = 0usize;
            while slot_index < usize::from(self.bounds.max_slots_per_task) {
                if matches!(
                    self.tasks[task_index].slots[slot_index].state,
                    SlotState::Retired
                ) {
                    count += 1;
                }
                slot_index += 1;
            }
            task_index += 1;
        }
        count
    }

    /// Whether a live handle's slot currently references a revoked grant branch.
    pub fn handle_grant_revoked(&self, task_id: TaskId, handle: Handle) -> bool {
        let Ok(task) = self.task(task_id) else {
            return false;
        };
        let index = usize::from(handle.slot.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return false;
        }
        match task.slots[index].state {
            SlotState::Occupied { generation, grant }
            | SlotState::PendingMove {
                generation, grant, ..
            } => generation == handle.generation.0 && self.is_grant_revoked(grant),
            _ => false,
        }
    }

    /// Observe a revocation receipt and its deferred reclamation progress.
    pub fn revocation_progress(&self, id: RevocationId) -> Option<RevocationProgress> {
        let index = id.0 as usize;
        if index >= self.revocation_count {
            return None;
        }
        let receipt = self.revocations[index];
        Some(RevocationProgress {
            id: receipt.id,
            root_grant: receipt.root_grant,
            revoked_at: receipt.revoked_at,
            reclaimed_at: receipt.reclaimed_at,
            reclaimed_slots: receipt.reclaimed_slots,
            purged_messages: receipt.purged_messages,
        })
    }

    /// Count revocation receipts awaiting deferred reclamation.
    pub fn pending_revocation_count(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < self.revocation_count {
            if self.revocations[index].reclaimed_at.is_none() {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub(crate) fn task(&self, id: TaskId) -> Result<&Task, ModelError> {
        let index = usize::from(id.0);
        if index < self.task_count {
            Ok(&self.tasks[index])
        } else {
            Err(ModelError::TaskNotFound)
        }
    }

    pub(crate) fn task_mut(&mut self, id: TaskId) -> Result<&mut Task, ModelError> {
        let index = usize::from(id.0);
        if index < self.task_count {
            Ok(&mut self.tasks[index])
        } else {
            Err(ModelError::TaskNotFound)
        }
    }

    pub(crate) fn slot_mut(
        &mut self,
        task: TaskId,
        slot: SlotIndex,
    ) -> Result<&mut Slot, ModelError> {
        let max_slots = usize::from(self.bounds.max_slots_per_task);
        let task_ref = self.task_mut(task)?;
        let index = usize::from(slot.0);
        if index < max_slots {
            Ok(&mut task_ref.slots[index])
        } else {
            Err(ModelError::SlotOutOfRange)
        }
    }

    pub(crate) fn object(&self, id: ObjectId) -> Result<&KernelObject, ModelError> {
        let index = usize::from(id.0);
        if index < self.object_count {
            Ok(&self.objects[index])
        } else {
            Err(ModelError::WrongObjectKind)
        }
    }

    pub(crate) fn object_mut(&mut self, id: ObjectId) -> Result<&mut KernelObject, ModelError> {
        let index = usize::from(id.0);
        if index < self.object_count {
            Ok(&mut self.objects[index])
        } else {
            Err(ModelError::WrongObjectKind)
        }
    }

    pub(crate) fn grant(&self, id: GrantId) -> Option<&Grant> {
        let index = id.0 as usize;
        if index < self.grant_count {
            Some(&self.grants[index])
        } else {
            None
        }
    }

    pub(crate) fn grant_mut(&mut self, id: GrantId) -> Option<&mut Grant> {
        let index = id.0 as usize;
        if index < self.grant_count {
            Some(&mut self.grants[index])
        } else {
            None
        }
    }

    pub(crate) fn notification_mut(&mut self, id: ObjectId) -> Option<&mut NotificationState> {
        let index = usize::from(id.0);
        if index >= self.object_count {
            return None;
        }
        self.objects[index].notification.as_mut()
    }

    pub(crate) fn advance_epoch(&mut self) -> Epoch {
        self.epoch = Epoch(self.epoch.0 + 1);
        self.epoch
    }

    pub(crate) fn effective_revoked_epoch(&self, grant_id: GrantId) -> Option<Epoch> {
        let mut earliest: Option<Epoch> = None;
        let mut cursor = Some(grant_id);
        let mut steps = 0usize;
        while let Some(id) = cursor {
            if steps > self.grant_count {
                break;
            }
            steps += 1;
            let Some(node) = self.grant(id) else {
                break;
            };
            if let Some(revoked) = node.revoked_at {
                earliest = Some(match earliest {
                    Some(previous) if previous <= revoked => previous,
                    _ => revoked,
                });
            }
            cursor = node.parent;
        }
        earliest
    }

    pub(crate) fn is_grant_revoked(&self, grant_id: GrantId) -> bool {
        self.effective_revoked_epoch(grant_id).is_some()
    }

    pub(crate) fn is_grant_in_branch(&self, grant_id: GrantId, root: GrantId) -> bool {
        let mut cursor = Some(grant_id);
        let mut steps = 0usize;
        while let Some(id) = cursor {
            if id == root {
                return true;
            }
            if steps > self.grant_count {
                return false;
            }
            steps += 1;
            cursor = self.grant(id).and_then(|grant| grant.parent);
        }
        false
    }

    pub(crate) fn pending_copy_grants(&self) -> usize {
        let mut pending = 0usize;
        let mut object_index = 0;
        while object_index < self.object_count {
            if let Some(endpoint) = self.objects[object_index].endpoint.as_ref() {
                let mut index = 0;
                while index < endpoint.queue_len {
                    if endpoint.queue[index].mode == TransferMode::Copy {
                        pending += 1;
                    }
                    index += 1;
                }
            }
            object_index += 1;
        }
        pending
    }

    pub(crate) fn check_grant_capacity(&self) -> Result<(), ModelError> {
        if self.grant_count + self.pending_copy_grants() >= self.bounds.max_grants as usize {
            return Err(ModelError::GrantLimitReached);
        }
        Ok(())
    }

    pub(crate) fn next_free_handle(&self, task_id: TaskId) -> Option<Handle> {
        let task = self.task(task_id).ok()?;
        let max_slots = usize::from(self.bounds.max_slots_per_task);
        let mut index = 0;
        while index < max_slots {
            if let SlotState::Empty { next_generation } = task.slots[index].state {
                return Some(Handle {
                    slot: SlotIndex(index as u16),
                    generation: crate::types::Generation(next_generation),
                });
            }
            index += 1;
        }
        None
    }

    pub(crate) fn ancestor_chain(
        &self,
        task_id: TaskId,
    ) -> Result<([TaskId; MAX_TASKS], usize), ModelError> {
        let mut chain = [TaskId(0); MAX_TASKS];
        let mut len = 0usize;
        let mut cursor = Some(task_id);
        while let Some(id) = cursor {
            let task = self.task(id)?;
            if len >= MAX_TASKS {
                return Err(ModelError::TaskNotFound);
            }
            chain[len] = id;
            len += 1;
            cursor = task.parent;
        }
        Ok((chain, len))
    }

    pub(crate) fn free_slot_at(&mut self, task_id: TaskId, slot_index: SlotIndex) -> bool {
        let index = usize::from(slot_index.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return false;
        }
        let max_generation = self.bounds.max_generation;
        let Ok(task) = self.task_mut(task_id) else {
            return false;
        };
        let slot = &mut task.slots[index];
        let current_generation = match slot.state {
            SlotState::Occupied { generation, .. } | SlotState::PendingMove { generation, .. } => {
                generation
            }
            _ => return false,
        };
        if current_generation >= max_generation {
            slot.state = SlotState::Retired;
            true
        } else {
            slot.state = SlotState::Empty {
                next_generation: current_generation + 1,
            };
            false
        }
    }

    pub(crate) fn install_handle(&mut self, task_id: TaskId, handle: Handle, grant: GrantId) {
        let index = usize::from(handle.slot.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return;
        }
        if let Ok(task) = self.task_mut(task_id) {
            task.slots[index].state = SlotState::Occupied {
                generation: handle.generation.0,
                grant,
            };
            task.slots[index].highest_issued = handle.generation.0;
        }
    }

    pub(crate) fn release_reserved_slot(&mut self, task_id: TaskId, slot_index: SlotIndex) {
        let index = usize::from(slot_index.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return;
        }
        if let Ok(task) = self.task_mut(task_id) {
            let slot = &mut task.slots[index];
            if let SlotState::Reserved {
                next_generation, ..
            } = slot.state
            {
                slot.state = SlotState::Empty { next_generation };
            }
        }
    }

    pub(crate) fn restore_pending_move_slot(&mut self, task_id: TaskId, slot_index: SlotIndex) {
        let index = usize::from(slot_index.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return;
        }
        if let Ok(task) = self.task_mut(task_id) {
            let slot = &mut task.slots[index];
            if let SlotState::PendingMove {
                generation, grant, ..
            } = slot.state
            {
                slot.state = SlotState::Occupied { generation, grant };
            }
        }
    }
}
