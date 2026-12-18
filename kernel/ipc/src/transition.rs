//! Exact state transitions matching the `SPEC` authority model.

use crate::extensions::cleanup_task_extensions;
use crate::state::{
    EndpointState, Grant, KernelAuthority, KernelObject, MAX_ENDPOINT_QUEUE, MAX_GRANTS,
    MAX_OBJECTS, MAX_REVOCATIONS, MAX_TASKS, NotificationState, QueuedTransfer, RevocationReceipt,
    SlotState, Task, TaskLifecycle,
};
use crate::types::{
    BootstrapGrant, Generation, GrantId, Handle, MessageId, ModelError, ObjectId, ObjectKind,
    Operation, Outcome, RevocationId, Rights, SlotIndex, TaskId, TransferMode,
};

const fn empty_queued_transfer() -> QueuedTransfer {
    QueuedTransfer {
        id: MessageId(0),
        sender: TaskId(0),
        sender_slot: None,
        receiver: TaskId(0),
        receiver_handle: Handle {
            slot: SlotIndex(0),
            generation: Generation(0),
        },
        send_endpoint_grant: GrantId(0),
        payload_grant: GrantId(0),
        mode: TransferMode::Copy,
    }
}

impl KernelAuthority {
    /// Execute one authority/IPC state transition. Any `Err` leaves state unchanged.
    pub fn step(&mut self, op: Operation) -> Result<Outcome, ModelError> {
        match op {
            Operation::CreateTask {
                parent,
                budget_limit,
                bootstrap,
            } => self.op_create_task(parent, budget_limit, bootstrap),
            Operation::KillTask { task } => self.op_kill_task(task),
            Operation::ReclaimTask { task } => self.op_reclaim_task(task),
            Operation::IssueRoot {
                target_task,
                kind,
                rights,
            } => self.op_issue_root(target_task, kind, rights),
            Operation::Derive {
                task,
                source,
                new_rights,
            } => self.op_derive(task, source, new_rights),
            Operation::Copy { task, source } => self.op_copy(task, source),
            Operation::Move { task, source } => self.op_move(task, source),
            Operation::CloseHandle { task, handle } => self.op_close_handle(task, handle),
            Operation::Send {
                sender,
                endpoint,
                payload,
                mode,
            } => self.op_send(sender, endpoint, payload, mode),
            Operation::Receive { receiver, endpoint } => self.op_receive(receiver, endpoint),
            Operation::CancelSend { sender, message_id } => self.op_cancel_send(sender, message_id),
            Operation::Admit {
                task,
                handle,
                required,
                cost,
            } => self.op_admit(task, handle, required, cost),
            Operation::Revoke { task, handle } => self.op_revoke(task, handle),
            Operation::ReclaimRevoked => self.op_reclaim_revoked(),
            Operation::ReserveBudget { task, amount } => self.op_reserve_budget(task, amount),
            Operation::SpendBudget { task, amount } => self.op_spend_budget(task, amount),
            Operation::ReleaseBudget { task, amount } => self.op_release_budget(task, amount),
        }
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
        let index = usize::from(handle.slot.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return Err(ModelError::SlotOutOfRange);
        }
        let slot = &task.slots[index];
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
                if generation != handle.generation.0 {
                    Err(ModelError::StaleGeneration)
                } else {
                    Err(ModelError::HandleInFlight)
                }
            }
            SlotState::Occupied { generation, grant } => {
                if generation != handle.generation.0 {
                    return Err(ModelError::StaleGeneration);
                }
                if self.is_grant_revoked(grant) {
                    return Err(ModelError::GrantRevoked);
                }
                Ok(grant)
            }
        }
    }

    fn check_budget_available(
        &self,
        chain: &[TaskId; MAX_TASKS],
        chain_len: usize,
        amount: u64,
    ) -> Result<(), ModelError> {
        let mut index = 0;
        while index < chain_len {
            let budget = &self.tasks[usize::from(chain[index].0)].budget;
            let used = budget
                .reserved_subtree
                .checked_add(budget.spent_subtree)
                .and_then(|sum| sum.checked_add(amount))
                .ok_or(ModelError::BudgetOverflow)?;
            if used > budget.limit {
                return Err(ModelError::InsufficientBudget);
            }
            index += 1;
        }
        Ok(())
    }

    fn endpoint_mut(&mut self, object: ObjectId) -> Result<&mut EndpointState, ModelError> {
        self.object_mut(object)?
            .endpoint
            .as_mut()
            .ok_or(ModelError::WrongObjectKind)
    }

    fn op_create_task(
        &mut self,
        parent: TaskId,
        budget_limit: u64,
        bootstrap: Option<BootstrapGrant>,
    ) -> Result<Outcome, ModelError> {
        let parent_task = self.task(parent)?;
        if !parent_task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        if self.task_count >= usize::from(self.bounds.max_tasks) {
            return Err(ModelError::TaskLimitReached);
        }
        if budget_limit > parent_task.budget.limit {
            return Err(ModelError::BudgetLimitExceedsParent);
        }
        let bootstrap_plan = if let Some(request) = bootstrap {
            let source_grant_id = self.resolve_handle(parent, request.source)?;
            let source_grant = *self
                .grant(source_grant_id)
                .ok_or(ModelError::TaskNotFound)?;
            if !source_grant
                .rights
                .contains(Rights::DERIVE.union(Rights::TRANSFER))
            {
                return Err(ModelError::MissingRights);
            }
            if !request.rights.is_subset_of(source_grant.rights) {
                return Err(ModelError::RightsEscalation);
            }
            if source_grant.depth >= self.bounds.max_delegation_depth {
                return Err(ModelError::DelegationDepthExceeded);
            }
            self.check_grant_capacity()?;
            Some((
                source_grant_id,
                source_grant.object,
                source_grant.depth + 1,
                request.rights,
            ))
        } else {
            None
        };

        let epoch = self.advance_epoch();
        let child_id = TaskId(self.task_count as u16);
        if self.task_count >= MAX_TASKS {
            return Err(ModelError::TaskLimitReached);
        }
        self.tasks[self.task_count] = Task::new(Some(parent), budget_limit);
        self.task_count += 1;

        let (bootstrap_handle, bootstrap_grant) =
            if let Some((parent_grant, object, depth, rights)) = bootstrap_plan {
                if self.grant_count >= MAX_GRANTS {
                    return Err(ModelError::GrantLimitReached);
                }
                let grant_id = GrantId(self.grant_count as u32);
                self.grants[self.grant_count] = Grant {
                    id: grant_id,
                    object,
                    rights,
                    parent: Some(parent_grant),
                    depth,
                    issued_at: epoch,
                    revoked_at: None,
                    last_admitted_at: None,
                    last_delivered_at: None,
                };
                self.grant_count += 1;
                let handle = Handle {
                    slot: SlotIndex(0),
                    generation: Generation(1),
                };
                self.install_handle(child_id, handle, grant_id);
                (Some(handle), Some(grant_id))
            } else {
                (None, None)
            };

        Ok(Outcome::TaskCreated {
            task: child_id,
            bootstrap_handle,
            bootstrap_grant,
        })
    }

    fn op_kill_task(&mut self, task_id: TaskId) -> Result<Outcome, ModelError> {
        let _ = self.task(task_id)?;
        if !self.task(task_id)?.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        let epoch = self.advance_epoch();
        self.task_mut(task_id)?.lifecycle = TaskLifecycle::Dying { killed_at: epoch };
        cleanup_task_extensions(self, task_id);

        let mut removed = [empty_queued_transfer(); MAX_ENDPOINT_QUEUE];
        let mut rolled_back_count = 0u32;
        let mut object_index = 0;
        while object_index < self.object_count {
            let Some(endpoint) = self.objects[object_index].endpoint.as_mut() else {
                object_index += 1;
                continue;
            };
            let mut removed_len = 0usize;
            let mut write = 0usize;
            let mut read = 0usize;
            let queue_len = endpoint.queue_len;
            while read < queue_len {
                let message = endpoint.queue[read];
                let receiver_dying = message.receiver == task_id;
                let sender_dying_move =
                    message.sender == task_id && message.mode == TransferMode::Move;
                if receiver_dying || sender_dying_move {
                    if removed_len < MAX_ENDPOINT_QUEUE {
                        removed[removed_len] = message;
                        removed_len += 1;
                    }
                } else {
                    endpoint.queue[write] = message;
                    write += 1;
                }
                read += 1;
            }
            endpoint.queue_len = write;
            for message in removed.iter().take(removed_len) {
                self.release_reserved_slot(message.receiver, message.receiver_handle.slot);
                if let Some(sender_slot) = message.sender_slot {
                    self.restore_pending_move_slot(message.sender, sender_slot);
                }
                rolled_back_count += 1;
            }
            object_index += 1;
        }

        Ok(Outcome::TaskKilled {
            task: task_id,
            rolled_back_messages: rolled_back_count,
        })
    }

    fn op_reclaim_task(&mut self, task_id: TaskId) -> Result<Outcome, ModelError> {
        let killed_at = match self.task(task_id)?.lifecycle {
            TaskLifecycle::Dying { killed_at } => killed_at,
            _ => return Err(ModelError::TaskNotDying),
        };
        let epoch = self.advance_epoch();

        let mut reclaimed_slots = 0u32;
        let max_slots = usize::from(self.bounds.max_slots_per_task);
        let mut slot_index = 0usize;
        while slot_index < max_slots {
            let state = self.task(task_id)?.slots[slot_index].state;
            if matches!(
                state,
                SlotState::Occupied { .. } | SlotState::PendingMove { .. }
            ) {
                let _ = self.free_slot_at(task_id, SlotIndex(slot_index as u16));
                reclaimed_slots += 1;
            }
            slot_index += 1;
        }

        let released_budget = self.task(task_id)?.budget.reserved_self;
        if released_budget > 0 {
            let (chain, chain_len) = self.ancestor_chain(task_id)?;
            self.task_mut(task_id)?.budget.reserved_self = 0;
            let mut index = 0;
            while index < chain_len {
                let ancestor = &mut self.tasks[usize::from(chain[index].0)];
                ancestor.budget.reserved_subtree = ancestor
                    .budget
                    .reserved_subtree
                    .saturating_sub(released_budget);
                index += 1;
            }
        }
        self.task_mut(task_id)?.lifecycle = TaskLifecycle::Dead {
            killed_at,
            reclaimed_at: epoch,
        };
        Ok(Outcome::TaskReclaimed {
            task: task_id,
            reclaimed_slots,
            released_budget,
        })
    }

    fn op_issue_root(
        &mut self,
        target_task: TaskId,
        kind: ObjectKind,
        rights: Rights,
    ) -> Result<Outcome, ModelError> {
        if !self.task(target_task)?.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        if self.object_count >= usize::from(self.bounds.max_objects) {
            return Err(ModelError::ObjectLimitReached);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(target_task)
            .ok_or(ModelError::SlotsFull)?;

        let epoch = self.advance_epoch();
        if self.object_count >= MAX_OBJECTS {
            return Err(ModelError::ObjectLimitReached);
        }
        let object_id = ObjectId(self.object_count as u16);
        let endpoint = if kind == ObjectKind::Endpoint {
            let mut state = EndpointState::empty();
            state.owner = target_task;
            Some(state)
        } else {
            None
        };
        let notification = if kind == ObjectKind::Notification {
            Some(NotificationState::new(target_task))
        } else {
            None
        };
        self.objects[self.object_count] = KernelObject {
            id: object_id,
            kind,
            endpoint,
            notification,
        };
        self.object_count += 1;

        if self.grant_count >= MAX_GRANTS {
            return Err(ModelError::GrantLimitReached);
        }
        let grant_id = GrantId(self.grant_count as u32);
        self.grants[self.grant_count] = Grant {
            id: grant_id,
            object: object_id,
            rights,
            parent: None,
            depth: 0,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        };
        self.grant_count += 1;
        self.install_handle(target_task, handle, grant_id);
        Ok(Outcome::RootIssued {
            object: object_id,
            grant: grant_id,
            handle,
        })
    }

    fn op_derive(
        &mut self,
        task_id: TaskId,
        source: Handle,
        new_rights: Rights,
    ) -> Result<Outcome, ModelError> {
        let source_grant_id = self.resolve_handle(task_id, source)?;
        let source_grant = *self
            .grant(source_grant_id)
            .ok_or(ModelError::TaskNotFound)?;
        if !source_grant.rights.contains(Rights::DERIVE) {
            return Err(ModelError::MissingRights);
        }
        if !new_rights.is_subset_of(source_grant.rights) {
            return Err(ModelError::RightsEscalation);
        }
        if source_grant.depth >= self.bounds.max_delegation_depth {
            return Err(ModelError::DelegationDepthExceeded);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;
        let object = source_grant.object;
        let depth = source_grant.depth + 1;
        let epoch = self.advance_epoch();
        if self.grant_count >= MAX_GRANTS {
            return Err(ModelError::GrantLimitReached);
        }
        let grant_id = GrantId(self.grant_count as u32);
        self.grants[self.grant_count] = Grant {
            id: grant_id,
            object,
            rights: new_rights,
            parent: Some(source_grant_id),
            depth,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        };
        self.grant_count += 1;
        self.install_handle(task_id, handle, grant_id);
        Ok(Outcome::Derived {
            grant: grant_id,
            handle,
        })
    }

    fn op_copy(&mut self, task_id: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        let source_grant_id = self.resolve_handle(task_id, source)?;
        let source_grant = *self
            .grant(source_grant_id)
            .ok_or(ModelError::TaskNotFound)?;
        if !source_grant.rights.contains(Rights::TRANSFER) {
            return Err(ModelError::MissingRights);
        }
        if source_grant.depth >= self.bounds.max_delegation_depth {
            return Err(ModelError::DelegationDepthExceeded);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;
        let object = source_grant.object;
        let rights = source_grant.rights;
        let depth = source_grant.depth + 1;
        let epoch = self.advance_epoch();
        if self.grant_count >= MAX_GRANTS {
            return Err(ModelError::GrantLimitReached);
        }
        let grant_id = GrantId(self.grant_count as u32);
        self.grants[self.grant_count] = Grant {
            id: grant_id,
            object,
            rights,
            parent: Some(source_grant_id),
            depth,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        };
        self.grant_count += 1;
        self.install_handle(task_id, handle, grant_id);
        Ok(Outcome::Copied {
            grant: grant_id,
            handle,
        })
    }

    fn op_move(&mut self, task_id: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        let source_grant_id = self.resolve_handle(task_id, source)?;
        let has_transfer = self
            .grant(source_grant_id)
            .ok_or(ModelError::TaskNotFound)?
            .rights
            .contains(Rights::TRANSFER);
        if !has_transfer {
            return Err(ModelError::MissingRights);
        }
        let new_handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;
        let _ = self.advance_epoch();
        let _ = self.free_slot_at(task_id, source.slot);
        self.install_handle(task_id, new_handle, source_grant_id);
        Ok(Outcome::Moved {
            grant: source_grant_id,
            new_handle,
        })
    }

    fn op_close_handle(&mut self, task_id: TaskId, handle: Handle) -> Result<Outcome, ModelError> {
        let task = self.task(task_id)?;
        if !task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        let index = usize::from(handle.slot.0);
        if index >= usize::from(self.bounds.max_slots_per_task) {
            return Err(ModelError::SlotOutOfRange);
        }
        let slot = &task.slots[index];
        match slot.state {
            SlotState::Empty { .. } | SlotState::Reserved { .. } => {
                if slot.highest_issued > 0 && handle.generation.0 <= slot.highest_issued {
                    return Err(ModelError::StaleGeneration);
                }
                return Err(ModelError::SlotEmpty);
            }
            SlotState::Retired => return Err(ModelError::SlotRetired),
            SlotState::PendingMove { generation, .. } => {
                if generation != handle.generation.0 {
                    return Err(ModelError::StaleGeneration);
                }
                return Err(ModelError::HandleInFlight);
            }
            SlotState::Occupied { generation, .. } => {
                if generation != handle.generation.0 {
                    return Err(ModelError::StaleGeneration);
                }
            }
        }
        let _ = self.advance_epoch();
        let retired = self.free_slot_at(task_id, handle.slot);
        Ok(Outcome::HandleClosed { retired })
    }

    fn op_send(
        &mut self,
        sender: TaskId,
        endpoint: Handle,
        payload: Handle,
        mode: TransferMode,
    ) -> Result<Outcome, ModelError> {
        let ep_grant_id = self.resolve_handle(sender, endpoint)?;
        let ep_grant = *self.grant(ep_grant_id).ok_or(ModelError::TaskNotFound)?;
        if !ep_grant.rights.contains(Rights::WRITE) {
            return Err(ModelError::MissingRights);
        }
        let ep_object_id = ep_grant.object;
        let ep_object = self.object(ep_object_id)?;
        let Some(ep_state) = ep_object.endpoint.as_ref() else {
            return Err(ModelError::WrongObjectKind);
        };
        let receiver = ep_state.owner;
        if !self.task(receiver)?.lifecycle.is_alive() {
            return Err(ModelError::ReceiverDead);
        }
        if ep_state.queue_len >= usize::from(self.bounds.max_endpoint_queue) {
            return Err(ModelError::EndpointQueueFull);
        }

        let payload_grant_id = self.resolve_handle(sender, payload)?;
        let payload_grant = *self
            .grant(payload_grant_id)
            .ok_or(ModelError::TaskNotFound)?;
        if !payload_grant.rights.contains(Rights::TRANSFER) {
            return Err(ModelError::MissingRights);
        }
        if mode == TransferMode::Copy {
            if payload_grant.depth >= self.bounds.max_delegation_depth {
                return Err(ModelError::DelegationDepthExceeded);
            }
            self.check_grant_capacity()?;
        }

        let receiver_handle = self
            .next_free_handle(receiver)
            .ok_or(ModelError::ReceiverSlotsFull)?;
        let message_id = MessageId(self.next_message_id);
        let sender_slot = (mode == TransferMode::Move).then_some(payload.slot);
        let message = QueuedTransfer {
            id: message_id,
            sender,
            sender_slot,
            receiver,
            receiver_handle,
            send_endpoint_grant: ep_grant_id,
            payload_grant: payload_grant_id,
            mode,
        };
        if !self.endpoint_mut(ep_object_id)?.push_back(message) {
            return Err(ModelError::EndpointQueueFull);
        }
        self.next_message_id += 1;
        let _ = self.advance_epoch();

        let reserved_slot = self.slot_mut(receiver, receiver_handle.slot)?;
        reserved_slot.state = SlotState::Reserved {
            next_generation: receiver_handle.generation.0,
            message_id,
        };
        if let Some(slot_index) = sender_slot {
            let sender_slot_ref = self.slot_mut(sender, slot_index)?;
            sender_slot_ref.state = SlotState::PendingMove {
                generation: payload.generation.0,
                grant: payload_grant_id,
                message_id,
            };
        }

        Ok(Outcome::TransferQueued {
            message_id,
            reserved_slot: receiver_handle.slot,
        })
    }

    fn op_receive(&mut self, receiver: TaskId, endpoint: Handle) -> Result<Outcome, ModelError> {
        let ep_grant_id = self.resolve_handle(receiver, endpoint)?;
        let ep_grant = *self.grant(ep_grant_id).ok_or(ModelError::TaskNotFound)?;
        if !ep_grant.rights.contains(Rights::READ) {
            return Err(ModelError::MissingRights);
        }
        let ep_object_id = ep_grant.object;
        let ep_object = self.object(ep_object_id)?;
        let Some(ep_state) = ep_object.endpoint.as_ref() else {
            return Err(ModelError::WrongObjectKind);
        };
        if ep_state.owner != receiver {
            return Err(ModelError::NotEndpointOwner);
        }
        let message = self
            .endpoint_mut(ep_object_id)?
            .pop_front()
            .ok_or(ModelError::EndpointQueueEmpty)?;
        let epoch = self.advance_epoch();

        if self.is_grant_revoked(message.payload_grant)
            || self.is_grant_revoked(message.send_endpoint_grant)
        {
            self.release_reserved_slot(message.receiver, message.receiver_handle.slot);
            if let Some(sender_slot) = message.sender_slot {
                self.restore_pending_move_slot(message.sender, sender_slot);
            }
            return Ok(Outcome::TransferRejectedRevoked {
                message_id: message.id,
                grant: message.payload_grant,
            });
        }

        match message.mode {
            TransferMode::Move => {
                if let Some(sender_slot) = message.sender_slot {
                    let _ = self.free_slot_at(message.sender, sender_slot);
                }
                if let Some(grant) = self.grant_mut(message.payload_grant) {
                    grant.last_delivered_at = Some(epoch);
                }
                self.install_handle(
                    message.receiver,
                    message.receiver_handle,
                    message.payload_grant,
                );
                Ok(Outcome::TransferReceived {
                    message_id: message.id,
                    grant: message.payload_grant,
                    handle: message.receiver_handle,
                })
            }
            TransferMode::Copy => {
                let parent = *self
                    .grant(message.payload_grant)
                    .ok_or(ModelError::TaskNotFound)?;
                if self.grant_count >= MAX_GRANTS {
                    return Err(ModelError::GrantLimitReached);
                }
                let grant_id = GrantId(self.grant_count as u32);
                self.grants[self.grant_count] = Grant {
                    id: grant_id,
                    object: parent.object,
                    rights: parent.rights,
                    parent: Some(message.payload_grant),
                    depth: parent.depth + 1,
                    issued_at: epoch,
                    revoked_at: None,
                    last_admitted_at: None,
                    last_delivered_at: Some(epoch),
                };
                self.grant_count += 1;
                self.install_handle(message.receiver, message.receiver_handle, grant_id);
                Ok(Outcome::TransferReceived {
                    message_id: message.id,
                    grant: grant_id,
                    handle: message.receiver_handle,
                })
            }
        }
    }

    fn op_cancel_send(
        &mut self,
        sender: TaskId,
        message_id: MessageId,
    ) -> Result<Outcome, ModelError> {
        if !self.task(sender)?.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        let mut located: Option<(usize, usize)> = None;
        let mut object_index = 0;
        while object_index < self.object_count {
            if let Some(endpoint) = self.objects[object_index].endpoint.as_ref()
                && let Some(position) = endpoint.position_of(message_id)
            {
                if endpoint.queue[position].sender != sender {
                    return Err(ModelError::NotMessageSender);
                }
                located = Some((object_index, position));
                break;
            }
            object_index += 1;
        }
        let Some((object_index, position)) = located else {
            return Err(ModelError::MessageNotFound);
        };
        let endpoint = self.objects[object_index]
            .endpoint
            .as_mut()
            .ok_or(ModelError::WrongObjectKind)?;
        let message = endpoint
            .remove(position)
            .ok_or(ModelError::MessageNotFound)?;
        let _ = self.advance_epoch();
        self.release_reserved_slot(message.receiver, message.receiver_handle.slot);
        if let Some(sender_slot) = message.sender_slot {
            self.restore_pending_move_slot(message.sender, sender_slot);
        }
        Ok(Outcome::TransferCancelled { message_id })
    }

    fn op_admit(
        &mut self,
        task_id: TaskId,
        handle: Handle,
        required: Rights,
        cost: u64,
    ) -> Result<Outcome, ModelError> {
        if required.is_empty() {
            return Err(ModelError::EmptyRightsRequested);
        }
        let grant_id = self.resolve_handle(task_id, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !grant.rights.contains(required) {
            return Err(ModelError::MissingRights);
        }
        let object = grant.object;
        let chain = if cost > 0 {
            let (chain, chain_len) = self.ancestor_chain(task_id)?;
            self.check_budget_available(&chain, chain_len, cost)?;
            Some((chain, chain_len))
        } else {
            None
        };
        let epoch = self.advance_epoch();
        if let Some(grant_mut) = self.grant_mut(grant_id) {
            grant_mut.last_admitted_at = Some(epoch);
        }
        if let Some((chain, chain_len)) = chain {
            self.task_mut(task_id)?.budget.spent_self += cost;
            let mut index = 0;
            while index < chain_len {
                self.tasks[usize::from(chain[index].0)].budget.spent_subtree += cost;
                index += 1;
            }
        }
        Ok(Outcome::Admitted {
            object,
            grant: grant_id,
            spent: cost,
        })
    }

    fn op_revoke(&mut self, task_id: TaskId, handle: Handle) -> Result<Outcome, ModelError> {
        let grant_id = self.resolve_handle(task_id, handle)?;
        if !self
            .grant(grant_id)
            .ok_or(ModelError::TaskNotFound)?
            .rights
            .contains(Rights::REVOKE)
        {
            return Err(ModelError::MissingRights);
        }
        let epoch = self.advance_epoch();
        if let Some(grant) = self.grant_mut(grant_id) {
            grant.revoked_at = Some(epoch);
        }
        if self.revocation_count >= MAX_REVOCATIONS {
            return Err(ModelError::GrantLimitReached);
        }
        let receipt_id = RevocationId(self.revocation_count as u32);
        self.revocations[self.revocation_count] = RevocationReceipt {
            id: receipt_id,
            root_grant: grant_id,
            revoked_at: epoch,
            reclaimed_at: None,
            reclaimed_slots: 0,
            purged_messages: 0,
        };
        self.revocation_count += 1;
        Ok(Outcome::Revoked {
            receipt_id,
            root_grant: grant_id,
            epoch,
        })
    }

    fn op_reclaim_revoked(&mut self) -> Result<Outcome, ModelError> {
        let epoch = self.advance_epoch();

        let mut removed = [empty_queued_transfer(); MAX_ENDPOINT_QUEUE];
        let mut kept = [empty_queued_transfer(); MAX_ENDPOINT_QUEUE];
        let mut purged_messages = 0u32;
        let mut object_index = 0;
        while object_index < self.object_count {
            let Some(endpoint) = self.objects[object_index].endpoint.as_ref() else {
                object_index += 1;
                continue;
            };
            let queue_len = endpoint.queue_len;
            let endpoint_owner = endpoint.owner;
            let _ = endpoint_owner;
            let mut read = 0usize;
            while read < queue_len {
                kept[read] = endpoint.queue[read];
                read += 1;
            }
            let mut removed_len = 0usize;
            let mut write = 0usize;
            let mut index = 0usize;
            while index < queue_len {
                let message = kept[index];
                let revoked = self.is_grant_revoked(message.payload_grant)
                    || self.is_grant_revoked(message.send_endpoint_grant);
                if revoked {
                    if removed_len < MAX_ENDPOINT_QUEUE {
                        removed[removed_len] = message;
                        removed_len += 1;
                    }
                } else {
                    kept[write] = message;
                    write += 1;
                }
                index += 1;
            }
            if let Some(endpoint_mut) = self.objects[object_index].endpoint.as_mut() {
                let mut copy_index = 0usize;
                while copy_index < write {
                    endpoint_mut.queue[copy_index] = kept[copy_index];
                    copy_index += 1;
                }
                endpoint_mut.queue_len = write;
            }
            for message in removed.iter().take(removed_len) {
                purged_messages += 1;
                self.release_reserved_slot(message.receiver, message.receiver_handle.slot);
                if let Some(sender_slot) = message.sender_slot {
                    self.restore_pending_move_slot(message.sender, sender_slot);
                }
                let mut receipt_index = 0;
                while receipt_index < self.revocation_count {
                    let root_grant = self.revocations[receipt_index].root_grant;
                    let in_branch = self.is_grant_in_branch(message.payload_grant, root_grant)
                        || self.is_grant_in_branch(message.send_endpoint_grant, root_grant);
                    let receipt = &mut self.revocations[receipt_index];
                    if receipt.reclaimed_at.is_none() && in_branch {
                        receipt.purged_messages += 1;
                    }
                    receipt_index += 1;
                }
            }
            object_index += 1;
        }

        let mut reclaimed_slots = 0u32;
        let max_slots = usize::from(self.bounds.max_slots_per_task);
        let task_count = self.task_count;
        let mut task_index = 0;
        while task_index < task_count {
            let mut slot_index = 0;
            while slot_index < max_slots {
                let state = self.tasks[task_index].slots[slot_index].state;
                if let SlotState::Occupied { grant, .. } = state
                    && self.is_grant_revoked(grant)
                {
                    let _ =
                        self.free_slot_at(TaskId(task_index as u16), SlotIndex(slot_index as u16));
                    reclaimed_slots += 1;
                    let mut receipt_index = 0;
                    while receipt_index < self.revocation_count {
                        let root_grant = self.revocations[receipt_index].root_grant;
                        let in_branch = self.is_grant_in_branch(grant, root_grant);
                        let receipt = &mut self.revocations[receipt_index];
                        if receipt.reclaimed_at.is_none() && in_branch {
                            receipt.reclaimed_slots += 1;
                        }
                        receipt_index += 1;
                    }
                }
                slot_index += 1;
            }
            task_index += 1;
        }

        let mut completed_receipts = 0u32;
        let mut receipt_index = 0;
        while receipt_index < self.revocation_count {
            let receipt = &mut self.revocations[receipt_index];
            if receipt.reclaimed_at.is_none() {
                receipt.reclaimed_at = Some(epoch);
                completed_receipts += 1;
            }
            receipt_index += 1;
        }
        Ok(Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        })
    }

    fn op_reserve_budget(&mut self, task_id: TaskId, amount: u64) -> Result<Outcome, ModelError> {
        if amount == 0 {
            return Err(ModelError::ZeroBudgetAmount);
        }
        if !self.task(task_id)?.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        let (chain, chain_len) = self.ancestor_chain(task_id)?;
        self.check_budget_available(&chain, chain_len, amount)?;
        let _ = self.advance_epoch();
        self.task_mut(task_id)?.budget.reserved_self += amount;
        let mut index = 0;
        while index < chain_len {
            self.tasks[usize::from(chain[index].0)]
                .budget
                .reserved_subtree += amount;
            index += 1;
        }
        Ok(Outcome::BudgetReserved {
            task: task_id,
            reserved_self: self.task(task_id)?.budget.reserved_self,
        })
    }

    fn op_spend_budget(&mut self, task_id: TaskId, amount: u64) -> Result<Outcome, ModelError> {
        if amount == 0 {
            return Err(ModelError::ZeroBudgetAmount);
        }
        let task = self.task(task_id)?;
        if !task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        if amount > task.budget.reserved_self {
            return Err(ModelError::InsufficientReservedBudget);
        }
        let (chain, chain_len) = self.ancestor_chain(task_id)?;
        let _ = self.advance_epoch();
        {
            let task_mut = self.task_mut(task_id)?;
            task_mut.budget.reserved_self -= amount;
            task_mut.budget.spent_self += amount;
        }
        let mut index = 0;
        while index < chain_len {
            let budget = &mut self.tasks[usize::from(chain[index].0)].budget;
            budget.reserved_subtree -= amount;
            budget.spent_subtree += amount;
            index += 1;
        }
        Ok(Outcome::BudgetSpent {
            task: task_id,
            spent_self: self.task(task_id)?.budget.spent_self,
        })
    }

    fn op_release_budget(&mut self, task_id: TaskId, amount: u64) -> Result<Outcome, ModelError> {
        if amount == 0 {
            return Err(ModelError::ZeroBudgetAmount);
        }
        let task = self.task(task_id)?;
        if !task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }
        if amount > task.budget.reserved_self {
            return Err(ModelError::InsufficientReservedBudget);
        }
        let (chain, chain_len) = self.ancestor_chain(task_id)?;
        let _ = self.advance_epoch();
        self.task_mut(task_id)?.budget.reserved_self -= amount;
        let mut index = 0;
        while index < chain_len {
            self.tasks[usize::from(chain[index].0)]
                .budget
                .reserved_subtree -= amount;
            index += 1;
        }
        Ok(Outcome::BudgetReleased {
            task: task_id,
            reserved_self: self.task(task_id)?.budget.reserved_self,
        })
    }
}
