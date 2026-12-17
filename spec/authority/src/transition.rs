use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::state::{
    effective_revoked_epoch_in, is_grant_in_branch_in, AuthorityModel, EndpointState, Grant,
    KernelObject, QueuedTransfer, RevocationReceipt, SlotState, Task, TaskLifecycle,
};
use crate::types::{
    BootstrapGrant, Epoch, Generation, GrantId, Handle, MessageId, ModelError, ObjectId,
    ObjectKind, Operation, Outcome, RevocationId, Rights, SlotIndex, TaskId, TransferMode,
};

impl AuthorityModel {
    /// Execute a single state transition. Any `Err` leaves the model completely unchanged.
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

    pub(crate) fn advance_epoch(&mut self) -> Epoch {
        self.epoch = Epoch(self.epoch.0 + 1);
        self.epoch
    }

    fn check_grant_capacity(&self) -> Result<(), ModelError> {
        if self.grants.len() + self.pending_copy_grants() >= self.bounds.max_grants as usize {
            return Err(ModelError::GrantLimitReached);
        }
        Ok(())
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
        if self.tasks.len() >= self.bounds.max_tasks as usize {
            return Err(ModelError::TaskLimitReached);
        }
        if budget_limit > parent_task.budget.limit {
            return Err(ModelError::BudgetLimitExceedsParent);
        }

        let bootstrap_plan = if let Some(req) = bootstrap {
            let src_grant_id = self.resolve_handle(parent, req.source)?;
            let src_grant = &self.grants[src_grant_id.0 as usize];
            if !src_grant
                .rights
                .contains(Rights::DERIVE.union(Rights::TRANSFER))
            {
                return Err(ModelError::MissingRights);
            }
            if !req.rights.is_subset_of(src_grant.rights) {
                return Err(ModelError::RightsEscalation);
            }
            if src_grant.depth >= self.bounds.max_delegation_depth {
                return Err(ModelError::DelegationDepthExceeded);
            }
            self.check_grant_capacity()?;
            Some((
                src_grant_id,
                src_grant.object,
                src_grant.depth + 1,
                req.rights,
            ))
        } else {
            None
        };

        let epoch = self.advance_epoch();
        let child_id = TaskId(self.tasks.len() as u16);
        self.tasks.push(Task::new(
            child_id,
            Some(parent),
            self.bounds.max_slots_per_task,
            budget_limit,
        ));

        let (bootstrap_handle, bootstrap_grant) =
            if let Some((parent_grant, object, depth, rights)) = bootstrap_plan {
                let grant_id = GrantId(self.grants.len() as u32);
                self.grants.push(Grant {
                    id: grant_id,
                    object,
                    rights,
                    parent: Some(parent_grant),
                    depth,
                    issued_at: epoch,
                    revoked_at: None,
                    last_admitted_at: None,
                    last_delivered_at: None,
                });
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
        let task = self.task(task_id)?;
        if !task.lifecycle.is_alive() {
            return Err(ModelError::TaskNotAlive);
        }

        let epoch = self.advance_epoch();
        self.tasks[task_id.0 as usize].lifecycle = TaskLifecycle::Dying { killed_at: epoch };

        // Roll back all queued transfers where `task_id` is either the dead receiver
        // or the dying sender of a `PendingMove`, preserving sender ownership (I5).
        let mut rolled_back: Vec<QueuedTransfer> = Vec::new();
        for obj in &mut self.objects {
            let Some(ep) = obj.endpoint.as_mut() else {
                continue;
            };
            let mut kept = VecDeque::with_capacity(ep.queue.len());
            while let Some(msg) = ep.queue.pop_front() {
                let receiver_dying = msg.receiver == task_id;
                let sender_dying_move = msg.sender == task_id && msg.mode == TransferMode::Move;
                if receiver_dying || sender_dying_move {
                    rolled_back.push(msg);
                } else {
                    kept.push_back(msg);
                }
            }
            ep.queue = kept;
        }

        let rolled_back_count = rolled_back.len() as u32;
        for msg in rolled_back {
            self.release_reserved_slot(msg.receiver, msg.receiver_handle.slot);
            if let Some(sender_slot) = msg.sender_slot {
                self.restore_pending_move_slot(msg.sender, sender_slot);
            }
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
        let slot_count = self.tasks[task_id.0 as usize].slots.len();
        for idx in 0..slot_count {
            if matches!(
                self.tasks[task_id.0 as usize].slots[idx].state,
                SlotState::Occupied { .. } | SlotState::PendingMove { .. }
            ) {
                let _ = self.free_slot_at(task_id, SlotIndex(idx as u16));
                reclaimed_slots += 1;
            }
        }

        let released_budget = self.tasks[task_id.0 as usize].budget.reserved_self;
        if released_budget > 0 {
            let chain = self.ancestor_chain(task_id)?;
            self.tasks[task_id.0 as usize].budget.reserved_self = 0;
            for anc in chain {
                self.tasks[anc.0 as usize].budget.reserved_subtree -= released_budget;
            }
        }

        self.tasks[task_id.0 as usize].lifecycle = TaskLifecycle::Dead {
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
        if self.objects.len() >= self.bounds.max_objects as usize {
            return Err(ModelError::ObjectLimitReached);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(target_task)
            .ok_or(ModelError::SlotsFull)?;

        let epoch = self.advance_epoch();
        let object_id = ObjectId(self.objects.len() as u16);
        let endpoint = if kind == ObjectKind::Endpoint {
            Some(EndpointState {
                owner: target_task,
                queue: VecDeque::new(),
            })
        } else {
            None
        };
        self.objects.push(KernelObject {
            id: object_id,
            kind,
            endpoint,
        });

        let grant_id = GrantId(self.grants.len() as u32);
        self.grants.push(Grant {
            id: grant_id,
            object: object_id,
            rights,
            parent: None,
            depth: 0,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        });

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
        let src_grant_id = self.resolve_handle(task_id, source)?;
        let src_grant = &self.grants[src_grant_id.0 as usize];
        if !src_grant.rights.contains(Rights::DERIVE) {
            return Err(ModelError::MissingRights);
        }
        if !new_rights.is_subset_of(src_grant.rights) {
            return Err(ModelError::RightsEscalation);
        }
        if src_grant.depth >= self.bounds.max_delegation_depth {
            return Err(ModelError::DelegationDepthExceeded);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;

        let object = src_grant.object;
        let depth = src_grant.depth + 1;
        let epoch = self.advance_epoch();
        let grant_id = GrantId(self.grants.len() as u32);
        self.grants.push(Grant {
            id: grant_id,
            object,
            rights: new_rights,
            parent: Some(src_grant_id),
            depth,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        });

        self.install_handle(task_id, handle, grant_id);
        Ok(Outcome::Derived {
            grant: grant_id,
            handle,
        })
    }

    fn op_copy(&mut self, task_id: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        let src_grant_id = self.resolve_handle(task_id, source)?;
        let src_grant = &self.grants[src_grant_id.0 as usize];
        if !src_grant.rights.contains(Rights::TRANSFER) {
            return Err(ModelError::MissingRights);
        }
        if src_grant.depth >= self.bounds.max_delegation_depth {
            return Err(ModelError::DelegationDepthExceeded);
        }
        self.check_grant_capacity()?;
        let handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;

        let object = src_grant.object;
        let rights = src_grant.rights;
        let depth = src_grant.depth + 1;
        let epoch = self.advance_epoch();
        let grant_id = GrantId(self.grants.len() as u32);
        self.grants.push(Grant {
            id: grant_id,
            object,
            rights,
            parent: Some(src_grant_id),
            depth,
            issued_at: epoch,
            revoked_at: None,
            last_admitted_at: None,
            last_delivered_at: None,
        });

        self.install_handle(task_id, handle, grant_id);
        Ok(Outcome::Copied {
            grant: grant_id,
            handle,
        })
    }

    fn op_move(&mut self, task_id: TaskId, source: Handle) -> Result<Outcome, ModelError> {
        let src_grant_id = self.resolve_handle(task_id, source)?;
        if !self.grants[src_grant_id.0 as usize]
            .rights
            .contains(Rights::TRANSFER)
        {
            return Err(ModelError::MissingRights);
        }
        let new_handle = self
            .next_free_handle(task_id)
            .ok_or(ModelError::SlotsFull)?;

        let _ = self.advance_epoch();
        let _ = self.free_slot_at(task_id, source.slot);
        self.install_handle(task_id, new_handle, src_grant_id);
        Ok(Outcome::Moved {
            grant: src_grant_id,
            new_handle,
        })
    }

    fn op_close_handle(&mut self, task_id: TaskId, handle: Handle) -> Result<Outcome, ModelError> {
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
                    return Err(ModelError::StaleGeneration);
                }
                return Err(ModelError::SlotEmpty);
            }
            SlotState::Retired => return Err(ModelError::SlotRetired),
            SlotState::PendingMove { generation, .. } => {
                if generation != handle.generation {
                    return Err(ModelError::StaleGeneration);
                }
                return Err(ModelError::HandleInFlight);
            }
            SlotState::Occupied { generation, .. } => {
                if generation != handle.generation {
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
        let ep_grant = &self.grants[ep_grant_id.0 as usize];
        if !ep_grant.rights.contains(Rights::WRITE) {
            return Err(ModelError::MissingRights);
        }
        let ep_obj_id = ep_grant.object;
        let ep_obj = &self.objects[ep_obj_id.0 as usize];
        let Some(ep_state) = ep_obj.endpoint.as_ref() else {
            return Err(ModelError::WrongObjectKind);
        };
        let receiver = ep_state.owner;
        if !self.task(receiver)?.lifecycle.is_alive() {
            return Err(ModelError::ReceiverDead);
        }
        if ep_state.queue.len() >= self.bounds.max_endpoint_queue as usize {
            return Err(ModelError::EndpointQueueFull);
        }

        let payload_grant_id = self.resolve_handle(sender, payload)?;
        let payload_grant = &self.grants[payload_grant_id.0 as usize];
        if !payload_grant.rights.contains(Rights::TRANSFER) {
            return Err(ModelError::MissingRights);
        }
        if mode == TransferMode::Copy {
            if payload_grant.depth >= self.bounds.max_delegation_depth {
                return Err(ModelError::DelegationDepthExceeded);
            }
            self.check_grant_capacity()?;
        }

        // Reserve receiving slot BEFORE committing queue entry or marking sender PendingMove.
        let receiver_handle = self
            .next_free_handle(receiver)
            .ok_or(ModelError::ReceiverSlotsFull)?;

        let message_id = MessageId(self.next_message_id);
        let sender_slot = (mode == TransferMode::Move).then_some(payload.slot);
        self.endpoint_queue_mut(ep_obj_id)?
            .push_back(QueuedTransfer {
                id: message_id,
                sender,
                sender_slot,
                receiver,
                receiver_handle,
                send_endpoint_grant: ep_grant_id,
                payload_grant: payload_grant_id,
                mode,
            });
        self.next_message_id += 1;
        let _ = self.advance_epoch();

        self.tasks[receiver.0 as usize].slots[receiver_handle.slot.0 as usize].state =
            SlotState::Reserved {
                next_generation: receiver_handle.generation,
                message_id,
            };
        if let Some(slot) = sender_slot {
            self.tasks[sender.0 as usize].slots[slot.0 as usize].state = SlotState::PendingMove {
                generation: payload.generation,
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
        let ep_grant = &self.grants[ep_grant_id.0 as usize];
        if !ep_grant.rights.contains(Rights::READ) {
            return Err(ModelError::MissingRights);
        }
        let ep_obj_id = ep_grant.object;
        let ep_obj = &self.objects[ep_obj_id.0 as usize];
        let Some(ep_state) = ep_obj.endpoint.as_ref() else {
            return Err(ModelError::WrongObjectKind);
        };
        if ep_state.owner != receiver {
            return Err(ModelError::NotEndpointOwner);
        }

        let msg = self
            .endpoint_queue_mut(ep_obj_id)?
            .pop_front()
            .ok_or(ModelError::EndpointQueueEmpty)?;
        let epoch = self.advance_epoch();

        // Reject delivery if either the payload branch or the sender's endpoint branch was revoked.
        if self.is_grant_revoked(msg.payload_grant)
            || self.is_grant_revoked(msg.send_endpoint_grant)
        {
            self.release_reserved_slot(msg.receiver, msg.receiver_handle.slot);
            if let Some(sender_slot) = msg.sender_slot {
                self.restore_pending_move_slot(msg.sender, sender_slot);
            }
            return Ok(Outcome::TransferRejectedRevoked {
                message_id: msg.id,
                grant: msg.payload_grant,
            });
        }

        match msg.mode {
            TransferMode::Move => {
                if let Some(sender_slot) = msg.sender_slot {
                    let _ = self.free_slot_at(msg.sender, sender_slot);
                }
                self.grants[msg.payload_grant.0 as usize].last_delivered_at = Some(epoch);
                self.install_handle(msg.receiver, msg.receiver_handle, msg.payload_grant);
                Ok(Outcome::TransferReceived {
                    message_id: msg.id,
                    grant: msg.payload_grant,
                    handle: msg.receiver_handle,
                })
            }
            TransferMode::Copy => {
                let parent = &self.grants[msg.payload_grant.0 as usize];
                let object = parent.object;
                let rights = parent.rights;
                let depth = parent.depth + 1;
                let grant_id = GrantId(self.grants.len() as u32);
                self.grants.push(Grant {
                    id: grant_id,
                    object,
                    rights,
                    parent: Some(msg.payload_grant),
                    depth,
                    issued_at: epoch,
                    revoked_at: None,
                    last_admitted_at: None,
                    last_delivered_at: Some(epoch),
                });
                self.install_handle(msg.receiver, msg.receiver_handle, grant_id);
                Ok(Outcome::TransferReceived {
                    message_id: msg.id,
                    grant: grant_id,
                    handle: msg.receiver_handle,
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
        for (obj_idx, obj) in self.objects.iter().enumerate() {
            let Some(ep) = obj.endpoint.as_ref() else {
                continue;
            };
            if let Some(pos) = ep.queue.iter().position(|m| m.id == message_id) {
                if ep.queue[pos].sender != sender {
                    return Err(ModelError::NotMessageSender);
                }
                located = Some((obj_idx, pos));
                break;
            }
        }

        let Some((obj_idx, pos)) = located else {
            return Err(ModelError::MessageNotFound);
        };

        let msg = self
            .endpoint_queue_mut(ObjectId(obj_idx as u16))?
            .remove(pos)
            .ok_or(ModelError::MessageNotFound)?;
        let _ = self.advance_epoch();

        self.release_reserved_slot(msg.receiver, msg.receiver_handle.slot);
        if let Some(sender_slot) = msg.sender_slot {
            self.restore_pending_move_slot(msg.sender, sender_slot);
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
        let grant = &self.grants[grant_id.0 as usize];
        if !grant.rights.contains(required) {
            return Err(ModelError::MissingRights);
        }
        let object = grant.object;

        let chain = if cost > 0 {
            let c = self.ancestor_chain(task_id)?;
            self.check_budget_available(&c, cost)?;
            Some(c)
        } else {
            None
        };

        let epoch = self.advance_epoch();
        self.grants[grant_id.0 as usize].last_admitted_at = Some(epoch);
        if let Some(chain) = chain {
            self.tasks[task_id.0 as usize].budget.spent_self += cost;
            for anc in chain {
                self.tasks[anc.0 as usize].budget.spent_subtree += cost;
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
        if !self.grants[grant_id.0 as usize]
            .rights
            .contains(Rights::REVOKE)
        {
            return Err(ModelError::MissingRights);
        }

        let epoch = self.advance_epoch();
        self.grants[grant_id.0 as usize].revoked_at = Some(epoch);
        let receipt_id = RevocationId(self.revocations.len() as u32);
        self.revocations.push(RevocationReceipt {
            id: receipt_id,
            root_grant: grant_id,
            revoked_at: epoch,
            reclaimed_at: None,
            reclaimed_slots: 0,
            purged_messages: 0,
        });

        Ok(Outcome::Revoked {
            receipt_id,
            root_grant: grant_id,
            epoch,
        })
    }

    fn op_reclaim_revoked(&mut self) -> Result<Outcome, ModelError> {
        let epoch = self.advance_epoch();

        // Pass 1: Purge queued transfers whose payload or send endpoint grant is revoked.
        let mut to_purge: Vec<QueuedTransfer> = Vec::new();
        for obj in &mut self.objects {
            let Some(ep) = obj.endpoint.as_mut() else {
                continue;
            };
            let mut kept = VecDeque::with_capacity(ep.queue.len());
            while let Some(msg) = ep.queue.pop_front() {
                let revoked = effective_revoked_epoch_in(&self.grants, msg.payload_grant).is_some()
                    || effective_revoked_epoch_in(&self.grants, msg.send_endpoint_grant).is_some();
                if revoked {
                    to_purge.push(msg);
                } else {
                    kept.push_back(msg);
                }
            }
            ep.queue = kept;
        }

        let mut purged_messages = 0u32;
        for msg in to_purge {
            purged_messages += 1;
            self.release_reserved_slot(msg.receiver, msg.receiver_handle.slot);
            if let Some(sender_slot) = msg.sender_slot {
                // Restores sender's slot to Occupied; if payload itself is revoked,
                // Pass 2 immediately frees and increments/retires it.
                self.restore_pending_move_slot(msg.sender, sender_slot);
            }
            for receipt in &mut self.revocations {
                if receipt.reclaimed_at.is_none()
                    && (is_grant_in_branch_in(&self.grants, msg.payload_grant, receipt.root_grant)
                        || is_grant_in_branch_in(
                            &self.grants,
                            msg.send_endpoint_grant,
                            receipt.root_grant,
                        ))
                {
                    receipt.purged_messages += 1;
                }
            }
        }

        // Pass 2: Free every Occupied slot holding a grant in any revoked branch.
        let mut reclaimed_slots = 0u32;
        for task_idx in 0..self.tasks.len() {
            let slot_count = self.tasks[task_idx].slots.len();
            for slot_idx in 0..slot_count {
                let SlotState::Occupied { grant, .. } = self.tasks[task_idx].slots[slot_idx].state
                else {
                    continue;
                };
                if self.is_grant_revoked(grant) {
                    let _ = self.free_slot_at(TaskId(task_idx as u16), SlotIndex(slot_idx as u16));
                    reclaimed_slots += 1;
                    for receipt in &mut self.revocations {
                        if receipt.reclaimed_at.is_none()
                            && is_grant_in_branch_in(&self.grants, grant, receipt.root_grant)
                        {
                            receipt.reclaimed_slots += 1;
                        }
                    }
                }
            }
        }

        // Pass 3: Mark all previously incomplete revocation receipts as reclaimed at this epoch.
        let mut completed_receipts = 0u32;
        for receipt in &mut self.revocations {
            if receipt.reclaimed_at.is_none() {
                receipt.reclaimed_at = Some(epoch);
                completed_receipts += 1;
            }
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
        let chain = self.ancestor_chain(task_id)?;
        self.check_budget_available(&chain, amount)?;

        let _ = self.advance_epoch();
        self.tasks[task_id.0 as usize].budget.reserved_self += amount;
        for anc in chain {
            self.tasks[anc.0 as usize].budget.reserved_subtree += amount;
        }

        Ok(Outcome::BudgetReserved {
            task: task_id,
            reserved_self: self.tasks[task_id.0 as usize].budget.reserved_self,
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
        let chain = self.ancestor_chain(task_id)?;

        let _ = self.advance_epoch();
        self.tasks[task_id.0 as usize].budget.reserved_self -= amount;
        self.tasks[task_id.0 as usize].budget.spent_self += amount;
        for anc in chain {
            let b = &mut self.tasks[anc.0 as usize].budget;
            b.reserved_subtree -= amount;
            b.spent_subtree += amount;
        }

        Ok(Outcome::BudgetSpent {
            task: task_id,
            spent_self: self.tasks[task_id.0 as usize].budget.spent_self,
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
        let chain = self.ancestor_chain(task_id)?;

        let _ = self.advance_epoch();
        self.tasks[task_id.0 as usize].budget.reserved_self -= amount;
        for anc in chain {
            self.tasks[anc.0 as usize].budget.reserved_subtree -= amount;
        }

        Ok(Outcome::BudgetReleased {
            task: task_id,
            reserved_self: self.tasks[task_id.0 as usize].budget.reserved_self,
        })
    }

    fn endpoint_queue_mut(
        &mut self,
        object: ObjectId,
    ) -> Result<&mut VecDeque<QueuedTransfer>, ModelError> {
        self.objects[object.0 as usize]
            .endpoint
            .as_mut()
            .map(|ep| &mut ep.queue)
            .ok_or(ModelError::WrongObjectKind)
    }

    fn restore_pending_move_slot(&mut self, task_id: TaskId, slot_idx: SlotIndex) {
        let slot = &mut self.tasks[task_id.0 as usize].slots[slot_idx.0 as usize];
        if let SlotState::PendingMove {
            generation, grant, ..
        } = slot.state
        {
            slot.state = SlotState::Occupied { generation, grant };
        }
    }
}
