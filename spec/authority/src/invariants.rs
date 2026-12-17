use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::state::{AuthorityModel, Grant, SlotState, TaskLifecycle};
use crate::types::{
    GrantId, Handle, InvariantId, ModelError, Operation, Outcome, Rights, SlotIndex, TaskId,
    TransferMode, Violation,
};

/// Verify all 8 invariants (I1–I8) on `after`, including relational step checks against `before`.
pub fn check_invariants(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    check_i1_attenuation(after)?;
    check_i1_step_authorization_and_lineage(before, op, result, after)?;
    check_i2_post_revoke_non_admission(before, op, result, after)?;
    check_i3_sibling_independence(before, result, after)?;
    check_i4_slot_generation_safety(before, op, result, after)?;
    check_i5_atomic_transfer_conservation(before, op, result, after)?;
    check_i6_budget_conservation(after)?;
    check_i6_step_budget_accounting(before, op, result, after)?;
    check_i7_depth_and_capacity_bounds(after)?;
    check_i8_process_death_cleanup(before, op, result, after)?;
    Ok(())
}

/// Verify all state-level invariants on a standalone model snapshot.
pub fn check_state_invariants(model: &AuthorityModel) -> Result<(), Violation> {
    check_i1_attenuation(model)?;
    check_i2_state(model)?;
    check_i4_state(model)?;
    check_i5_state(model)?;
    check_i6_budget_conservation(model)?;
    check_i7_depth_and_capacity_bounds(model)?;
    check_i8_state(model)?;
    Ok(())
}

fn check_i1_attenuation(model: &AuthorityModel) -> Result<(), Violation> {
    for grant in &model.grants {
        match grant.parent {
            None => {
                if grant.depth != 0 {
                    return Err(Violation {
                        invariant: InvariantId::I1MonotonicAttenuation,
                        detail: format!(
                            "root grant {:?} has non-zero depth {}",
                            grant.id, grant.depth
                        ),
                    });
                }
            }
            Some(parent_id) => {
                let Some(parent) = model.grant(parent_id) else {
                    return Err(Violation {
                        invariant: InvariantId::I1MonotonicAttenuation,
                        detail: format!(
                            "grant {:?} references missing parent {:?}",
                            grant.id, parent_id
                        ),
                    });
                };
                if grant.object != parent.object {
                    return Err(Violation {
                        invariant: InvariantId::I1MonotonicAttenuation,
                        detail: format!(
                            "grant {:?} object {:?} differs from parent {:?} object {:?}",
                            grant.id, grant.object, parent.id, parent.object
                        ),
                    });
                }
                if !grant.rights.is_subset_of(parent.rights) {
                    return Err(Violation {
                        invariant: InvariantId::I1MonotonicAttenuation,
                        detail: format!(
                            "grant {:?} rights {} exceed parent {:?} rights {}",
                            grant.id, grant.rights, parent.id, parent.rights
                        ),
                    });
                }
                if grant.depth != parent.depth.saturating_add(1) {
                    return Err(Violation {
                        invariant: InvariantId::I1MonotonicAttenuation,
                        detail: format!(
                            "grant {:?} depth {} != parent {:?} depth + 1 ({})",
                            grant.id, grant.depth, parent.id, parent.depth
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn pre_step_occupied_grant(
    before: &AuthorityModel,
    task_id: TaskId,
    handle: Handle,
) -> Result<&Grant, Violation> {
    let Ok(task) = before.task(task_id) else {
        return Err(Violation {
            invariant: InvariantId::I4SlotGenerationSafety,
            detail: format!("accepted handle op on nonexistent task {:?}", task_id),
        });
    };
    let Some(slot) = task.slots.get(handle.slot.0 as usize) else {
        return Err(Violation {
            invariant: InvariantId::I4SlotGenerationSafety,
            detail: format!("accepted handle op on out-of-range slot {:?}", handle.slot),
        });
    };
    let SlotState::Occupied { generation, grant } = slot.state else {
        return Err(Violation {
            invariant: InvariantId::I4SlotGenerationSafety,
            detail: format!(
                "accepted handle {:?} on task {:?} did not match Occupied slot ({:?})",
                handle, task_id, slot.state
            ),
        });
    };
    if generation != handle.generation {
        return Err(Violation {
            invariant: InvariantId::I4SlotGenerationSafety,
            detail: format!(
                "accepted handle {:?} on task {:?} mismatched pre-step generation {:?}",
                handle, task_id, generation
            ),
        });
    }
    before.grant(grant).ok_or_else(|| Violation {
        invariant: InvariantId::I1MonotonicAttenuation,
        detail: format!(
            "slot {:?} referenced missing grant {:?}",
            handle.slot, grant
        ),
    })
}

fn verify_delegated_grant(
    after: &AuthorityModel,
    child_id: GrantId,
    expected_parent: &Grant,
    expected_rights: Rights,
    op_name: &str,
) -> Result<(), Violation> {
    let Some(child) = after.grant(child_id) else {
        return Err(Violation {
            invariant: InvariantId::I1MonotonicAttenuation,
            detail: format!("{op_name} minted missing grant {:?}", child_id),
        });
    };
    if child.parent != Some(expected_parent.id) {
        return Err(Violation {
            invariant: InvariantId::I1MonotonicAttenuation,
            detail: format!(
                "{op_name} grant {:?} detached from parent {:?} (got {:?})",
                child_id, expected_parent.id, child.parent
            ),
        });
    }
    if child.object != expected_parent.object {
        return Err(Violation {
            invariant: InvariantId::I1MonotonicAttenuation,
            detail: format!(
                "{op_name} grant {:?} object {:?} != parent object {:?}",
                child_id, child.object, expected_parent.object
            ),
        });
    }
    if child.rights != expected_rights || !child.rights.is_subset_of(expected_parent.rights) {
        return Err(Violation {
            invariant: InvariantId::I1MonotonicAttenuation,
            detail: format!(
                "{op_name} grant {:?} rights {} invalid for expected {} / parent {}",
                child_id, child.rights, expected_rights, expected_parent.rights
            ),
        });
    }
    if child.depth != expected_parent.depth.saturating_add(1) {
        return Err(Violation {
            invariant: InvariantId::I1MonotonicAttenuation,
            detail: format!(
                "{op_name} grant {:?} depth {} != parent depth + 1 ({})",
                child_id, child.depth, expected_parent.depth
            ),
        });
    }
    Ok(())
}

fn verify_slot_holds(
    after: &AuthorityModel,
    task_id: TaskId,
    handle: Handle,
    expected_grant: GrantId,
    op_name: &str,
) -> Result<(), Violation> {
    let actual = after
        .task(task_id)
        .ok()
        .and_then(|t| t.slots.get(handle.slot.0 as usize))
        .map(|s| s.state);
    match actual {
        Some(SlotState::Occupied { generation, grant })
            if generation == handle.generation && grant == expected_grant =>
        {
            Ok(())
        }
        other => Err(Violation {
            invariant: InvariantId::I5AtomicTransferConservation,
            detail: format!(
                "{op_name} destination task {:?} slot {:?} holds {:?}, expected Occupied({:?}, {:?})",
                task_id, handle.slot, other, handle.generation, expected_grant
            ),
        }),
    }
}

/// Relational authorization & delegation-lineage checks for every accepted handle operation.
fn check_i1_step_authorization_and_lineage(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    let Ok(outcome) = result else {
        return Ok(());
    };
    match (op, *outcome) {
        (
            Operation::Admit {
                task,
                handle,
                required,
                cost,
            },
            Outcome::Admitted {
                object,
                grant,
                spent,
            },
        ) => {
            if required.is_empty() {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: "Admit accepted empty required rights".into(),
                });
            }
            let pre = pre_step_occupied_grant(before, task, handle)?;
            if !pre.rights.contains(required) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Admit succeeded on grant {:?} holding {} without required {}",
                        pre.id, pre.rights, required
                    ),
                });
            }
            if pre.id != grant || pre.object != object || spent != cost {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Admit outcome mismatch: expected grant {:?} object {:?} cost {}, got {:?} {:?} {}",
                        pre.id, pre.object, cost, grant, object, spent
                    ),
                });
            }
        }
        (
            Operation::Derive {
                task,
                source,
                new_rights,
            },
            Outcome::Derived { grant, handle },
        ) => {
            let pre = pre_step_occupied_grant(before, task, source)?;
            if !pre.rights.contains(Rights::DERIVE) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Derive succeeded on grant {:?} ({}) without DERIVE right",
                        pre.id, pre.rights
                    ),
                });
            }
            verify_delegated_grant(after, grant, pre, new_rights, "Derive")?;
            verify_slot_holds(after, task, handle, grant, "Derive")?;
        }
        (Operation::Copy { task, source }, Outcome::Copied { grant, handle }) => {
            let pre = pre_step_occupied_grant(before, task, source)?;
            if !pre.rights.contains(Rights::TRANSFER) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Copy succeeded on grant {:?} ({}) without TRANSFER right",
                        pre.id, pre.rights
                    ),
                });
            }
            verify_delegated_grant(after, grant, pre, pre.rights, "Copy")?;
            verify_slot_holds(after, task, handle, grant, "Copy")?;
        }
        (Operation::Move { task, source }, Outcome::Moved { grant, new_handle }) => {
            let pre = pre_step_occupied_grant(before, task, source)?;
            if !pre.rights.contains(Rights::TRANSFER) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Move succeeded on grant {:?} ({}) without TRANSFER right",
                        pre.id, pre.rights
                    ),
                });
            }
            if grant != pre.id || after.grants.len() != before.grants.len() {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Move altered grant identity: expected {:?}, got {:?}",
                        pre.id, grant
                    ),
                });
            }
            verify_slot_holds(after, task, new_handle, grant, "Move")?;
            let src_after = after.tasks[task.0 as usize].slots[source.slot.0 as usize].state;
            if !matches!(src_after, SlotState::Empty { .. } | SlotState::Retired) {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Move left source slot {:?} in state {:?}",
                        source.slot, src_after
                    ),
                });
            }
        }
        (
            Operation::CreateTask {
                parent,
                bootstrap: Some(req),
                ..
            },
            Outcome::TaskCreated {
                task,
                bootstrap_handle,
                bootstrap_grant,
            },
        ) => {
            let pre = pre_step_occupied_grant(before, parent, req.source)?;
            if !pre.rights.contains(Rights::DERIVE.union(Rights::TRANSFER)) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "CreateTask bootstrap succeeded on grant {:?} ({}) without DERIVE|TRANSFER",
                        pre.id, pre.rights
                    ),
                });
            }
            let (Some(h), Some(g)) = (bootstrap_handle, bootstrap_grant) else {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: "CreateTask with bootstrap omitted minted handle/grant".into(),
                });
            };
            verify_delegated_grant(after, g, pre, req.rights, "CreateTask(bootstrap)")?;
            verify_slot_holds(after, task, h, g, "CreateTask(bootstrap)")?;
        }
        (
            Operation::Send {
                sender,
                endpoint,
                payload,
                mode,
            },
            Outcome::TransferQueued {
                message_id,
                reserved_slot,
            },
        ) => {
            let ep_grant = pre_step_occupied_grant(before, sender, endpoint)?;
            if !ep_grant.rights.contains(Rights::WRITE) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Send succeeded on endpoint grant {:?} ({}) without WRITE right",
                        ep_grant.id, ep_grant.rights
                    ),
                });
            }
            let Some(ep_state) = before
                .object(ep_grant.object)
                .and_then(|o| o.endpoint.as_ref())
            else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Send succeeded on non-endpoint object {:?}",
                        ep_grant.object
                    ),
                });
            };
            if !before
                .task(ep_state.owner)
                .is_ok_and(|t| t.lifecycle.is_alive())
            {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!("Send succeeded to non-alive receiver {:?}", ep_state.owner),
                });
            }
            let payload_grant = pre_step_occupied_grant(before, sender, payload)?;
            if !payload_grant.rights.contains(Rights::TRANSFER) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Send succeeded on payload grant {:?} ({}) without TRANSFER right",
                        payload_grant.id, payload_grant.rights
                    ),
                });
            }
            let Some(msg) = find_queued_message(after, message_id.0) else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!("Send outcome {:?} not found in endpoint queue", message_id),
                });
            };
            if msg.sender != sender
                || msg.receiver != ep_state.owner
                || msg.receiver_handle.slot != reserved_slot
                || msg.payload_grant != payload_grant.id
                || msg.send_endpoint_grant != ep_grant.id
                || msg.mode != mode
            {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!("Send queued message {:?} does not match request", msg),
                });
            }
        }
        (
            Operation::Receive { receiver, endpoint },
            Outcome::TransferReceived {
                message_id,
                grant,
                handle,
            },
        ) => {
            let ep_grant = pre_step_occupied_grant(before, receiver, endpoint)?;
            if !ep_grant.rights.contains(Rights::READ) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Receive succeeded on endpoint grant {:?} ({}) without READ right",
                        ep_grant.id, ep_grant.rights
                    ),
                });
            }
            let Some(ep_state) = before
                .object(ep_grant.object)
                .and_then(|o| o.endpoint.as_ref())
            else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Receive succeeded on non-endpoint object {:?}",
                        ep_grant.object
                    ),
                });
            };
            if ep_state.owner != receiver {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Receive succeeded for non-owner {:?} on endpoint owned by {:?}",
                        receiver, ep_state.owner
                    ),
                });
            }
            let Some(msg) = ep_state.queue.front() else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: "Receive succeeded on empty endpoint queue".into(),
                });
            };
            if msg.id != message_id || handle != msg.receiver_handle {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Receive delivered {:?}/{:?}, expected head {:?}/{:?}",
                        message_id, handle, msg.id, msg.receiver_handle
                    ),
                });
            }
            verify_slot_holds(after, receiver, handle, grant, "Receive")?;
            match msg.mode {
                TransferMode::Move => {
                    if grant != msg.payload_grant {
                        return Err(Violation {
                            invariant: InvariantId::I5AtomicTransferConservation,
                            detail: format!(
                                "Receive(Move) delivered {:?}, expected {:?}",
                                grant, msg.payload_grant
                            ),
                        });
                    }
                    if let Some(sender_slot) = msg.sender_slot {
                        let st =
                            after.tasks[msg.sender.0 as usize].slots[sender_slot.0 as usize].state;
                        if !matches!(st, SlotState::Empty { .. } | SlotState::Retired) {
                            return Err(Violation {
                                invariant: InvariantId::I5AtomicTransferConservation,
                                detail: format!(
                                    "Receive(Move) failed to free sender {:?} slot {:?} ({:?})",
                                    msg.sender, sender_slot, st
                                ),
                            });
                        }
                    }
                }
                TransferMode::Copy => {
                    let Some(parent) = before.grant(msg.payload_grant) else {
                        return Err(Violation {
                            invariant: InvariantId::I1MonotonicAttenuation,
                            detail: format!(
                                "queued Copy references missing {:?}",
                                msg.payload_grant
                            ),
                        });
                    };
                    verify_delegated_grant(after, grant, parent, parent.rights, "Receive(Copy)")?;
                }
            }
        }
        (Operation::Receive { receiver, endpoint }, Outcome::TransferRejectedRevoked { .. }) => {
            let ep_grant = pre_step_occupied_grant(before, receiver, endpoint)?;
            if !ep_grant.rights.contains(Rights::READ) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Receive succeeded on endpoint grant {:?} ({}) without READ right",
                        ep_grant.id, ep_grant.rights
                    ),
                });
            }
            let Some(ep_state) = before
                .object(ep_grant.object)
                .and_then(|o| o.endpoint.as_ref())
            else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "Receive succeeded on non-endpoint object {:?}",
                        ep_grant.object
                    ),
                });
            };
            if ep_state.owner != receiver {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Receive succeeded for non-owner {:?} on endpoint owned by {:?}",
                        receiver, ep_state.owner
                    ),
                });
            }
        }
        (Operation::Revoke { task, handle }, Outcome::Revoked { root_grant, .. }) => {
            let pre = pre_step_occupied_grant(before, task, handle)?;
            if !pre.rights.contains(Rights::REVOKE) {
                return Err(Violation {
                    invariant: InvariantId::I1MonotonicAttenuation,
                    detail: format!(
                        "Revoke succeeded on grant {:?} ({}) without REVOKE right",
                        pre.id, pre.rights
                    ),
                });
            }
            if root_grant != pre.id || after.grant(root_grant).and_then(|g| g.revoked_at).is_none()
            {
                return Err(Violation {
                    invariant: InvariantId::I2PostRevokeNonAdmission,
                    detail: format!("Revoke did not mark grant {:?} revoked", pre.id),
                });
            }
        }
        (Operation::CancelSend { sender, message_id }, Outcome::TransferCancelled { .. }) => {
            let Some(msg) = find_queued_message(before, message_id.0) else {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!("CancelSend succeeded on missing message {:?}", message_id),
                });
            };
            if msg.sender != sender {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "CancelSend by {:?} cancelled message owned by {:?}",
                        sender, msg.sender
                    ),
                });
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_i2_state(model: &AuthorityModel) -> Result<(), Violation> {
    for grant in &model.grants {
        if let Some(parent_id) = grant.parent {
            if let Some(parent_rev) = model.effective_revoked_epoch(parent_id) {
                if grant.issued_at >= parent_rev {
                    return Err(Violation {
                        invariant: InvariantId::I2PostRevokeNonAdmission,
                        detail: format!(
                            "grant {:?} issued at {:?} from parent {:?} already revoked at {:?}",
                            grant.id, grant.issued_at, parent_id, parent_rev
                        ),
                    });
                }
            }
        }
        if let Some(rev_ep) = model.effective_revoked_epoch(grant.id) {
            if let Some(adm_ep) = grant.last_admitted_at {
                if adm_ep >= rev_ep {
                    return Err(Violation {
                        invariant: InvariantId::I2PostRevokeNonAdmission,
                        detail: format!(
                            "grant {:?} admitted at {:?} after revocation at {:?}",
                            grant.id, adm_ep, rev_ep
                        ),
                    });
                }
            }
            if let Some(del_ep) = grant.last_delivered_at {
                if del_ep >= rev_ep {
                    return Err(Violation {
                        invariant: InvariantId::I2PostRevokeNonAdmission,
                        detail: format!(
                            "grant {:?} delivered at {:?} after revocation at {:?}",
                            grant.id, del_ep, rev_ep
                        ),
                    });
                }
            }
        }
    }

    for receipt in &model.revocations {
        if let Some(reclaimed_at) = receipt.reclaimed_at {
            if reclaimed_at <= receipt.revoked_at {
                return Err(Violation {
                    invariant: InvariantId::I2PostRevokeNonAdmission,
                    detail: format!(
                        "receipt {:?} reclaimed_at {:?} <= revoked_at {:?}",
                        receipt.id, reclaimed_at, receipt.revoked_at
                    ),
                });
            }
            for task in &model.tasks {
                for (slot_idx, slot) in task.slots.iter().enumerate() {
                    if let SlotState::Occupied { grant, .. }
                    | SlotState::PendingMove { grant, .. } = slot.state
                    {
                        if model.is_grant_in_branch(grant, receipt.root_grant) {
                            return Err(Violation {
                                invariant: InvariantId::I2PostRevokeNonAdmission,
                                detail: format!(
                                    "reclaimed receipt {:?} still has grant {:?} in task {:?} slot {}",
                                    receipt.id, grant, task.id, slot_idx
                                ),
                            });
                        }
                    }
                }
            }
            for obj in &model.objects {
                if let Some(ep) = &obj.endpoint {
                    for msg in &ep.queue {
                        if model.is_grant_in_branch(msg.payload_grant, receipt.root_grant)
                            || model.is_grant_in_branch(msg.send_endpoint_grant, receipt.root_grant)
                        {
                            return Err(Violation {
                                invariant: InvariantId::I2PostRevokeNonAdmission,
                                detail: format!(
                                    "reclaimed receipt {:?} still has queued message {:?}",
                                    receipt.id, msg.id
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_i2_post_revoke_non_admission(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    check_i2_state(after)?;

    if let Ok(outcome) = result {
        // Except CloseHandle (which drops a task's own local slot reference), no accepted
        // operation may execute through an already-revoked grant.
        if !matches!(op, Operation::CloseHandle { .. }) {
            for (task_id, handle) in operation_handles(op) {
                if let Ok(pre) = pre_step_occupied_grant(before, task_id, handle) {
                    if before.is_grant_revoked(pre.id) {
                        return Err(Violation {
                            invariant: InvariantId::I2PostRevokeNonAdmission,
                            detail: format!(
                                "operation {:?} succeeded through revoked grant {:?}",
                                op, pre.id
                            ),
                        });
                    }
                }
            }
        }
        match (op, outcome) {
            (Operation::Admit { .. }, Outcome::Admitted { grant, .. })
                if before.is_grant_revoked(*grant) || after.is_grant_revoked(*grant) =>
            {
                return Err(Violation {
                    invariant: InvariantId::I2PostRevokeNonAdmission,
                    detail: format!("Admit succeeded on revoked grant {:?}", grant),
                });
            }
            (Operation::Receive { .. }, Outcome::TransferReceived { grant, .. })
                if after.is_grant_revoked(*grant) =>
            {
                return Err(Violation {
                    invariant: InvariantId::I2PostRevokeNonAdmission,
                    detail: format!("Receive delivered revoked grant {:?}", grant),
                });
            }
            (Operation::Send { .. }, Outcome::TransferQueued { message_id, .. }) => {
                if let Some(msg) = find_queued_message(after, message_id.0) {
                    if before.is_grant_revoked(msg.payload_grant)
                        || before.is_grant_revoked(msg.send_endpoint_grant)
                    {
                        return Err(Violation {
                            invariant: InvariantId::I2PostRevokeNonAdmission,
                            detail: format!(
                                "Send queued already-revoked transfer {:?}",
                                message_id
                            ),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_i3_sibling_independence(
    before: &AuthorityModel,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    if let Ok(Outcome::Revoked { root_grant, .. }) = result {
        for g in &before.grants {
            if before.is_grant_revoked(g.id) {
                continue;
            }
            if before.is_grant_in_branch(g.id, *root_grant) {
                continue;
            }
            if after.is_grant_revoked(g.id) {
                return Err(Violation {
                    invariant: InvariantId::I3SiblingIndependence,
                    detail: format!(
                        "revoking branch {:?} invalidated unrelated grant {:?} on object {:?}",
                        root_grant, g.id, g.object
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_i4_state(model: &AuthorityModel) -> Result<(), Violation> {
    let max_gen = model.bounds.max_generation;
    for task in &model.tasks {
        for (idx, slot) in task.slots.iter().enumerate() {
            if slot.highest_issued > max_gen {
                return Err(Violation {
                    invariant: InvariantId::I4SlotGenerationSafety,
                    detail: format!(
                        "task {:?} slot {} highest_issued {} exceeds max_generation {}",
                        task.id, idx, slot.highest_issued, max_gen
                    ),
                });
            }
            match slot.state {
                SlotState::Empty { next_generation }
                | SlotState::Reserved {
                    next_generation, ..
                } => {
                    if next_generation.0 != slot.highest_issued.saturating_add(1)
                        || next_generation.0 > max_gen
                    {
                        return Err(Violation {
                            invariant: InvariantId::I4SlotGenerationSafety,
                            detail: format!(
                                "task {:?} slot {} next_generation {} inconsistent with highest_issued {}",
                                task.id, idx, next_generation.0, slot.highest_issued
                            ),
                        });
                    }
                }
                SlotState::Occupied { generation, .. }
                | SlotState::PendingMove { generation, .. } => {
                    if generation.0 == 0 || generation.0 != slot.highest_issued {
                        return Err(Violation {
                            invariant: InvariantId::I4SlotGenerationSafety,
                            detail: format!(
                                "task {:?} slot {} live generation {} != highest_issued {}",
                                task.id, idx, generation.0, slot.highest_issued
                            ),
                        });
                    }
                }
                SlotState::Retired => {
                    if slot.highest_issued != max_gen {
                        return Err(Violation {
                            invariant: InvariantId::I4SlotGenerationSafety,
                            detail: format!(
                                "task {:?} slot {} retired prematurely at highest_issued {} (max {})",
                                task.id, idx, slot.highest_issued, max_gen
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_i4_slot_generation_safety(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    check_i4_state(after)?;

    for (task_idx, before_task) in before.tasks.iter().enumerate() {
        let after_task = &after.tasks[task_idx];
        for (slot_idx, (bs, aslot)) in before_task
            .slots
            .iter()
            .zip(after_task.slots.iter())
            .enumerate()
        {
            if aslot.highest_issued < bs.highest_issued {
                return Err(Violation {
                    invariant: InvariantId::I4SlotGenerationSafety,
                    detail: format!(
                        "task {:?} slot {} highest_issued regressed {} -> {}",
                        before_task.id, slot_idx, bs.highest_issued, aslot.highest_issued
                    ),
                });
            }
            if bs.state == SlotState::Retired && aslot.state != SlotState::Retired {
                return Err(Violation {
                    invariant: InvariantId::I4SlotGenerationSafety,
                    detail: format!(
                        "task {:?} retired slot {} was resurrected",
                        before_task.id, slot_idx
                    ),
                });
            }
        }
    }

    // Any accepted operation referencing an explicit Handle must match the pre-step slot generation.
    if result.is_ok() {
        for (task_id, handle) in operation_handles(op) {
            let Ok(task) = before.task(task_id) else {
                return Err(Violation {
                    invariant: InvariantId::I4SlotGenerationSafety,
                    detail: format!("accepted handle op on nonexistent task {:?}", task_id),
                });
            };
            let Some(slot) = task.slots.get(handle.slot.0 as usize) else {
                return Err(Violation {
                    invariant: InvariantId::I4SlotGenerationSafety,
                    detail: format!("accepted handle op on out-of-range slot {:?}", handle.slot),
                });
            };
            match slot.state {
                SlotState::Occupied { generation, .. } if generation == handle.generation => {}
                other => {
                    return Err(Violation {
                        invariant: InvariantId::I4SlotGenerationSafety,
                        detail: format!(
                            "accepted handle {:?} on task {:?} did not match pre-step slot state {:?}",
                            handle, task_id, other
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn operation_handles(op: Operation) -> Vec<(TaskId, Handle)> {
    match op {
        Operation::CreateTask {
            parent,
            bootstrap: Some(b),
            ..
        } => vec![(parent, b.source)],
        Operation::Derive { task, source, .. }
        | Operation::Copy { task, source }
        | Operation::Move { task, source } => vec![(task, source)],
        Operation::CloseHandle { task, handle }
        | Operation::Admit { task, handle, .. }
        | Operation::Revoke { task, handle } => vec![(task, handle)],
        Operation::Send {
            sender,
            endpoint,
            payload,
            ..
        } => vec![(sender, endpoint), (sender, payload)],
        Operation::Receive { receiver, endpoint } => vec![(receiver, endpoint)],
        _ => Vec::new(),
    }
}

fn check_i5_state(model: &AuthorityModel) -> Result<(), Violation> {
    let mut queued_reserved: Vec<(TaskId, SlotIndex, u64)> = Vec::new();
    let mut queued_pending_moves: Vec<(TaskId, SlotIndex, GrantId, u64)> = Vec::new();

    for obj in &model.objects {
        let Some(ep) = &obj.endpoint else {
            continue;
        };
        for msg in &ep.queue {
            if msg.receiver != ep.owner {
                return Err(Violation {
                    invariant: InvariantId::I5AtomicTransferConservation,
                    detail: format!(
                        "queued message {:?} receiver {:?} != endpoint owner {:?}",
                        msg.id, msg.receiver, ep.owner
                    ),
                });
            }
            queued_reserved.push((msg.receiver, msg.receiver_handle.slot, msg.id.0));
            match (msg.mode, msg.sender_slot) {
                (TransferMode::Move, Some(slot)) => {
                    queued_pending_moves.push((msg.sender, slot, msg.payload_grant, msg.id.0));
                }
                (TransferMode::Copy, None) => {}
                _ => {
                    return Err(Violation {
                        invariant: InvariantId::I5AtomicTransferConservation,
                        detail: format!(
                            "queued message {:?} mode {:?} mismatched sender_slot {:?}",
                            msg.id, msg.mode, msg.sender_slot
                        ),
                    });
                }
            }
        }
    }

    let mut actual_reserved: Vec<(TaskId, SlotIndex, u64)> = Vec::new();
    let mut actual_pending_moves: Vec<(TaskId, SlotIndex, GrantId, u64)> = Vec::new();
    for task in &model.tasks {
        for (idx, slot) in task.slots.iter().enumerate() {
            match slot.state {
                SlotState::Reserved { message_id, .. } => {
                    actual_reserved.push((task.id, SlotIndex(idx as u16), message_id.0));
                }
                SlotState::PendingMove {
                    grant, message_id, ..
                } => {
                    actual_pending_moves.push((
                        task.id,
                        SlotIndex(idx as u16),
                        grant,
                        message_id.0,
                    ));
                }
                _ => {}
            }
        }
    }

    queued_reserved.sort_unstable();
    actual_reserved.sort_unstable();
    if queued_reserved != actual_reserved {
        return Err(Violation {
            invariant: InvariantId::I5AtomicTransferConservation,
            detail: format!(
                "reserved slot mismatch: queued {:?} vs actual {:?}",
                queued_reserved, actual_reserved
            ),
        });
    }

    queued_pending_moves.sort_unstable();
    actual_pending_moves.sort_unstable();
    if queued_pending_moves != actual_pending_moves {
        return Err(Violation {
            invariant: InvariantId::I5AtomicTransferConservation,
            detail: format!(
                "pending move slot mismatch: queued {:?} vs actual {:?}",
                queued_pending_moves, actual_pending_moves
            ),
        });
    }
    Ok(())
}

fn check_i5_atomic_transfer_conservation(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    if result.is_err() && before != after {
        return Err(Violation {
            invariant: InvariantId::I5AtomicTransferConservation,
            detail: format!("failed operation {:?} mutated model state", op),
        });
    }
    check_i5_state(after)?;

    // Verify rolled-back Move transfers restored sender's exact slot, generation, and grant.
    if result.is_ok() {
        match op {
            Operation::CancelSend { message_id, .. } => {
                if let Some(msg) = find_queued_message(before, message_id.0) {
                    if let Some(sender_slot) = msg.sender_slot {
                        verify_restored_move(before, after, msg.sender, sender_slot)?;
                    }
                }
            }
            Operation::KillTask { task } => {
                for obj in &before.objects {
                    if let Some(ep) = &obj.endpoint {
                        for msg in &ep.queue {
                            if msg.receiver == task && msg.sender != task {
                                if let Some(sender_slot) = msg.sender_slot {
                                    verify_restored_move(before, after, msg.sender, sender_slot)?;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn find_queued_message(
    model: &AuthorityModel,
    message_id: u64,
) -> Option<&crate::state::QueuedTransfer> {
    model
        .objects
        .iter()
        .filter_map(|o| o.endpoint.as_ref())
        .flat_map(|ep| ep.queue.iter())
        .find(|m| m.id.0 == message_id)
}

fn verify_restored_move(
    before: &AuthorityModel,
    after: &AuthorityModel,
    sender: TaskId,
    slot_idx: SlotIndex,
) -> Result<(), Violation> {
    let before_slot = before.tasks[sender.0 as usize].slots[slot_idx.0 as usize].state;
    let after_slot = after.tasks[sender.0 as usize].slots[slot_idx.0 as usize].state;
    match (before_slot, after_slot) {
        (
            SlotState::PendingMove {
                generation: g1,
                grant: gr1,
                ..
            },
            SlotState::Occupied {
                generation: g2,
                grant: gr2,
            },
        ) if g1 == g2 && gr1 == gr2 => Ok(()),
        _ => Err(Violation {
            invariant: InvariantId::I5AtomicTransferConservation,
            detail: format!(
                "rolled-back move on task {:?} slot {:?} failed to preserve ownership: {:?} -> {:?}",
                sender, slot_idx, before_slot, after_slot
            ),
        }),
    }
}

fn check_i6_budget_conservation(model: &AuthorityModel) -> Result<(), Violation> {
    let n = model.tasks.len();
    let mut expected_reserved = vec![0u64; n];
    let mut expected_spent = vec![0u64; n];

    // Accumulate each task's self charges up its ancestor chain from scratch.
    for task in &model.tasks {
        let mut cursor = Some(task.id);
        let mut steps = 0usize;
        while let Some(id) = cursor {
            if steps > n {
                return Err(Violation {
                    invariant: InvariantId::I6BudgetConservation,
                    detail: format!("cycle in task tree at {:?}", id),
                });
            }
            steps += 1;
            let idx = id.0 as usize;
            expected_reserved[idx] = expected_reserved[idx]
                .checked_add(task.budget.reserved_self)
                .ok_or_else(|| Violation {
                    invariant: InvariantId::I6BudgetConservation,
                    detail: format!("reserved budget overflow at task {:?}", id),
                })?;
            expected_spent[idx] = expected_spent[idx]
                .checked_add(task.budget.spent_self)
                .ok_or_else(|| Violation {
                    invariant: InvariantId::I6BudgetConservation,
                    detail: format!("spent budget overflow at task {:?}", id),
                })?;
            cursor = model.tasks[idx].parent;
        }
    }

    for (idx, task) in model.tasks.iter().enumerate() {
        if task.budget.reserved_subtree != expected_reserved[idx] {
            return Err(Violation {
                invariant: InvariantId::I6BudgetConservation,
                detail: format!(
                    "task {:?} reserved_subtree {} != exact subtree sum {}",
                    task.id, task.budget.reserved_subtree, expected_reserved[idx]
                ),
            });
        }
        if task.budget.spent_subtree != expected_spent[idx] {
            return Err(Violation {
                invariant: InvariantId::I6BudgetConservation,
                detail: format!(
                    "task {:?} spent_subtree {} != exact subtree sum {}",
                    task.id, task.budget.spent_subtree, expected_spent[idx]
                ),
            });
        }
        let total = expected_reserved[idx]
            .checked_add(expected_spent[idx])
            .ok_or_else(|| Violation {
                invariant: InvariantId::I6BudgetConservation,
                detail: format!("total budget overflow at task {:?}", task.id),
            })?;
        if total > task.budget.limit {
            return Err(Violation {
                invariant: InvariantId::I6BudgetConservation,
                detail: format!(
                    "task {:?} subtree usage {} (reserved {} + spent {}) exceeds limit {}",
                    task.id, total, expected_reserved[idx], expected_spent[idx], task.budget.limit
                ),
            });
        }
        if let Some(parent_id) = task.parent {
            let parent_limit = model.tasks[parent_id.0 as usize].budget.limit;
            if task.budget.limit > parent_limit {
                return Err(Violation {
                    invariant: InvariantId::I6BudgetConservation,
                    detail: format!(
                        "task {:?} limit {} exceeds parent {:?} limit {}",
                        task.id, task.budget.limit, parent_id, parent_limit
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_i6_step_budget_accounting(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    if result.is_err() {
        return Ok(());
    }
    if let Operation::Admit { task, cost, .. } = op {
        let before_spent = before.tasks[task.0 as usize].budget.spent_self;
        let after_spent = after.tasks[task.0 as usize].budget.spent_self;
        if after_spent != before_spent.saturating_add(cost) {
            return Err(Violation {
                invariant: InvariantId::I6BudgetConservation,
                detail: format!(
                    "Admit(cost={cost}) on task {:?} changed spent_self from {before_spent} to {after_spent}",
                    task
                ),
            });
        }
    }
    Ok(())
}

fn check_i7_depth_and_capacity_bounds(model: &AuthorityModel) -> Result<(), Violation> {
    let b = &model.bounds;
    if model.tasks.len() > b.max_tasks as usize {
        return Err(Violation {
            invariant: InvariantId::I7DepthAndCapacityBounds,
            detail: format!(
                "task count {} > max_tasks {}",
                model.tasks.len(),
                b.max_tasks
            ),
        });
    }
    for task in &model.tasks {
        if task.slots.len() != b.max_slots_per_task as usize {
            return Err(Violation {
                invariant: InvariantId::I7DepthAndCapacityBounds,
                detail: format!(
                    "task {:?} slot table len {} != {}",
                    task.id,
                    task.slots.len(),
                    b.max_slots_per_task
                ),
            });
        }
    }
    if model.objects.len() > b.max_objects as usize {
        return Err(Violation {
            invariant: InvariantId::I7DepthAndCapacityBounds,
            detail: format!(
                "object count {} > max_objects {}",
                model.objects.len(),
                b.max_objects
            ),
        });
    }
    let total_grants = model.grants.len() + model.pending_copy_grants();
    if total_grants > b.max_grants as usize {
        return Err(Violation {
            invariant: InvariantId::I7DepthAndCapacityBounds,
            detail: format!(
                "grants + pending copies {} > max_grants {}",
                total_grants, b.max_grants
            ),
        });
    }
    for grant in &model.grants {
        if grant.depth > b.max_delegation_depth {
            return Err(Violation {
                invariant: InvariantId::I7DepthAndCapacityBounds,
                detail: format!(
                    "grant {:?} depth {} > max_delegation_depth {}",
                    grant.id, grant.depth, b.max_delegation_depth
                ),
            });
        }
    }
    for obj in &model.objects {
        if let Some(ep) = &obj.endpoint {
            if ep.queue.len() > b.max_endpoint_queue as usize {
                return Err(Violation {
                    invariant: InvariantId::I7DepthAndCapacityBounds,
                    detail: format!(
                        "endpoint {:?} queue len {} > max_endpoint_queue {}",
                        obj.id,
                        ep.queue.len(),
                        b.max_endpoint_queue
                    ),
                });
            }
        }
    }
    Ok(())
}

fn check_i8_state(model: &AuthorityModel) -> Result<(), Violation> {
    for task in &model.tasks {
        match task.lifecycle {
            TaskLifecycle::Alive => {}
            TaskLifecycle::Dying { .. } => {
                for (idx, slot) in task.slots.iter().enumerate() {
                    if matches!(
                        slot.state,
                        SlotState::PendingMove { .. } | SlotState::Reserved { .. }
                    ) {
                        return Err(Violation {
                            invariant: InvariantId::I8ProcessDeathCleanup,
                            detail: format!(
                                "dying task {:?} retains active IPC slot {} ({:?})",
                                task.id, idx, slot.state
                            ),
                        });
                    }
                }
            }
            TaskLifecycle::Dead { .. } => {
                for (idx, slot) in task.slots.iter().enumerate() {
                    if !matches!(slot.state, SlotState::Empty { .. } | SlotState::Retired) {
                        return Err(Violation {
                            invariant: InvariantId::I8ProcessDeathCleanup,
                            detail: format!(
                                "reclaimed dead task {:?} retains live slot {} ({:?})",
                                task.id, idx, slot.state
                            ),
                        });
                    }
                }
                if task.budget.reserved_self != 0 {
                    return Err(Violation {
                        invariant: InvariantId::I8ProcessDeathCleanup,
                        detail: format!(
                            "reclaimed dead task {:?} retains stranded budget reservation {}",
                            task.id, task.budget.reserved_self
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn check_i8_process_death_cleanup(
    before: &AuthorityModel,
    op: Operation,
    result: &Result<Outcome, ModelError>,
    after: &AuthorityModel,
) -> Result<(), Violation> {
    check_i8_state(after)?;

    if result.is_ok() {
        let acting_task = match op {
            Operation::CreateTask { parent, .. } => Some(parent),
            Operation::KillTask { task }
            | Operation::IssueRoot {
                target_task: task, ..
            }
            | Operation::Derive { task, .. }
            | Operation::Copy { task, .. }
            | Operation::Move { task, .. }
            | Operation::CloseHandle { task, .. }
            | Operation::Admit { task, .. }
            | Operation::Revoke { task, .. }
            | Operation::ReserveBudget { task, .. }
            | Operation::SpendBudget { task, .. }
            | Operation::ReleaseBudget { task, .. } => Some(task),
            Operation::Send { sender, .. } | Operation::CancelSend { sender, .. } => Some(sender),
            Operation::Receive { receiver, .. } => Some(receiver),
            Operation::ReclaimTask { .. } | Operation::ReclaimRevoked => None,
        };
        if let Some(tid) = acting_task {
            if let Ok(t) = before.task(tid) {
                if !t.lifecycle.is_alive() {
                    return Err(Violation {
                        invariant: InvariantId::I8ProcessDeathCleanup,
                        detail: format!(
                            "operation {:?} succeeded on non-alive task {:?} ({:?})",
                            op, tid, t.lifecycle
                        ),
                    });
                }
            }
        }
        match op {
            Operation::KillTask { task }
                if !matches!(
                    after.tasks[task.0 as usize].lifecycle,
                    TaskLifecycle::Dying { .. }
                ) =>
            {
                return Err(Violation {
                    invariant: InvariantId::I8ProcessDeathCleanup,
                    detail: format!("KillTask({:?}) did not transition task to Dying", task),
                });
            }
            Operation::ReclaimTask { task }
                if !matches!(
                    before.task(task).map(|t| t.lifecycle),
                    Ok(TaskLifecycle::Dying { .. })
                ) || !matches!(
                    after.tasks[task.0 as usize].lifecycle,
                    TaskLifecycle::Dead { .. }
                ) =>
            {
                return Err(Violation {
                    invariant: InvariantId::I8ProcessDeathCleanup,
                    detail: format!("ReclaimTask({:?}) did not transition Dying -> Dead", task),
                });
            }
            _ => {}
        }
    }
    Ok(())
}
