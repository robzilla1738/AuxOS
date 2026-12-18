//! Capability derivation, attenuation, generation, branch revocation, depth, and
//! deferred-reclamation contract tests.

use auxos_kernel_caps::{
    Bounds, CapabilitySpace, Generation, Handle, ModelError, ObjectKind, Operation, Outcome,
    Rights, SlotIndex, TaskId, TransferMode,
};

fn bounds() -> Bounds {
    Bounds {
        max_tasks: 2,
        max_slots_per_task: 7,
        max_objects: 4,
        max_grants: 16,
        max_delegation_depth: 2,
        max_endpoint_queue: 2,
        max_generation: 2,
    }
}

fn new_space() -> CapabilitySpace {
    match CapabilitySpace::new(bounds(), 8) {
        Ok(space) => space,
        Err(_) => unreachable!(),
    }
}

fn ok(result: Result<Outcome, ModelError>) -> Outcome {
    match result {
        Ok(outcome) => outcome,
        Err(_) => unreachable!(),
    }
}

fn err(result: Result<Outcome, ModelError>) -> ModelError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn issue_root(space: &mut CapabilitySpace, kind: ObjectKind, rights: Rights) -> Handle {
    match ok(space.step(Operation::IssueRoot {
        target_task: TaskId(0),
        kind,
        rights,
    })) {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    }
}

fn derived_handle(outcome: Outcome) -> Handle {
    match outcome {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    }
}

fn slot_handle(slot: u16, generation: u16) -> Handle {
    Handle {
        slot: SlotIndex(slot),
        generation: Generation(generation),
    }
}

#[test]
fn derive_attenuates_rights_and_enforces_depth_limit() {
    let mut space = new_space();
    let root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);

    let child = derived_handle(ok(space.derive(
        TaskId(0),
        root,
        Rights::READ.union(Rights::DERIVE).union(Rights::TRANSFER),
    )));
    assert_eq!(
        err(space.derive(TaskId(0), child, Rights::ALL)),
        ModelError::RightsEscalation
    );
    let grandchild = derived_handle(ok(space.derive(
        TaskId(0),
        child,
        Rights::READ.union(Rights::DERIVE),
    )));
    assert_eq!(
        err(space.derive(TaskId(0), grandchild, Rights::READ)),
        ModelError::DelegationDepthExceeded
    );
    // Lacking DERIVE refuses even an otherwise attenuating request.
    let leaf = derived_handle(ok(space.derive(
        TaskId(0),
        child,
        Rights::READ.union(Rights::TRANSFER),
    )));
    assert_eq!(
        err(space.derive(TaskId(0), leaf, Rights::READ)),
        ModelError::MissingRights
    );
    // Derived grant has exact requested rights.
    assert!(matches!(
        ok(space.admit(TaskId(0), leaf, Rights::READ, 0)),
        Outcome::Admitted { .. }
    ));
    assert_eq!(
        err(space.admit(TaskId(0), leaf, Rights::WRITE, 0)),
        ModelError::MissingRights
    );
}

#[test]
fn generation_validation_slot_reuse_and_retirement() {
    let mut space = new_space();
    let first = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    assert_eq!(first, slot_handle(0, 1));
    assert_eq!(
        ok(space.close_handle(TaskId(0), first)),
        Outcome::HandleClosed { retired: false }
    );
    assert_eq!(
        err(space.admit(TaskId(0), first, Rights::READ, 0)),
        ModelError::StaleGeneration
    );

    let second = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    assert_eq!(second, slot_handle(0, 2));
    assert_eq!(
        err(space.admit(TaskId(0), first, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
    let _ = ok(space.admit(TaskId(0), second, Rights::READ, 0));
    assert_eq!(
        ok(space.close_handle(TaskId(0), second)),
        Outcome::HandleClosed { retired: true }
    );
    assert_eq!(space.retired_slot_count(), 1);
    assert_eq!(
        err(space.admit(TaskId(0), first, Rights::READ, 0)),
        ModelError::SlotRetired
    );
    assert_eq!(
        err(space.admit(TaskId(0), second, Rights::READ, 0)),
        ModelError::SlotRetired
    );

    // Move bumps source generation through reuse of a fresh slot.
    let third = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    assert_eq!(third, slot_handle(1, 1));
    let moved = match ok(space.move_handle(TaskId(0), third)) {
        Outcome::Moved { new_handle, .. } => new_handle,
        _ => unreachable!(),
    };
    assert_eq!(moved, slot_handle(2, 1));
    assert_eq!(
        err(space.admit(TaskId(0), third, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
    let _ = ok(space.admit(TaskId(0), moved, Rights::READ, 0));
    // Closing the moved generation and reusing the slot bumps to generation 2.
    let _ = ok(space.close_handle(TaskId(0), moved));
    let fourth = match ok(space.step(Operation::IssueRoot {
        target_task: TaskId(0),
        kind: ObjectKind::Memory,
        rights: Rights::ALL,
    })) {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    assert_eq!(fourth, slot_handle(1, 2));
    assert_eq!(
        err(space.admit(TaskId(0), moved, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
    let _ = ok(space.close_handle(TaskId(0), fourth));
    assert_eq!(
        err(space.admit(TaskId(0), fourth, Rights::READ, 0)),
        ModelError::SlotRetired
    );
}

#[test]
fn branch_revocation_sibling_independence_and_deferred_reclaim() {
    let mut space = new_space();
    let endpoint = issue_root(&mut space, ObjectKind::Endpoint, Rights::ALL);
    let branch_root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    let sibling_root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    let branch_child = derived_handle(ok(space.derive(
        TaskId(0),
        branch_root,
        Rights::READ.union(Rights::TRANSFER),
    )));
    let sibling_child = derived_handle(ok(space.derive(
        TaskId(0),
        sibling_root,
        Rights::READ.union(Rights::TRANSFER),
    )));

    // Queue a Copy and a Move from the branch child; both are in flight when revoked.
    let copy_msg = match ok(space.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: branch_child,
        mode: TransferMode::Copy,
    })) {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    let move_msg = match ok(space.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: branch_child,
        mode: TransferMode::Move,
    })) {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    assert_eq!(move_msg.0, copy_msg.0 + 1);

    let revoked = ok(space.revoke(TaskId(0), branch_root));
    let (receipt_id, revoked_epoch) = match revoked {
        Outcome::Revoked {
            receipt_id, epoch, ..
        } => (receipt_id, epoch),
        _ => unreachable!(),
    };
    assert_eq!(space.pending_revocations(), 1);
    let progress = match space.revocation_progress(receipt_id) {
        Some(progress) => progress,
        None => unreachable!(),
    };
    assert_eq!(progress.revoked_at, revoked_epoch);
    assert_eq!(progress.reclaimed_at, None);
    assert!(space.handle_grant_revoked(TaskId(0), branch_root));
    assert!(!space.handle_grant_revoked(TaskId(0), sibling_child));
    assert_eq!(
        err(space.admit(TaskId(0), branch_root, Rights::READ, 0)),
        ModelError::GrantRevoked
    );
    // Unrelated sibling branch remains usable while revocation is pending.
    let _ = ok(space.admit(TaskId(0), sibling_child, Rights::READ, 0));

    let reclaimed = ok(space.reclaim_revoked());
    assert_eq!(space.pending_revocations(), 0);
    match reclaimed {
        Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        } => {
            assert_eq!(completed_receipts, 1);
            assert_eq!(reclaimed_slots, 2);
            assert_eq!(purged_messages, 2);
        }
        _ => unreachable!(),
    }
    let progress = match space.revocation_progress(receipt_id) {
        Some(progress) => progress,
        None => unreachable!(),
    };
    assert_eq!(progress.reclaimed_slots, 2);
    assert_eq!(progress.purged_messages, 2);
    assert!(progress.reclaimed_at.is_some());
    assert!(space.epoch().0 > revoked_epoch.0);
    // Revoked branch handles are stale after reclamation; sibling still works and the
    // endpoint queue is empty with reserved receiver slots released.
    assert_eq!(
        err(space.admit(TaskId(0), branch_root, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
    assert_eq!(
        err(space.admit(TaskId(0), branch_child, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
    let _ = ok(space.admit(TaskId(0), sibling_child, Rights::READ, 0));
    assert_eq!(
        err(space.step(Operation::Receive {
            receiver: TaskId(0),
            endpoint,
        })),
        ModelError::EndpointQueueEmpty
    );
    // Sibling can still use the endpoint; cancel restores its ownership.
    let queued = ok(space.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: sibling_child,
        mode: TransferMode::Move,
    }));
    let queued_id = match queued {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    let _ = ok(space.step(Operation::CancelSend {
        sender: TaskId(0),
        message_id: queued_id,
    }));
    let _ = ok(space.admit(TaskId(0), sibling_child, Rights::READ, 0));
}

#[test]
fn revoked_inflight_move_rejected_on_receive_then_reclaimed() {
    let mut space = new_space();
    let endpoint = issue_root(&mut space, ObjectKind::Endpoint, Rights::ALL);
    let root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL);
    let child = derived_handle(ok(space.derive(
        TaskId(0),
        root,
        Rights::READ.union(Rights::TRANSFER),
    )));
    let queued_id = match ok(space.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: child,
        mode: TransferMode::Move,
    })) {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    let _ = ok(space.revoke(TaskId(0), root));
    match ok(space.step(Operation::Receive {
        receiver: TaskId(0),
        endpoint,
    })) {
        Outcome::TransferRejectedRevoked { message_id, .. } => {
            assert_eq!(message_id, queued_id);
        }
        _ => unreachable!(),
    }
    // Sender slot was restored before reclamation, so it is revoked (GrantRevoked)
    // rather than stale/in-flight.
    assert_eq!(
        err(space.admit(TaskId(0), child, Rights::READ, 0)),
        ModelError::GrantRevoked
    );
    match ok(space.reclaim_revoked()) {
        Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        } => {
            assert_eq!(completed_receipts, 1);
            assert_eq!(reclaimed_slots, 2);
            assert_eq!(purged_messages, 0);
        }
        _ => unreachable!(),
    }
    assert_eq!(
        err(space.admit(TaskId(0), child, Rights::READ, 0)),
        ModelError::StaleGeneration
    );
}
