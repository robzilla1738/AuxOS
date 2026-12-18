//! Positive, negative, and recovery contract tests for kernel IPC endpoints,
//! notifications, interrupt routes, and ownership preservation.

use auxos_kernel_ipc::{
    Bounds, Handle, InterruptDelivery, IpcError, KernelAuthority, ModelError, NotificationSignal,
    NotificationWait, ObjectKind, Operation, Outcome, Rights, TaskId, TransferMode,
};

const UNUSED_IRQ: u8 = 1;

fn bounds() -> Bounds {
    Bounds {
        max_tasks: 8,
        max_slots_per_task: 6,
        max_objects: 3,
        max_grants: 20,
        max_delegation_depth: 4,
        max_endpoint_queue: 2,
        max_generation: 2,
    }
}

fn new_authority() -> KernelAuthority {
    match KernelAuthority::new(bounds(), 10) {
        Ok(authority) => authority,
        Err(_) => unreachable!(),
    }
}

fn ok_outcome(result: Result<Outcome, ModelError>) -> Outcome {
    match result {
        Ok(outcome) => outcome,
        Err(_) => unreachable!(),
    }
}

fn err_outcome(result: Result<Outcome, ModelError>) -> ModelError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn issue_root(
    authority: &mut KernelAuthority,
    task: TaskId,
    kind: ObjectKind,
    rights: Rights,
) -> Handle {
    match ok_outcome(authority.step(Operation::IssueRoot {
        target_task: task,
        kind,
        rights,
    })) {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    }
}

fn create_task(
    authority: &mut KernelAuthority,
    parent: TaskId,
    bootstrap: Option<(Handle, Rights)>,
) -> TaskId {
    let bootstrap =
        bootstrap.map(|(source, rights)| auxos_kernel_ipc::BootstrapGrant { source, rights });
    match ok_outcome(authority.step(Operation::CreateTask {
        parent,
        budget_limit: 10,
        bootstrap,
    })) {
        Outcome::TaskCreated { task, .. } => task,
        _ => unreachable!(),
    }
}

fn ipc_ok<T>(result: Result<T, IpcError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn ipc_err<T>(result: Result<T, IpcError>) -> IpcError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn err_ipc(error: ModelError) -> IpcError {
    IpcError::Model(error)
}

fn slot0_handle() -> Handle {
    Handle {
        slot: auxos_kernel_ipc::SlotIndex(0),
        generation: auxos_kernel_ipc::Generation(1),
    }
}

#[test]
fn full_endpoint_channel_backpressure_and_cancel_preserve_ownership() {
    let mut authority = new_authority();
    let endpoint = issue_root(&mut authority, TaskId(0), ObjectKind::Endpoint, Rights::ALL);
    let memory = issue_root(&mut authority, TaskId(0), ObjectKind::Memory, Rights::ALL);

    let first = ok_outcome(authority.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: memory,
        mode: TransferMode::Move,
    }));
    let first_id = match first {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    let _ = ok_outcome(authority.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: endpoint,
        mode: TransferMode::Copy,
    }));

    let epoch_before = authority.epoch();
    assert_eq!(
        err_outcome(authority.step(Operation::Send {
            sender: TaskId(0),
            endpoint,
            payload: memory,
            mode: TransferMode::Move,
        })),
        ModelError::EndpointQueueFull
    );
    assert_eq!(
        authority.epoch(),
        epoch_before,
        "full queue send mutated epoch"
    );

    // The failed send must not have disturbed the pending move; cancel restores ownership.
    let _ = ok_outcome(authority.step(Operation::CancelSend {
        sender: TaskId(0),
        message_id: first_id,
    }));
    assert_eq!(
        err_outcome(authority.step(Operation::CancelSend {
            sender: TaskId(0),
            message_id: first_id,
        })),
        ModelError::MessageNotFound
    );
    // After cancel the source payload slot is occupied again and can be closed by generation.
    assert_eq!(
        ok_outcome(authority.step(Operation::CloseHandle {
            task: TaskId(0),
            handle: memory,
        })),
        Outcome::HandleClosed { retired: false }
    );
}

#[test]
fn receiver_death_rolls_back_queued_move_and_preserves_sender_slot() {
    let mut authority = new_authority();
    let ep0 = issue_root(&mut authority, TaskId(0), ObjectKind::Endpoint, Rights::ALL);
    let memory = issue_root(&mut authority, TaskId(0), ObjectKind::Memory, Rights::ALL);
    let child = create_task(
        &mut authority,
        TaskId(0),
        Some((ep0, Rights::WRITE.union(Rights::TRANSFER))),
    );
    let child_ep = issue_root(&mut authority, child, ObjectKind::Endpoint, Rights::ALL);
    // Task 1's bootstrap handle is slot 0 on child.
    let child_ep0 = slot0_handle();
    let _ = ok_outcome(authority.step(Operation::Send {
        sender: child,
        endpoint: child_ep0,
        payload: child_ep,
        mode: TransferMode::Copy,
    }));
    let received = ok_outcome(authority.step(Operation::Receive {
        receiver: TaskId(0),
        endpoint: ep0,
    }));
    let ep1_for_root = match received {
        Outcome::TransferReceived { handle, .. } => handle,
        _ => unreachable!(),
    };
    let _ = ok_outcome(authority.step(Operation::Send {
        sender: TaskId(0),
        endpoint: ep1_for_root,
        payload: memory,
        mode: TransferMode::Move,
    }));
    let killed = ok_outcome(authority.step(Operation::KillTask { task: child }));
    assert_eq!(
        killed,
        Outcome::TaskKilled {
            task: child,
            rolled_back_messages: 1
        }
    );
    // Sender ownership restored: the payload handle is Occupied and closeable.
    assert_eq!(
        ok_outcome(authority.step(Operation::CloseHandle {
            task: TaskId(0),
            handle: memory,
        })),
        Outcome::HandleClosed { retired: false }
    );
    // Dying receiver no longer accepts sends.
    assert_eq!(
        err_outcome(authority.step(Operation::Send {
            sender: TaskId(0),
            endpoint: ep1_for_root,
            payload: ep0,
            mode: TransferMode::Copy,
        })),
        ModelError::ReceiverDead
    );
}

#[test]
fn revoked_inflight_transfer_rejected_and_reclaim_restores_slot() {
    let mut authority = new_authority();
    let endpoint = issue_root(&mut authority, TaskId(0), ObjectKind::Endpoint, Rights::ALL);
    let memory_root = issue_root(&mut authority, TaskId(0), ObjectKind::Memory, Rights::ALL);
    let copied = ok_outcome(authority.step(Operation::Copy {
        task: TaskId(0),
        source: memory_root,
    }));
    let memory_copy = match copied {
        Outcome::Copied { handle, .. } => handle,
        _ => unreachable!(),
    };
    let queued = ok_outcome(authority.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: memory_copy,
        mode: TransferMode::Move,
    }));
    let queued_id = match queued {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    let _ = ok_outcome(authority.step(Operation::Revoke {
        task: TaskId(0),
        handle: memory_root,
    }));
    let rejected = ok_outcome(authority.step(Operation::Receive {
        receiver: TaskId(0),
        endpoint,
    }));
    match rejected {
        Outcome::TransferRejectedRevoked { message_id, .. } => {
            assert_eq!(message_id, queued_id);
        }
        _ => unreachable!(),
    }
    let _ = ok_outcome(authority.step(Operation::ReclaimRevoked));
    // Restored slot was revoked and reclaimed: old generation is stale.
    assert_eq!(
        err_outcome(authority.step(Operation::Admit {
            task: TaskId(0),
            handle: memory_copy,
            required: Rights::READ,
            cost: 0,
        })),
        ModelError::StaleGeneration
    );
    // Endpoint handle remains usable after reclamation.
    assert_eq!(
        err_outcome(authority.step(Operation::Receive {
            receiver: TaskId(0),
            endpoint,
        })),
        ModelError::EndpointQueueEmpty
    );
}

#[test]
fn notifications_order_counts_cancel_and_bounded_waiters() {
    let mut authority = new_authority();
    let notification = issue_root(
        &mut authority,
        TaskId(0),
        ObjectKind::Notification,
        Rights::ALL,
    );
    let child = create_task(
        &mut authority,
        TaskId(0),
        Some((
            notification,
            Rights::READ.union(Rights::SIGNAL).union(Rights::MANAGE),
        )),
    );
    let child_handle = slot0_handle();
    assert_eq!(
        ipc_ok(authority.wait_notification(TaskId(0), notification)),
        NotificationWait::Blocked
    );
    // Duplicate wait is idempotent and does not consume a second waiter slot.
    assert_eq!(
        ipc_ok(authority.wait_notification(TaskId(0), notification)),
        NotificationWait::Blocked
    );
    assert_eq!(
        ipc_ok(authority.wait_notification(child, child_handle)),
        NotificationWait::Blocked
    );
    assert_eq!(
        ipc_ok(authority.signal_notification(TaskId(0), notification)),
        NotificationSignal::Woke { task: TaskId(0) }
    );
    assert_eq!(
        ipc_ok(authority.signal_notification(TaskId(0), notification)),
        NotificationSignal::Woke { task: child }
    );
    // No waiters remain: signaling increments pending count; wait consumes it.
    assert_eq!(
        ipc_ok(authority.signal_notification(child, child_handle)),
        NotificationSignal::Counted { pending: 1 }
    );
    assert_eq!(
        ipc_ok(authority.wait_notification(child, child_handle)),
        NotificationWait::Signaled { remaining: 0 }
    );
    // Wait then cancel removes the waiter; signal then counts instead of waking.
    assert_eq!(
        ipc_ok(authority.wait_notification(TaskId(0), notification)),
        NotificationWait::Blocked
    );
    assert!(ipc_ok(authority.cancel_wait(TaskId(0), notification)));
    assert!(!ipc_ok(authority.cancel_wait(TaskId(0), notification)));
    assert_eq!(
        ipc_ok(authority.signal_notification(child, child_handle)),
        NotificationSignal::Counted { pending: 1 }
    );
    // Consume pending signal so waiter-slot backpressure is tested in isolation.
    assert_eq!(
        ipc_ok(authority.wait_notification(child, child_handle)),
        NotificationWait::Signaled { remaining: 0 }
    );

    // Fill all four waiter slots; a fifth distinct task is refused.
    let mut waiters = [TaskId(0); 4];
    for slot in waiters.iter_mut().take(3) {
        let task = create_task(
            &mut authority,
            TaskId(0),
            Some((
                notification,
                Rights::READ.union(Rights::SIGNAL).union(Rights::MANAGE),
            )),
        );
        *slot = task;
        assert_eq!(
            ipc_ok(authority.wait_notification(task, slot0_handle())),
            NotificationWait::Blocked
        );
    }
    waiters[3] = child;
    assert_eq!(
        ipc_ok(authority.wait_notification(child, child_handle)),
        NotificationWait::Blocked
    );
    let overflow_task = create_task(
        &mut authority,
        TaskId(0),
        Some((
            notification,
            Rights::READ.union(Rights::SIGNAL).union(Rights::MANAGE),
        )),
    );
    assert_eq!(
        ipc_err(authority.wait_notification(overflow_task, slot0_handle())),
        IpcError::WaitersFull
    );
    // Killing a waiter removes it, freeing capacity and preventing spurious wakeups.
    let _ = ok_outcome(authority.step(Operation::KillTask { task: child }));
    assert_eq!(
        ipc_ok(authority.signal_notification(TaskId(0), notification)),
        NotificationSignal::Woke { task: waiters[0] }
    );

    // Rights and object-kind negatives.
    let memory = issue_root(&mut authority, TaskId(0), ObjectKind::Memory, Rights::ALL);
    assert_eq!(
        ipc_err(authority.signal_notification(TaskId(0), memory)),
        IpcError::WrongObjectKind
    );
    let read_only_task = create_task(
        &mut authority,
        TaskId(0),
        Some((notification, Rights::READ)),
    );
    assert_eq!(
        ipc_err(authority.signal_notification(read_only_task, slot0_handle())),
        err_ipc(ModelError::MissingRights)
    );
    let signal_only_task = create_task(
        &mut authority,
        TaskId(0),
        Some((notification, Rights::SIGNAL)),
    );
    assert_eq!(
        ipc_err(authority.wait_notification(signal_only_task, slot0_handle())),
        err_ipc(ModelError::MissingRights)
    );
    let _ = memory;
}

#[test]
fn interrupt_delivery_bind_mask_unmask_quarantine_and_cleanup() {
    let mut authority = new_authority();
    let notification = issue_root(
        &mut authority,
        TaskId(0),
        ObjectKind::Notification,
        Rights::ALL,
    );
    ipc_ok(authority.bind_interrupt(0, TaskId(0), notification));
    assert_eq!(
        ipc_err(authority.bind_interrupt(0, TaskId(0), notification)),
        IpcError::IrqAlreadyBound
    );
    assert_eq!(
        ipc_ok(authority.deliver_interrupt(0)),
        InterruptDelivery {
            woke: None,
            pending: 1
        }
    );
    assert_eq!(
        ipc_ok(authority.wait_notification(TaskId(0), notification)),
        NotificationWait::Signaled { remaining: 0 }
    );
    assert_eq!(
        ipc_ok(authority.wait_notification(TaskId(0), notification)),
        NotificationWait::Blocked
    );
    assert_eq!(
        ipc_ok(authority.deliver_interrupt(0)),
        InterruptDelivery {
            woke: Some(TaskId(0)),
            pending: 0
        }
    );
    ipc_ok(authority.mask_interrupt(0, TaskId(0), notification));
    assert_eq!(ipc_err(authority.deliver_interrupt(0)), IpcError::IrqMasked);
    let masked_status = ipc_ok(authority.interrupt_status(0));
    assert_eq!(masked_status.masked_count, 1);
    assert_eq!(masked_status.deliveries, 2);
    assert!(!masked_status.enabled);
    ipc_ok(authority.unmask_interrupt(0, TaskId(0), notification));
    assert_eq!(
        ipc_ok(authority.deliver_interrupt(0)),
        InterruptDelivery {
            woke: None,
            pending: 1
        }
    );
    assert_eq!(
        ipc_err(authority.deliver_interrupt(16)),
        IpcError::IrqOutOfRange
    );
    assert_eq!(
        ipc_err(authority.deliver_interrupt(UNUSED_IRQ)),
        IpcError::IrqUnrouted
    );

    // A child with MANAGE may bind its own route but cannot manipulate root's route.
    let child = create_task(
        &mut authority,
        TaskId(0),
        Some((notification, Rights::MANAGE)),
    );
    let child_handle = slot0_handle();
    assert_eq!(
        ipc_err(authority.unbind_interrupt(0, child, child_handle)),
        IpcError::IrqNotOwner
    );
    ipc_ok(authority.bind_interrupt(3, child, child_handle));
    assert!(ipc_ok(authority.interrupt_status(3)).bound);
    let _ = ok_outcome(authority.step(Operation::KillTask { task: child }));
    assert!(!ipc_ok(authority.interrupt_status(3)).bound);
    assert_eq!(
        ipc_err(authority.deliver_interrupt(3)),
        IpcError::IrqUnrouted
    );

    // MANAGE missing refuses bind.
    let read_only = create_task(
        &mut authority,
        TaskId(0),
        Some((notification, Rights::READ)),
    );
    assert_eq!(
        ipc_err(authority.bind_interrupt(4, read_only, slot0_handle())),
        err_ipc(ModelError::MissingRights)
    );
    // Wrong object kind refuses bind.
    let memory = issue_root(&mut authority, TaskId(0), ObjectKind::Memory, Rights::ALL);
    assert_eq!(
        ipc_err(authority.bind_interrupt(5, TaskId(0), memory)),
        IpcError::WrongObjectKind
    );

    // Revoking the bound grant quarantines the route on next delivery.
    ipc_ok(authority.bind_interrupt(6, TaskId(0), notification));
    let _ = ok_outcome(authority.step(Operation::Revoke {
        task: TaskId(0),
        handle: notification,
    }));
    assert_eq!(
        ipc_err(authority.deliver_interrupt(6)),
        IpcError::IrqRevoked
    );
    assert!(!ipc_ok(authority.interrupt_status(6)).bound);
    assert_eq!(
        ipc_err(authority.deliver_interrupt(0)),
        IpcError::IrqRevoked
    );
    assert!(!ipc_ok(authority.interrupt_status(0)).bound);
}
