//! Production kernel IPC self-test using the shared `auxos-kernel-ipc` state machine.

use auxos_kernel_ipc::{
    Bounds, Handle, InterruptDelivery, IpcError, KernelAuthority, ModelError, NotificationSignal,
    NotificationWait, ObjectKind, Operation, Outcome, Rights, SlotIndex, TaskId, TransferMode,
};

fn model_ok(result: Result<Outcome, ModelError>) -> Result<Outcome, &'static str> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(_) => Err("ipc_model_error"),
    }
}

fn ipc_ok<T>(result: Result<T, IpcError>) -> Result<T, &'static str> {
    match result {
        Ok(value) => Ok(value),
        Err(_) => Err("ipc_extension_error"),
    }
}

fn issue_root(
    authority: &mut KernelAuthority,
    task: TaskId,
    kind: ObjectKind,
    rights: Rights,
) -> Result<Handle, &'static str> {
    match model_ok(authority.step(Operation::IssueRoot {
        target_task: task,
        kind,
        rights,
    }))? {
        Outcome::RootIssued { handle, .. } => Ok(handle),
        _ => Err("ipc_issue_root"),
    }
}

fn selftest_channel_and_extensions() -> Result<(), &'static str> {
    let bounds = Bounds {
        max_tasks: 3,
        max_slots_per_task: 4,
        max_objects: 3,
        max_grants: 12,
        max_delegation_depth: 2,
        max_endpoint_queue: 1,
        max_generation: 2,
    };
    let mut ipc = KernelAuthority::new(bounds, 4).map_err(|_| "ipc_init")?;
    let endpoint = issue_root(&mut ipc, TaskId(0), ObjectKind::Endpoint, Rights::ALL)?;
    let memory = issue_root(&mut ipc, TaskId(0), ObjectKind::Memory, Rights::ALL)?;
    let notification = issue_root(&mut ipc, TaskId(0), ObjectKind::Notification, Rights::ALL)?;

    let queued = model_ok(ipc.step(Operation::Send {
        sender: TaskId(0),
        endpoint,
        payload: memory,
        mode: TransferMode::Move,
    }))?;
    let message_id = match queued {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => return Err("ipc_send_outcome"),
    };
    if !matches!(
        ipc.step(Operation::Send {
            sender: TaskId(0),
            endpoint,
            payload: endpoint,
            mode: TransferMode::Copy,
        }),
        Err(ModelError::EndpointQueueFull)
    ) {
        return Err("ipc_backpressure");
    }
    let _ = model_ok(ipc.step(Operation::CancelSend {
        sender: TaskId(0),
        message_id,
    }))?;
    match model_ok(ipc.step(Operation::CloseHandle {
        task: TaskId(0),
        handle: memory,
    }))? {
        Outcome::HandleClosed { retired: false } => {}
        _ => return Err("ipc_cancel_ownership"),
    }

    match ipc_ok(ipc.wait_notification(TaskId(0), notification))? {
        NotificationWait::Blocked => {}
        _ => return Err("ipc_wait"),
    }
    match ipc_ok(ipc.signal_notification(TaskId(0), notification))? {
        NotificationSignal::Woke { task: TaskId(0) } => {}
        _ => return Err("ipc_signal"),
    }
    ipc_ok(ipc.bind_interrupt(0, TaskId(0), notification))?;
    match ipc_ok(ipc.deliver_interrupt(0))? {
        InterruptDelivery {
            woke: None,
            pending: 1,
        } => {}
        _ => return Err("ipc_irq_delivery"),
    }
    ipc_ok(ipc.mask_interrupt(0, TaskId(0), notification))?;
    if !matches!(ipc.deliver_interrupt(0), Err(IpcError::IrqMasked)) {
        return Err("ipc_irq_mask");
    }
    ipc_ok(ipc.unmask_interrupt(0, TaskId(0), notification))?;
    ipc_ok(ipc.unbind_interrupt(0, TaskId(0), notification))?;
    Ok(())
}

fn selftest_receiver_death() -> Result<(), &'static str> {
    let bounds = Bounds {
        max_tasks: 3,
        max_slots_per_task: 5,
        max_objects: 3,
        max_grants: 12,
        max_delegation_depth: 2,
        max_endpoint_queue: 1,
        max_generation: 2,
    };
    let mut ipc = KernelAuthority::new(bounds, 4).map_err(|_| "ipc_init")?;
    let ep0 = issue_root(&mut ipc, TaskId(0), ObjectKind::Endpoint, Rights::ALL)?;
    let memory = issue_root(&mut ipc, TaskId(0), ObjectKind::Memory, Rights::ALL)?;
    let bootstrap = auxos_kernel_ipc::BootstrapGrant {
        source: ep0,
        rights: Rights::WRITE.union(Rights::TRANSFER),
    };
    let child = match model_ok(ipc.step(Operation::CreateTask {
        parent: TaskId(0),
        budget_limit: 4,
        bootstrap: Some(bootstrap),
    }))? {
        Outcome::TaskCreated { task, .. } => task,
        _ => return Err("ipc_create_child"),
    };
    let child_endpoint = issue_root(&mut ipc, child, ObjectKind::Endpoint, Rights::ALL)?;
    let child_bootstrap = Handle {
        slot: SlotIndex(0),
        generation: auxos_kernel_ipc::Generation(1),
    };
    let _ = model_ok(ipc.step(Operation::Send {
        sender: child,
        endpoint: child_bootstrap,
        payload: child_endpoint,
        mode: TransferMode::Copy,
    }))?;
    let ep1_for_root = match model_ok(ipc.step(Operation::Receive {
        receiver: TaskId(0),
        endpoint: ep0,
    }))? {
        Outcome::TransferReceived { handle, .. } => handle,
        _ => return Err("ipc_receive_transfer"),
    };
    let _ = model_ok(ipc.step(Operation::Send {
        sender: TaskId(0),
        endpoint: ep1_for_root,
        payload: memory,
        mode: TransferMode::Move,
    }))?;
    match model_ok(ipc.step(Operation::KillTask { task: child }))? {
        Outcome::TaskKilled {
            rolled_back_messages: 1,
            ..
        } => {}
        _ => return Err("ipc_receiver_death_rollback"),
    }
    match model_ok(ipc.step(Operation::CloseHandle {
        task: TaskId(0),
        handle: memory,
    }))? {
        Outcome::HandleClosed { retired: false } => Ok(()),
        _ => Err("ipc_receiver_death_ownership"),
    }
}

pub(crate) fn selftest() -> Result<(), &'static str> {
    selftest_channel_and_extensions()?;
    selftest_receiver_death()
}
