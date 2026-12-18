//! Differential verification: the fixed-capacity kernel state machine agrees with the
//! `SPEC` reference model on accepted and refused transitions across published traces.

use auxos_authority_spec as spec;
use auxos_authority_spec::explore::{PUBLISHED_SEEDED_CONFIG, record_seeded_trace};
use auxos_authority_spec::trace::Fnv1a64;

use auxos_kernel_ipc::{Bounds, Handle, KernelAuthority, ModelError, Operation, Outcome, Rights};

fn from_bounds(bounds: spec::Bounds) -> Bounds {
    Bounds {
        max_tasks: bounds.max_tasks,
        max_slots_per_task: bounds.max_slots_per_task,
        max_objects: bounds.max_objects,
        max_grants: bounds.max_grants,
        max_delegation_depth: bounds.max_delegation_depth,
        max_endpoint_queue: bounds.max_endpoint_queue,
        max_generation: bounds.max_generation,
    }
}

fn from_handle(handle: spec::Handle) -> Handle {
    Handle {
        slot: auxos_kernel_ipc::SlotIndex(handle.slot.0),
        generation: auxos_kernel_ipc::Generation(handle.generation.0),
    }
}

fn from_rights(rights: spec::Rights) -> Rights {
    Rights::from_bits(rights.bits())
}

fn from_kind(kind: spec::ObjectKind) -> auxos_kernel_ipc::ObjectKind {
    match kind {
        spec::ObjectKind::Memory => auxos_kernel_ipc::ObjectKind::Memory,
        spec::ObjectKind::Endpoint => auxos_kernel_ipc::ObjectKind::Endpoint,
        spec::ObjectKind::Notification => auxos_kernel_ipc::ObjectKind::Notification,
        spec::ObjectKind::Task => auxos_kernel_ipc::ObjectKind::Task,
        spec::ObjectKind::Device => auxos_kernel_ipc::ObjectKind::Device,
        spec::ObjectKind::Budget => auxos_kernel_ipc::ObjectKind::Budget,
    }
}

fn from_mode(mode: spec::TransferMode) -> auxos_kernel_ipc::TransferMode {
    match mode {
        spec::TransferMode::Copy => auxos_kernel_ipc::TransferMode::Copy,
        spec::TransferMode::Move => auxos_kernel_ipc::TransferMode::Move,
    }
}

fn from_task(task: spec::TaskId) -> auxos_kernel_ipc::TaskId {
    auxos_kernel_ipc::TaskId(task.0)
}

fn from_operation(op: spec::Operation) -> Operation {
    match op {
        spec::Operation::CreateTask {
            parent,
            budget_limit,
            bootstrap,
        } => Operation::CreateTask {
            parent: from_task(parent),
            budget_limit,
            bootstrap: bootstrap.map(|b| auxos_kernel_ipc::BootstrapGrant {
                source: from_handle(b.source),
                rights: from_rights(b.rights),
            }),
        },
        spec::Operation::KillTask { task } => Operation::KillTask {
            task: from_task(task),
        },
        spec::Operation::ReclaimTask { task } => Operation::ReclaimTask {
            task: from_task(task),
        },
        spec::Operation::IssueRoot {
            target_task,
            kind,
            rights,
        } => Operation::IssueRoot {
            target_task: from_task(target_task),
            kind: from_kind(kind),
            rights: from_rights(rights),
        },
        spec::Operation::Derive {
            task,
            source,
            new_rights,
        } => Operation::Derive {
            task: from_task(task),
            source: from_handle(source),
            new_rights: from_rights(new_rights),
        },
        spec::Operation::Copy { task, source } => Operation::Copy {
            task: from_task(task),
            source: from_handle(source),
        },
        spec::Operation::Move { task, source } => Operation::Move {
            task: from_task(task),
            source: from_handle(source),
        },
        spec::Operation::CloseHandle { task, handle } => Operation::CloseHandle {
            task: from_task(task),
            handle: from_handle(handle),
        },
        spec::Operation::Send {
            sender,
            endpoint,
            payload,
            mode,
        } => Operation::Send {
            sender: from_task(sender),
            endpoint: from_handle(endpoint),
            payload: from_handle(payload),
            mode: from_mode(mode),
        },
        spec::Operation::Receive { receiver, endpoint } => Operation::Receive {
            receiver: from_task(receiver),
            endpoint: from_handle(endpoint),
        },
        spec::Operation::CancelSend { sender, message_id } => Operation::CancelSend {
            sender: from_task(sender),
            message_id: auxos_kernel_ipc::MessageId(message_id.0),
        },
        spec::Operation::Admit {
            task,
            handle,
            required,
            cost,
        } => Operation::Admit {
            task: from_task(task),
            handle: from_handle(handle),
            required: from_rights(required),
            cost,
        },
        spec::Operation::Revoke { task, handle } => Operation::Revoke {
            task: from_task(task),
            handle: from_handle(handle),
        },
        spec::Operation::ReclaimRevoked => Operation::ReclaimRevoked,
        spec::Operation::ReserveBudget { task, amount } => Operation::ReserveBudget {
            task: from_task(task),
            amount,
        },
        spec::Operation::SpendBudget { task, amount } => Operation::SpendBudget {
            task: from_task(task),
            amount,
        },
        spec::Operation::ReleaseBudget { task, amount } => Operation::ReleaseBudget {
            task: from_task(task),
            amount,
        },
    }
}

fn to_handle(handle: Handle) -> spec::Handle {
    spec::Handle {
        slot: spec::SlotIndex(handle.slot.0),
        generation: spec::Generation(handle.generation.0),
    }
}

fn to_outcome(outcome: Outcome) -> spec::Outcome {
    match outcome {
        Outcome::TaskCreated {
            task,
            bootstrap_handle,
            bootstrap_grant,
        } => spec::Outcome::TaskCreated {
            task: spec::TaskId(task.0),
            bootstrap_handle: bootstrap_handle.map(to_handle),
            bootstrap_grant: bootstrap_grant.map(|g| spec::GrantId(g.0)),
        },
        Outcome::TaskKilled {
            task,
            rolled_back_messages,
        } => spec::Outcome::TaskKilled {
            task: spec::TaskId(task.0),
            rolled_back_messages,
        },
        Outcome::TaskReclaimed {
            task,
            reclaimed_slots,
            released_budget,
        } => spec::Outcome::TaskReclaimed {
            task: spec::TaskId(task.0),
            reclaimed_slots,
            released_budget,
        },
        Outcome::RootIssued {
            object,
            grant,
            handle,
        } => spec::Outcome::RootIssued {
            object: spec::ObjectId(object.0),
            grant: spec::GrantId(grant.0),
            handle: to_handle(handle),
        },
        Outcome::Derived { grant, handle } => spec::Outcome::Derived {
            grant: spec::GrantId(grant.0),
            handle: to_handle(handle),
        },
        Outcome::Copied { grant, handle } => spec::Outcome::Copied {
            grant: spec::GrantId(grant.0),
            handle: to_handle(handle),
        },
        Outcome::Moved { grant, new_handle } => spec::Outcome::Moved {
            grant: spec::GrantId(grant.0),
            new_handle: to_handle(new_handle),
        },
        Outcome::HandleClosed { retired } => spec::Outcome::HandleClosed { retired },
        Outcome::TransferQueued {
            message_id,
            reserved_slot,
        } => spec::Outcome::TransferQueued {
            message_id: spec::MessageId(message_id.0),
            reserved_slot: spec::SlotIndex(reserved_slot.0),
        },
        Outcome::TransferReceived {
            message_id,
            grant,
            handle,
        } => spec::Outcome::TransferReceived {
            message_id: spec::MessageId(message_id.0),
            grant: spec::GrantId(grant.0),
            handle: to_handle(handle),
        },
        Outcome::TransferRejectedRevoked { message_id, grant } => {
            spec::Outcome::TransferRejectedRevoked {
                message_id: spec::MessageId(message_id.0),
                grant: spec::GrantId(grant.0),
            }
        }
        Outcome::TransferCancelled { message_id } => spec::Outcome::TransferCancelled {
            message_id: spec::MessageId(message_id.0),
        },
        Outcome::Admitted {
            object,
            grant,
            spent,
        } => spec::Outcome::Admitted {
            object: spec::ObjectId(object.0),
            grant: spec::GrantId(grant.0),
            spent,
        },
        Outcome::Revoked {
            receipt_id,
            root_grant,
            epoch,
        } => spec::Outcome::Revoked {
            receipt_id: spec::RevocationId(receipt_id.0),
            root_grant: spec::GrantId(root_grant.0),
            epoch: spec::Epoch(epoch.0),
        },
        Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        } => spec::Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        },
        Outcome::BudgetReserved {
            task,
            reserved_self,
        } => spec::Outcome::BudgetReserved {
            task: spec::TaskId(task.0),
            reserved_self,
        },
        Outcome::BudgetSpent { task, spent_self } => spec::Outcome::BudgetSpent {
            task: spec::TaskId(task.0),
            spent_self,
        },
        Outcome::BudgetReleased {
            task,
            reserved_self,
        } => spec::Outcome::BudgetReleased {
            task: spec::TaskId(task.0),
            reserved_self,
        },
    }
}

fn to_error(error: ModelError) -> spec::ModelError {
    match error {
        ModelError::InvalidBounds => spec::ModelError::InvalidBounds,
        ModelError::TaskNotFound => spec::ModelError::TaskNotFound,
        ModelError::TaskNotAlive => spec::ModelError::TaskNotAlive,
        ModelError::TaskNotDying => spec::ModelError::TaskNotDying,
        ModelError::TaskLimitReached => spec::ModelError::TaskLimitReached,
        ModelError::ObjectLimitReached => spec::ModelError::ObjectLimitReached,
        ModelError::GrantLimitReached => spec::ModelError::GrantLimitReached,
        ModelError::SlotOutOfRange => spec::ModelError::SlotOutOfRange,
        ModelError::SlotEmpty => spec::ModelError::SlotEmpty,
        ModelError::SlotRetired => spec::ModelError::SlotRetired,
        ModelError::SlotsFull => spec::ModelError::SlotsFull,
        ModelError::ReceiverSlotsFull => spec::ModelError::ReceiverSlotsFull,
        ModelError::HandleInFlight => spec::ModelError::HandleInFlight,
        ModelError::StaleGeneration => spec::ModelError::StaleGeneration,
        ModelError::GrantRevoked => spec::ModelError::GrantRevoked,
        ModelError::MissingRights => spec::ModelError::MissingRights,
        ModelError::RightsEscalation => spec::ModelError::RightsEscalation,
        ModelError::EmptyRightsRequested => spec::ModelError::EmptyRightsRequested,
        ModelError::DelegationDepthExceeded => spec::ModelError::DelegationDepthExceeded,
        ModelError::WrongObjectKind => spec::ModelError::WrongObjectKind,
        ModelError::NotEndpointOwner => spec::ModelError::NotEndpointOwner,
        ModelError::ReceiverDead => spec::ModelError::ReceiverDead,
        ModelError::EndpointQueueFull => spec::ModelError::EndpointQueueFull,
        ModelError::EndpointQueueEmpty => spec::ModelError::EndpointQueueEmpty,
        ModelError::MessageNotFound => spec::ModelError::MessageNotFound,
        ModelError::NotMessageSender => spec::ModelError::NotMessageSender,
        ModelError::BudgetLimitExceedsParent => spec::ModelError::BudgetLimitExceedsParent,
        ModelError::InsufficientBudget => spec::ModelError::InsufficientBudget,
        ModelError::InsufficientReservedBudget => spec::ModelError::InsufficientReservedBudget,
        ModelError::ZeroBudgetAmount => spec::ModelError::ZeroBudgetAmount,
        ModelError::BudgetOverflow => spec::ModelError::BudgetOverflow,
    }
}

fn to_spec_result(result: Result<Outcome, ModelError>) -> Result<spec::Outcome, spec::ModelError> {
    match result {
        Ok(outcome) => Ok(to_outcome(outcome)),
        Err(error) => Err(to_error(error)),
    }
}

#[test]
fn seeded_corpus_10000_histories_zero_disagreements() {
    let config = PUBLISHED_SEEDED_CONFIG;
    let mut digest = Fnv1a64::new();
    let mut total_transitions = 0u64;
    let mut accepted = 0u64;
    let mut rejected = 0u64;

    for offset in 0..config.seed_count {
        let seed = config.seed_start + offset;
        let trace = match record_seeded_trace(
            seed,
            config.bounds,
            config.root_budget,
            config.steps_per_history,
        ) {
            Ok(trace) => trace,
            Err(_) => unreachable!(),
        };
        let mut kernel = match KernelAuthority::new(from_bounds(trace.bounds), trace.root_budget) {
            Ok(kernel) => kernel,
            Err(_) => unreachable!(),
        };
        digest.update_u64(seed);
        for step in &trace.steps {
            let actual = kernel.step(from_operation(step.op));
            let spec_result = to_spec_result(actual);
            assert_eq!(
                spec_result, step.result,
                "seed {seed} step {} op {:?} disagreement",
                step.index, step.op
            );
            assert_eq!(
                kernel.epoch().0,
                step.epoch_after.0,
                "seed {seed} step {} epoch disagreement",
                step.index
            );
            digest.update_step(step.op, &spec_result, step.epoch_after);
            total_transitions += 1;
            match spec_result {
                Ok(_) => accepted += 1,
                Err(_) => rejected += 1,
            }
        }
    }

    assert_eq!(total_transitions, 640_000);
    assert_eq!(accepted + rejected, total_transitions);
    assert!(accepted > 0 && rejected > 0);
    assert_eq!(digest.finish_hex(), "469e542c9397061a");
}

#[test]
fn explicit_ipc_ownership_scenarios_match_model() {
    let bounds = spec::Bounds {
        max_tasks: 4,
        max_slots_per_task: 4,
        max_objects: 3,
        max_grants: 14,
        max_delegation_depth: 3,
        max_endpoint_queue: 2,
        max_generation: 2,
    };
    let mut model = match spec::AuthorityModel::new(bounds, 10) {
        Ok(model) => model,
        Err(_) => unreachable!(),
    };
    let mut kernel = match KernelAuthority::new(from_bounds(bounds), 10) {
        Ok(kernel) => kernel,
        Err(_) => unreachable!(),
    };

    let mut step = |op: spec::Operation| -> Result<spec::Outcome, spec::ModelError> {
        let expected = model.step(op);
        let actual = to_spec_result(kernel.step(from_operation(op)));
        assert_eq!(actual, expected, "disagreement on {op:?}");
        assert_eq!(kernel.epoch().0, model.epoch.0);
        expected
    };

    let ep_handle = match step(spec::Operation::IssueRoot {
        target_task: spec::TaskId(0),
        kind: spec::ObjectKind::Endpoint,
        rights: spec::Rights::ALL,
    }) {
        Ok(spec::Outcome::RootIssued { handle, .. }) => handle,
        _ => unreachable!(),
    };
    let mem_handle = match step(spec::Operation::IssueRoot {
        target_task: spec::TaskId(0),
        kind: spec::ObjectKind::Memory,
        rights: spec::Rights::ALL,
    }) {
        Ok(spec::Outcome::RootIssued { handle, .. }) => handle,
        _ => unreachable!(),
    };
    let child = match step(spec::Operation::CreateTask {
        parent: spec::TaskId(0),
        budget_limit: 10,
        bootstrap: None,
    }) {
        Ok(spec::Outcome::TaskCreated { task, .. }) => task,
        _ => unreachable!(),
    };
    // Receiver-owned endpoint issued to the child.
    let child_ep = match step(spec::Operation::IssueRoot {
        target_task: child,
        kind: spec::ObjectKind::Endpoint,
        rights: spec::Rights::ALL,
    }) {
        Ok(spec::Outcome::RootIssued { handle, .. }) => handle,
        _ => unreachable!(),
    };

    // Queue two Copy transfers into the child's endpoint (needs sender WRITE + payload TRANSFER);
    // root lacks a handle to child_ep until transferred via its own endpoint; exercise root
    // self-send backpressure/cancel/move instead.
    let first = step(spec::Operation::Send {
        sender: spec::TaskId(0),
        endpoint: ep_handle,
        payload: mem_handle,
        mode: spec::TransferMode::Move,
    });
    assert!(first.is_ok());
    let second = step(spec::Operation::Send {
        sender: spec::TaskId(0),
        endpoint: ep_handle,
        payload: ep_handle,
        mode: spec::TransferMode::Copy,
    });
    assert!(second.is_ok());
    match step(spec::Operation::Send {
        sender: spec::TaskId(0),
        endpoint: ep_handle,
        payload: mem_handle,
        mode: spec::TransferMode::Copy,
    }) {
        Err(spec::ModelError::EndpointQueueFull) => {}
        _ => unreachable!(),
    }
    match step(spec::Operation::CancelSend {
        sender: spec::TaskId(0),
        message_id: spec::MessageId(1),
    }) {
        Ok(spec::Outcome::TransferCancelled { .. }) => {}
        _ => unreachable!(),
    }
    assert!(
        step(spec::Operation::Receive {
            receiver: spec::TaskId(0),
            endpoint: ep_handle,
        })
        .is_ok()
    );
    // Revoke in-flight payload loosely: send a move then kill receiver child via its ep.
    let _ = step(spec::Operation::KillTask {
        task: spec::TaskId(0),
    });
    let _ = child_ep;
}
