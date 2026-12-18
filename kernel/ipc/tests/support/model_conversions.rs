//! Differential verification: the fixed-capacity kernel state machine agrees with the
//! `SPEC` reference model on accepted and refused transitions across published traces.

use auxos_authority_spec as spec;

use auxos_kernel_ipc::{Bounds, Handle, ModelError, Operation, Outcome, Rights};

pub(crate) fn from_bounds(bounds: spec::Bounds) -> Bounds {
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

pub(crate) fn from_operation(op: spec::Operation) -> Operation {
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

pub(crate) fn to_spec_result(
    result: Result<Outcome, ModelError>,
) -> Result<spec::Outcome, spec::ModelError> {
    match result {
        Ok(outcome) => Ok(to_outcome(outcome)),
        Err(error) => Err(to_error(error)),
    }
}
