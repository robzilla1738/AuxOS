#![allow(clippy::expect_used)]

//! Differential checks that the SMP script's expected decisions agree with both the `SPEC`
//! executable authority model and the zero-allocation kernel authority implementation.

use auxos_authority_spec::{
    AuthorityModel as SpecModel, BootstrapGrant as SpecBootstrap, Bounds as SpecBounds,
    Generation as SpecGen, Handle as SpecHandle, ModelError as SpecError, ObjectKind as SpecKind,
    Operation as SpecOp, Outcome as SpecOutcome, Rights as SpecRights, SlotIndex as SpecSlot,
    TaskId as SpecTask, TransferMode as SpecMode,
};
use auxos_kernel_ipc::{
    BootstrapGrant as KernelBootstrap, Bounds as KernelBounds, Generation as KernelGen,
    Handle as KernelHandle, KernelAuthority, ModelError as KernelError, ObjectKind as KernelKind,
    Operation as KernelOp, Outcome as KernelOutcome, Rights as KernelRights,
    SlotIndex as KernelSlot, TaskId as KernelTask, TransferMode as KernelMode,
};
use auxos_kernel_smp::{ExpectedDecision, SCRIPT, ScriptHandle, ScriptKind, ScriptMode, ScriptOp};

const BOUNDS_SPEC: SpecBounds = SpecBounds {
    max_tasks: 4,
    max_slots_per_task: 8,
    max_objects: 6,
    max_grants: 20,
    max_delegation_depth: 2,
    max_endpoint_queue: 2,
    max_generation: 4,
};

const BOUNDS_KERNEL: KernelBounds = KernelBounds {
    max_tasks: 4,
    max_slots_per_task: 8,
    max_objects: 6,
    max_grants: 20,
    max_delegation_depth: 2,
    max_endpoint_queue: 2,
    max_generation: 4,
};

fn spec_handle(handle: ScriptHandle) -> SpecHandle {
    SpecHandle {
        slot: SpecSlot(handle.slot),
        generation: SpecGen(handle.generation),
    }
}

fn kernel_handle(handle: ScriptHandle) -> KernelHandle {
    KernelHandle {
        slot: KernelSlot(handle.slot),
        generation: KernelGen(handle.generation),
    }
}

fn spec_op(op: ScriptOp) -> SpecOp {
    match op {
        ScriptOp::IssueRoot { task, kind, rights } => SpecOp::IssueRoot {
            target_task: SpecTask(task),
            kind: match kind {
                ScriptKind::Memory => SpecKind::Memory,
                ScriptKind::Endpoint => SpecKind::Endpoint,
            },
            rights: SpecRights::from_bits(rights),
        },
        ScriptOp::CreateTask {
            parent,
            budget_limit,
            bootstrap_source,
            bootstrap_rights,
        } => SpecOp::CreateTask {
            parent: SpecTask(parent),
            budget_limit,
            bootstrap: bootstrap_source.map(|source| SpecBootstrap {
                source: spec_handle(source),
                rights: SpecRights::from_bits(bootstrap_rights),
            }),
        },
        ScriptOp::Derive {
            task,
            source,
            rights,
        } => SpecOp::Derive {
            task: SpecTask(task),
            source: spec_handle(source),
            new_rights: SpecRights::from_bits(rights),
        },
        ScriptOp::Send {
            sender,
            endpoint,
            payload,
            mode,
        } => SpecOp::Send {
            sender: SpecTask(sender),
            endpoint: spec_handle(endpoint),
            payload: spec_handle(payload),
            mode: match mode {
                ScriptMode::Copy => SpecMode::Copy,
                ScriptMode::Move => SpecMode::Move,
            },
        },
        ScriptOp::Revoke { task, handle } => SpecOp::Revoke {
            task: SpecTask(task),
            handle: spec_handle(handle),
        },
        ScriptOp::Receive { receiver, endpoint } => SpecOp::Receive {
            receiver: SpecTask(receiver),
            endpoint: spec_handle(endpoint),
        },
        ScriptOp::Admit {
            task,
            handle,
            rights,
            cost,
        } => SpecOp::Admit {
            task: SpecTask(task),
            handle: spec_handle(handle),
            required: SpecRights::from_bits(rights),
            cost,
        },
        ScriptOp::ReclaimRevoked => SpecOp::ReclaimRevoked,
        ScriptOp::KillTask { task } => SpecOp::KillTask {
            task: SpecTask(task),
        },
        ScriptOp::ReclaimTask { task } => SpecOp::ReclaimTask {
            task: SpecTask(task),
        },
    }
}

fn kernel_op(op: ScriptOp) -> KernelOp {
    match op {
        ScriptOp::IssueRoot { task, kind, rights } => KernelOp::IssueRoot {
            target_task: KernelTask(task),
            kind: match kind {
                ScriptKind::Memory => KernelKind::Memory,
                ScriptKind::Endpoint => KernelKind::Endpoint,
            },
            rights: KernelRights::from_bits(rights),
        },
        ScriptOp::CreateTask {
            parent,
            budget_limit,
            bootstrap_source,
            bootstrap_rights,
        } => KernelOp::CreateTask {
            parent: KernelTask(parent),
            budget_limit,
            bootstrap: bootstrap_source.map(|source| KernelBootstrap {
                source: kernel_handle(source),
                rights: KernelRights::from_bits(bootstrap_rights),
            }),
        },
        ScriptOp::Derive {
            task,
            source,
            rights,
        } => KernelOp::Derive {
            task: KernelTask(task),
            source: kernel_handle(source),
            new_rights: KernelRights::from_bits(rights),
        },
        ScriptOp::Send {
            sender,
            endpoint,
            payload,
            mode,
        } => KernelOp::Send {
            sender: KernelTask(sender),
            endpoint: kernel_handle(endpoint),
            payload: kernel_handle(payload),
            mode: match mode {
                ScriptMode::Copy => KernelMode::Copy,
                ScriptMode::Move => KernelMode::Move,
            },
        },
        ScriptOp::Revoke { task, handle } => KernelOp::Revoke {
            task: KernelTask(task),
            handle: kernel_handle(handle),
        },
        ScriptOp::Receive { receiver, endpoint } => KernelOp::Receive {
            receiver: KernelTask(receiver),
            endpoint: kernel_handle(endpoint),
        },
        ScriptOp::Admit {
            task,
            handle,
            rights,
            cost,
        } => KernelOp::Admit {
            task: KernelTask(task),
            handle: kernel_handle(handle),
            required: KernelRights::from_bits(rights),
            cost,
        },
        ScriptOp::ReclaimRevoked => KernelOp::ReclaimRevoked,
        ScriptOp::KillTask { task } => KernelOp::KillTask {
            task: KernelTask(task),
        },
        ScriptOp::ReclaimTask { task } => KernelOp::ReclaimTask {
            task: KernelTask(task),
        },
    }
}

fn spec_outcome_tag(outcome: SpecOutcome) -> &'static str {
    match outcome {
        SpecOutcome::TaskCreated { .. } => "TaskCreated",
        SpecOutcome::TaskKilled { .. } => "TaskKilled",
        SpecOutcome::TaskReclaimed { .. } => "TaskReclaimed",
        SpecOutcome::RootIssued { .. } => "RootIssued",
        SpecOutcome::Derived { .. } => "Derived",
        SpecOutcome::Copied { .. } => "Copied",
        SpecOutcome::Moved { .. } => "Moved",
        SpecOutcome::HandleClosed { .. } => "HandleClosed",
        SpecOutcome::TransferQueued { .. } => "TransferQueued",
        SpecOutcome::TransferReceived { .. } => "TransferReceived",
        SpecOutcome::TransferRejectedRevoked { .. } => "TransferRejectedRevoked",
        SpecOutcome::TransferCancelled { .. } => "TransferCancelled",
        SpecOutcome::Admitted { .. } => "Admitted",
        SpecOutcome::Revoked { .. } => "Revoked",
        SpecOutcome::RevocationsReclaimed { .. } => "RevocationsReclaimed",
        SpecOutcome::BudgetReserved { .. } => "BudgetReserved",
        SpecOutcome::BudgetSpent { .. } => "BudgetSpent",
        SpecOutcome::BudgetReleased { .. } => "BudgetReleased",
    }
}

fn kernel_outcome_tag(outcome: KernelOutcome) -> &'static str {
    match outcome {
        KernelOutcome::TaskCreated { .. } => "TaskCreated",
        KernelOutcome::TaskKilled { .. } => "TaskKilled",
        KernelOutcome::TaskReclaimed { .. } => "TaskReclaimed",
        KernelOutcome::RootIssued { .. } => "RootIssued",
        KernelOutcome::Derived { .. } => "Derived",
        KernelOutcome::Copied { .. } => "Copied",
        KernelOutcome::Moved { .. } => "Moved",
        KernelOutcome::HandleClosed { .. } => "HandleClosed",
        KernelOutcome::TransferQueued { .. } => "TransferQueued",
        KernelOutcome::TransferReceived { .. } => "TransferReceived",
        KernelOutcome::TransferRejectedRevoked { .. } => "TransferRejectedRevoked",
        KernelOutcome::TransferCancelled { .. } => "TransferCancelled",
        KernelOutcome::Admitted { .. } => "Admitted",
        KernelOutcome::Revoked { .. } => "Revoked",
        KernelOutcome::RevocationsReclaimed { .. } => "RevocationsReclaimed",
        KernelOutcome::BudgetReserved { .. } => "BudgetReserved",
        KernelOutcome::BudgetSpent { .. } => "BudgetSpent",
        KernelOutcome::BudgetReleased { .. } => "BudgetReleased",
    }
}

fn decision_from_spec(result: Result<SpecOutcome, SpecError>) -> ExpectedDecision {
    match result {
        Ok(outcome) => ExpectedDecision::Ok(spec_outcome_tag(outcome)),
        Err(error) => ExpectedDecision::Err(error.as_str()),
    }
}

fn decision_from_kernel(result: Result<KernelOutcome, KernelError>) -> ExpectedDecision {
    match result {
        Ok(outcome) => ExpectedDecision::Ok(kernel_outcome_tag(outcome)),
        Err(error) => ExpectedDecision::Err(error.as_str()),
    }
}

#[test]
fn scripted_decisions_match_spec_and_kernel_models() {
    let mut spec = SpecModel::new(BOUNDS_SPEC, 8).expect("spec model init");
    let mut kernel = KernelAuthority::new(BOUNDS_KERNEL, 8).expect("kernel model init");
    let mut cores_seen = [false; 2];
    for (index, step) in SCRIPT.iter().enumerate() {
        let spec_decision = decision_from_spec(spec.step(spec_op(step.op)));
        let kernel_decision = decision_from_kernel(kernel.step(kernel_op(step.op)));
        assert_eq!(
            spec_decision, step.expected,
            "spec decision mismatch at step {index}"
        );
        assert_eq!(
            kernel_decision, step.expected,
            "kernel decision mismatch at step {index}"
        );
        assert_eq!(spec_decision, kernel_decision, "divergence at step {index}");
        assert!((step.core as usize) < cores_seen.len());
        cores_seen[step.core as usize] = true;
    }
    assert_eq!(cores_seen, [true, true]);
    assert_eq!(spec.epoch.0, kernel.epoch().0);
    assert_eq!(spec.tasks.len(), kernel.task_count());
    assert_eq!(spec.objects.len(), kernel.object_count());
    assert_eq!(spec.grants.len(), kernel.grant_count());
}
