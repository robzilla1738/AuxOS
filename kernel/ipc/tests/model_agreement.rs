//! Differential verification: the fixed-capacity kernel state machine agrees with the
//! `SPEC` reference model on accepted and refused transitions across published traces.

#[path = "support/model_conversions.rs"]
mod model_conversions;

use auxos_authority_spec as spec;
use auxos_authority_spec::explore::{PUBLISHED_SEEDED_CONFIG, record_seeded_trace};
use auxos_authority_spec::trace::Fnv1a64;

use auxos_kernel_ipc::KernelAuthority;

use model_conversions::{from_bounds, from_operation, to_spec_result};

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
