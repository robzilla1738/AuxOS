//! CAPS differential verification across 10,000 published seeded histories.

#[path = "../../ipc/tests/support/model_conversions.rs"]
mod model_conversions;

use auxos_authority_spec as spec;
use auxos_authority_spec::explore::{PUBLISHED_SEEDED_CONFIG, record_seeded_trace};
use auxos_authority_spec::trace::Fnv1a64;

use auxos_kernel_caps::{CapabilitySpace, TaskId};

use model_conversions::{from_bounds, from_operation, to_spec_result};

#[derive(Default)]
struct CapsStats {
    total_histories: u64,
    total_transitions: u64,
    accepted_transitions: u64,
    rejected_transitions: u64,
    generation_retirements: u64,
    revocations: u64,
    revocations_reclaimed: u64,
    in_flight_revocations_rejected: u64,
    receiver_death_rollbacks: u64,
    cancel_sends: u64,
    sibling_budget_denials: u64,
    stale_generation_denials: u64,
    post_revoke_denials: u64,
    attenuation_escalation_denials: u64,
    accepted_post_revoke_requests: u64,
}

fn handle_was_revoked(space: &CapabilitySpace, op: spec::Operation) -> bool {
    let check = |task: spec::TaskId, handle: spec::Handle| -> bool {
        let task = TaskId(task.0);
        let handle = auxos_kernel_caps::Handle {
            slot: auxos_kernel_caps::SlotIndex(handle.slot.0),
            generation: auxos_kernel_caps::Generation(handle.generation.0),
        };
        space.handle_grant_revoked(task, handle)
    };
    match op {
        spec::Operation::CreateTask {
            parent, bootstrap, ..
        } => bootstrap.map(|b| check(parent, b.source)).unwrap_or(false),
        spec::Operation::Derive { task, source, .. }
        | spec::Operation::Copy { task, source }
        | spec::Operation::Move { task, source } => check(task, source),
        spec::Operation::Send {
            sender,
            endpoint,
            payload,
            ..
        } => check(sender, endpoint) || check(sender, payload),
        spec::Operation::Receive { receiver, endpoint } => check(receiver, endpoint),
        spec::Operation::Admit { task, handle, .. } | spec::Operation::Revoke { task, handle } => {
            check(task, handle)
        }
        _ => false,
    }
}

#[test]
fn caps_seeded_corpus_10000_histories_zero_disagreements_and_zero_post_revoke() {
    let config = PUBLISHED_SEEDED_CONFIG;
    let mut digest = Fnv1a64::new();
    let mut stats = CapsStats::default();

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
        let mut space = match CapabilitySpace::new(from_bounds(trace.bounds), trace.root_budget) {
            Ok(space) => space,
            Err(_) => unreachable!(),
        };
        stats.total_histories += 1;
        digest.update_u64(seed);
        for step in &trace.steps {
            let was_revoked = handle_was_revoked(&space, step.op);
            let retired_before = space.retired_slot_count();
            let result = space.step(from_operation(step.op));
            let retired_after = space.retired_slot_count();
            let spec_result = to_spec_result(result);
            assert_eq!(
                spec_result, step.result,
                "seed {seed} step {} op {:?} disagreement",
                step.index, step.op
            );
            assert_eq!(
                space.epoch().0,
                step.epoch_after.0,
                "seed {seed} step {} epoch disagreement",
                step.index
            );
            digest.update_step(step.op, &spec_result, step.epoch_after);
            stats.total_transitions += 1;
            match spec_result {
                Ok(outcome) => {
                    stats.accepted_transitions += 1;
                    if was_revoked {
                        stats.accepted_post_revoke_requests += 1;
                    }
                    match outcome {
                        spec::Outcome::HandleClosed { retired: true } => {
                            stats.generation_retirements += 1;
                        }
                        spec::Outcome::Revoked { .. } => stats.revocations += 1,
                        spec::Outcome::RevocationsReclaimed {
                            completed_receipts, ..
                        } => {
                            if completed_receipts > 0 {
                                stats.revocations_reclaimed += u64::from(completed_receipts);
                            }
                        }
                        spec::Outcome::TransferRejectedRevoked { .. } => {
                            stats.in_flight_revocations_rejected += 1;
                        }
                        spec::Outcome::TaskKilled {
                            rolled_back_messages,
                            ..
                        } => {
                            stats.receiver_death_rollbacks += u64::from(rolled_back_messages);
                        }
                        spec::Outcome::TransferCancelled { .. } => stats.cancel_sends += 1,
                        _ => {}
                    }
                    if !matches!(outcome, spec::Outcome::HandleClosed { .. }) {
                        assert!(retired_after >= retired_before);
                        stats.generation_retirements += retired_after - retired_before;
                    }
                }
                Err(error) => {
                    stats.rejected_transitions += 1;
                    match error {
                        spec::ModelError::InsufficientBudget => {
                            stats.sibling_budget_denials += 1;
                        }
                        spec::ModelError::StaleGeneration | spec::ModelError::SlotRetired => {
                            stats.stale_generation_denials += 1;
                        }
                        spec::ModelError::GrantRevoked => stats.post_revoke_denials += 1,
                        spec::ModelError::RightsEscalation => {
                            stats.attenuation_escalation_denials += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    assert_eq!(stats.total_histories, 10_000);
    assert_eq!(stats.total_transitions, 640_000);
    assert_eq!(stats.accepted_transitions, 371_672);
    assert_eq!(stats.rejected_transitions, 268_328);
    assert_eq!(stats.generation_retirements, 121);
    assert_eq!(stats.revocations, 21_007);
    assert_eq!(stats.revocations_reclaimed, 13_773);
    assert_eq!(stats.in_flight_revocations_rejected, 205);
    assert_eq!(stats.receiver_death_rollbacks, 1_876);
    assert_eq!(stats.cancel_sends, 13_359);
    assert_eq!(stats.sibling_budget_denials, 13_702);
    assert_eq!(stats.stale_generation_denials, 14_081);
    assert_eq!(stats.post_revoke_denials, 69_353);
    assert_eq!(stats.attenuation_escalation_denials, 1_811);
    assert_eq!(stats.accepted_post_revoke_requests, 0);
    assert_eq!(digest.finish_hex(), "469e542c9397061a");
}

fn compare_model_step(
    model: &mut spec::AuthorityModel,
    space: &mut CapabilitySpace,
    op: spec::Operation,
) -> Result<spec::Outcome, spec::ModelError> {
    let expected = model.step(op);
    let actual = to_spec_result(space.step(from_operation(op)));
    assert_eq!(actual, expected, "disagreement on {op:?}");
    assert_eq!(space.epoch().0, model.epoch.0);
    expected
}

#[test]
fn explicit_capability_lifecycle_matches_published_model() {
    let bounds = spec::Bounds {
        max_tasks: 2,
        max_slots_per_task: 5,
        max_objects: 2,
        max_grants: 10,
        max_delegation_depth: 2,
        max_endpoint_queue: 1,
        max_generation: 2,
    };
    let mut model = match spec::AuthorityModel::new(bounds, 4) {
        Ok(model) => model,
        Err(_) => unreachable!(),
    };
    let mut space = match CapabilitySpace::new(from_bounds(bounds), 4) {
        Ok(space) => space,
        Err(_) => unreachable!(),
    };
    let root = match compare_model_step(
        &mut model,
        &mut space,
        spec::Operation::IssueRoot {
            target_task: spec::TaskId(0),
            kind: spec::ObjectKind::Memory,
            rights: spec::Rights::ALL,
        },
    ) {
        Ok(spec::Outcome::RootIssued { handle, .. }) => handle,
        _ => unreachable!(),
    };
    let child = match compare_model_step(
        &mut model,
        &mut space,
        spec::Operation::Derive {
            task: spec::TaskId(0),
            source: root,
            new_rights: spec::Rights::READ.union(spec::Rights::TRANSFER),
        },
    ) {
        Ok(spec::Outcome::Derived { handle, .. }) => handle,
        _ => unreachable!(),
    };
    assert!(
        compare_model_step(
            &mut model,
            &mut space,
            spec::Operation::Revoke {
                task: spec::TaskId(0),
                handle: root,
            },
        )
        .is_ok()
    );
    assert_eq!(space.pending_revocations(), 1);
    assert!(compare_model_step(&mut model, &mut space, spec::Operation::ReclaimRevoked).is_ok());
    assert_eq!(space.pending_revocations(), 0);
    assert_eq!(
        to_spec_result(space.admit(
            TaskId(0),
            auxos_kernel_caps::Handle {
                slot: auxos_kernel_caps::SlotIndex(child.slot.0),
                generation: auxos_kernel_caps::Generation(child.generation.0),
            },
            auxos_kernel_caps::Rights::READ,
            0,
        )),
        Err(spec::ModelError::StaleGeneration)
    );
}
