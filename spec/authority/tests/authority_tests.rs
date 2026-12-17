// Integration test suite: unwrap/expect/panic are permitted strictly in test assertions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unused_results
)]

use std::fs;
use std::path::PathBuf;

use auxos_authority_spec::explore::{
    build_ipc_sibling_seed_state, explore_bfs, record_seeded_trace, verify_seeded_corpus,
    COLD_ROOT_EXHAUSTIVE, IPC_SIBLING_EXHAUSTIVE, PUBLISHED_SEEDED_CONFIG,
};
use auxos_authority_spec::trace::{
    negative_fixture_from_json, replay_negative_honest, replay_trace, trace_from_json,
    trace_to_json,
};
use auxos_authority_spec::{
    check_invariants, AuthorityModel, BootstrapGrant, Bounds, Generation, ModelError, ObjectKind,
    Operation, Outcome, Rights, SlotState, TaskId, TaskLifecycle, TransferMode,
};

fn checked_step(model: &mut AuthorityModel, op: Operation) -> Result<Outcome, ModelError> {
    let before = model.clone();
    let res = model.step(op);
    check_invariants(&before, op, &res, model)
        .unwrap_or_else(|v| panic!("invariant {} violated: {}", v.invariant.code(), v.detail));
    res
}

fn default_bounds() -> Bounds {
    Bounds {
        max_tasks: 6,
        max_slots_per_task: 6,
        max_objects: 8,
        max_grants: 32,
        max_delegation_depth: 4,
        max_endpoint_queue: 2,
        max_generation: 3,
    }
}

#[test]
fn i1_monotonic_attenuation_and_depth_bounds() {
    let bounds = Bounds {
        max_delegation_depth: 2,
        ..default_bounds()
    };
    let mut m = AuthorityModel::new(bounds, 10).unwrap();

    let h0 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Memory,
            rights: Rights::READ.union(Rights::DERIVE),
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };

    // Escalation attempt must fail atomically.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Derive {
                task: TaskId(0),
                source: h0,
                new_rights: Rights::READ.union(Rights::WRITE),
            }
        ),
        Err(ModelError::RightsEscalation)
    );

    // Valid attenuation depth 0 -> 1 -> 2.
    let h1 = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: h0,
            new_rights: Rights::READ.union(Rights::DERIVE),
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };

    let h2 = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: h1,
            new_rights: Rights::READ.union(Rights::DERIVE),
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };

    // Depth 2 -> 3 must be rejected (I7).
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Derive {
                task: TaskId(0),
                source: h2,
                new_rights: Rights::READ,
            }
        ),
        Err(ModelError::DelegationDepthExceeded)
    );

    // Handle without DERIVE right cannot derive further.
    let h_ro = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: h0,
            new_rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Derive {
                task: TaskId(0),
                source: h_ro,
                new_rights: Rights::READ,
            }
        ),
        Err(ModelError::MissingRights)
    );
}

#[test]
fn i2_i3_branch_revocation_deferred_reclamation_and_sibling_independence() {
    let mut m = AuthorityModel::new(default_bounds(), 10).unwrap();

    // Root grant G0 on Memory object.
    let root_h = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Memory,
            rights: Rights::ALL,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };

    // Branch A (G1 -> G1_child) and independent sibling Branch B (G2).
    let branch_a = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: root_h,
            new_rights: Rights::READ.union(Rights::DERIVE).union(Rights::REVOKE),
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };
    let branch_a_child = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: branch_a,
            new_rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };
    let branch_b = match checked_step(
        &mut m,
        Operation::Derive {
            task: TaskId(0),
            source: root_h,
            new_rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };

    // Revoke Branch A -> receipt recorded with reclaimed_at = None.
    let (receipt_id, rev_epoch) = match checked_step(
        &mut m,
        Operation::Revoke {
            task: TaskId(0),
            handle: branch_a,
        },
    )
    .unwrap()
    {
        Outcome::Revoked {
            receipt_id, epoch, ..
        } => (receipt_id, epoch),
        _ => unreachable!(),
    };
    assert_eq!(m.revocations[receipt_id.0 as usize].revoked_at, rev_epoch);
    assert_eq!(m.revocations[receipt_id.0 as usize].reclaimed_at, None);

    // BEFORE deferred reclamation runs: BOTH Branch A and its descendant are immediately rejected.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Admit {
                task: TaskId(0),
                handle: branch_a,
                required: Rights::READ,
                cost: 0,
            }
        ),
        Err(ModelError::GrantRevoked)
    );
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Admit {
                task: TaskId(0),
                handle: branch_a_child,
                required: Rights::READ,
                cost: 0,
            }
        ),
        Err(ModelError::GrantRevoked)
    );

    // Sibling Branch B and root_h remain completely valid (I3).
    assert!(checked_step(
        &mut m,
        Operation::Admit {
            task: TaskId(0),
            handle: branch_b,
            required: Rights::READ,
            cost: 0,
        }
    )
    .is_ok());

    // Deferred reclamation runs at a strictly later epoch and frees revoked slots.
    let reclaimed = checked_step(&mut m, Operation::ReclaimRevoked).unwrap();
    assert_eq!(
        reclaimed,
        Outcome::RevocationsReclaimed {
            completed_receipts: 1,
            reclaimed_slots: 2,
            purged_messages: 0,
        }
    );
    let receipt = &m.revocations[receipt_id.0 as usize];
    assert!(receipt.reclaimed_at.unwrap() > receipt.revoked_at);

    // Sibling Branch B still works after reclamation.
    assert!(checked_step(
        &mut m,
        Operation::Admit {
            task: TaskId(0),
            handle: branch_b,
            required: Rights::READ,
            cost: 0,
        }
    )
    .is_ok());
}

#[test]
fn i4_slot_generation_increment_stale_rejection_and_wrap_retirement() {
    let bounds = Bounds {
        max_slots_per_task: 1,
        max_generation: 3,
        ..default_bounds()
    };
    let mut m = AuthorityModel::new(bounds, 10).unwrap();

    // Generation 1 -> close -> Generation 2 -> close -> Generation 3 -> close -> Retired!
    let h1 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Device,
            rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    assert_eq!(h1.generation, Generation(1));
    assert_eq!(
        checked_step(
            &mut m,
            Operation::CloseHandle {
                task: TaskId(0),
                handle: h1
            }
        ),
        Ok(Outcome::HandleClosed { retired: false })
    );

    let h2 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Device,
            rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    assert_eq!(h2.slot, h1.slot);
    assert_eq!(h2.generation, Generation(2));

    // Stale generation-1 handle MUST be rejected on reused slot.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Admit {
                task: TaskId(0),
                handle: h1,
                required: Rights::READ,
                cost: 0,
            }
        ),
        Err(ModelError::StaleGeneration)
    );

    assert_eq!(
        checked_step(
            &mut m,
            Operation::CloseHandle {
                task: TaskId(0),
                handle: h2
            }
        ),
        Ok(Outcome::HandleClosed { retired: false })
    );

    let h3 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Device,
            rights: Rights::READ,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    assert_eq!(h3.generation, Generation(3));

    // Closing at max_generation permanently retires the slot.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::CloseHandle {
                task: TaskId(0),
                handle: h3
            }
        ),
        Ok(Outcome::HandleClosed { retired: true })
    );
    assert_eq!(m.tasks[0].slots[0].state, SlotState::Retired);

    // No further issuance can ever alias the retired slot.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::IssueRoot {
                target_task: TaskId(0),
                kind: ObjectKind::Device,
                rights: Rights::READ,
            }
        ),
        Err(ModelError::SlotsFull)
    );
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Admit {
                task: TaskId(0),
                handle: h3,
                required: Rights::READ,
                cost: 0,
            }
        ),
        Err(ModelError::SlotRetired)
    );
}

#[test]
fn i5_i2_ipc_full_queue_cancel_receiver_death_and_in_flight_revocation() {
    let bounds = Bounds {
        max_endpoint_queue: 1,
        ..default_bounds()
    };
    let mut m = AuthorityModel::new(bounds, 10).unwrap();

    // Task 0 creates endpoint E0 and Memory M0, then spawns Task 1 with send handle to E0.
    let ep0 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Endpoint,
            rights: Rights::ALL,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    let (t1, t1_ep) = match checked_step(
        &mut m,
        Operation::CreateTask {
            parent: TaskId(0),
            budget_limit: 5,
            bootstrap: Some(BootstrapGrant {
                source: ep0,
                rights: Rights::WRITE.union(Rights::TRANSFER),
            }),
        },
    )
    .unwrap()
    {
        Outcome::TaskCreated {
            task,
            bootstrap_handle: Some(h),
            ..
        } => (task, h),
        _ => unreachable!(),
    };

    // Task 1 gets two objects so we can test full queue, cancel, and in-flight revocation.
    let t1_obj_a = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: t1,
            kind: ObjectKind::Notification,
            rights: Rights::ALL,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    let t1_obj_b = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: t1,
            kind: ObjectKind::Memory,
            rights: Rights::ALL,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };

    // 1. Move t1_obj_a into E0 (queue capacity = 1 -> now full).
    let msg1 = match checked_step(
        &mut m,
        Operation::Send {
            sender: t1,
            endpoint: t1_ep,
            payload: t1_obj_a,
            mode: TransferMode::Move,
        },
    )
    .unwrap()
    {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };

    // While in-flight, sender cannot double-use t1_obj_a.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Admit {
                task: t1,
                handle: t1_obj_a,
                required: Rights::SIGNAL,
                cost: 0,
            }
        ),
        Err(ModelError::HandleInFlight)
    );

    // 2. Full queue rejects second Send atomically, leaving t1_obj_b completely usable!
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Send {
                sender: t1,
                endpoint: t1_ep,
                payload: t1_obj_b,
                mode: TransferMode::Move,
            }
        ),
        Err(ModelError::EndpointQueueFull)
    );
    assert!(checked_step(
        &mut m,
        Operation::Admit {
            task: t1,
            handle: t1_obj_b,
            required: Rights::READ,
            cost: 0,
        }
    )
    .is_ok());

    // 3. CancelSend restores sender ownership of t1_obj_a at the exact same handle!
    assert_eq!(
        checked_step(
            &mut m,
            Operation::CancelSend {
                sender: t1,
                message_id: msg1
            }
        ),
        Ok(Outcome::TransferCancelled { message_id: msg1 })
    );
    assert!(checked_step(
        &mut m,
        Operation::Admit {
            task: t1,
            handle: t1_obj_a,
            required: Rights::SIGNAL,
            cost: 0,
        }
    )
    .is_ok());

    // 4. In-flight revocation: derive child from t1_obj_b, Move it into E0, revoke parent t1_obj_b,
    //    and verify Receive rejects delivery cleanly!
    let child_b = match checked_step(
        &mut m,
        Operation::Derive {
            task: t1,
            source: t1_obj_b,
            new_rights: Rights::READ.union(Rights::TRANSFER),
        },
    )
    .unwrap()
    {
        Outcome::Derived { handle, .. } => handle,
        _ => unreachable!(),
    };
    let msg2 = match checked_step(
        &mut m,
        Operation::Send {
            sender: t1,
            endpoint: t1_ep,
            payload: child_b,
            mode: TransferMode::Move,
        },
    )
    .unwrap()
    {
        Outcome::TransferQueued { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    checked_step(
        &mut m,
        Operation::Revoke {
            task: t1,
            handle: t1_obj_b,
        },
    )
    .unwrap();
    match checked_step(
        &mut m,
        Operation::Receive {
            receiver: TaskId(0),
            endpoint: ep0,
        },
    )
    .unwrap()
    {
        Outcome::TransferRejectedRevoked { message_id, .. } => assert_eq!(message_id, msg2),
        other => panic!("expected TransferRejectedRevoked, got {other:?}"),
    }
    checked_step(&mut m, Operation::ReclaimRevoked).unwrap();

    // 5. Receiver death while Move is queued preserves sender ownership!
    let ep1 = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: t1,
            kind: ObjectKind::Endpoint,
            rights: Rights::ALL,
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    // Task 1 sends ep1 handle to Task 0 so Task 0 can send to Task 1.
    checked_step(
        &mut m,
        Operation::Send {
            sender: t1,
            endpoint: t1_ep,
            payload: ep1,
            mode: TransferMode::Copy,
        },
    )
    .unwrap();
    let t0_to_t1 = match checked_step(
        &mut m,
        Operation::Receive {
            receiver: TaskId(0),
            endpoint: ep0,
        },
    )
    .unwrap()
    {
        Outcome::TransferReceived { handle, .. } => handle,
        _ => unreachable!(),
    };
    let t0_secret = match checked_step(
        &mut m,
        Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Memory,
            rights: Rights::READ.union(Rights::TRANSFER),
        },
    )
    .unwrap()
    {
        Outcome::RootIssued { handle, .. } => handle,
        _ => unreachable!(),
    };
    checked_step(
        &mut m,
        Operation::Send {
            sender: TaskId(0),
            endpoint: t0_to_t1,
            payload: t0_secret,
            mode: TransferMode::Move,
        },
    )
    .unwrap();

    // Receiver t1 dies while t0_secret is in flight -> rolled back to Task 0!
    assert_eq!(
        checked_step(&mut m, Operation::KillTask { task: t1 }),
        Ok(Outcome::TaskKilled {
            task: t1,
            rolled_back_messages: 1
        })
    );
    // Task 0 retains exact ownership of t0_secret!
    assert!(checked_step(
        &mut m,
        Operation::Admit {
            task: TaskId(0),
            handle: t0_secret,
            required: Rights::READ,
            cost: 0,
        }
    )
    .is_ok());
    // Subsequent Send to dead receiver is rejected atomically.
    assert_eq!(
        checked_step(
            &mut m,
            Operation::Send {
                sender: TaskId(0),
                endpoint: t0_to_t1,
                payload: t0_secret,
                mode: TransferMode::Move,
            }
        ),
        Err(ModelError::ReceiverDead)
    );
    // ReclaimTask completes cleanup for t1 (I8).
    checked_step(&mut m, Operation::ReclaimTask { task: t1 }).unwrap();
    assert!(matches!(
        m.tasks[t1.0 as usize].lifecycle,
        TaskLifecycle::Dead { .. }
    ));
}

#[test]
fn i6_i8_hierarchical_sibling_budget_atomicity_and_death_reclamation() {
    let mut m = AuthorityModel::new(default_bounds(), 10).unwrap();

    let s1 = match checked_step(
        &mut m,
        Operation::CreateTask {
            parent: TaskId(0),
            budget_limit: 10,
            bootstrap: None,
        },
    )
    .unwrap()
    {
        Outcome::TaskCreated { task, .. } => task,
        _ => unreachable!(),
    };
    let s2 = match checked_step(
        &mut m,
        Operation::CreateTask {
            parent: TaskId(0),
            budget_limit: 10,
            bootstrap: None,
        },
    )
    .unwrap()
    {
        Outcome::TaskCreated { task, .. } => task,
        _ => unreachable!(),
    };

    // Sibling 1 reserves 6 of parent's 10 units.
    checked_step(
        &mut m,
        Operation::ReserveBudget {
            task: s1,
            amount: 6,
        },
    )
    .unwrap();
    // Sibling 2 attempting 5 fails atomically (parent only has 4 left).
    assert_eq!(
        checked_step(
            &mut m,
            Operation::ReserveBudget {
                task: s2,
                amount: 5,
            }
        ),
        Err(ModelError::InsufficientBudget)
    );
    // Sibling 2 reserves remaining 4 units.
    checked_step(
        &mut m,
        Operation::ReserveBudget {
            task: s2,
            amount: 4,
        },
    )
    .unwrap();
    assert_eq!(m.tasks[0].budget.available(), 0);

    // Sibling 1 spends 3, leaves 3 reserved, then dies and is reclaimed.
    checked_step(
        &mut m,
        Operation::SpendBudget {
            task: s1,
            amount: 3,
        },
    )
    .unwrap();
    checked_step(&mut m, Operation::KillTask { task: s1 }).unwrap();
    assert_eq!(
        checked_step(&mut m, Operation::ReclaimTask { task: s1 }),
        Ok(Outcome::TaskReclaimed {
            task: s1,
            reclaimed_slots: 0,
            released_budget: 3,
        })
    );
    // Unspent 3 units returned to parent pool; spent 3 units remain accounted.
    assert_eq!(m.tasks[0].budget.spent_subtree, 3);
    assert_eq!(m.tasks[0].budget.reserved_subtree, 4);
    assert_eq!(m.tasks[0].budget.available(), 3);

    // Sibling 2 can now reserve the freed 3 units, release 2, and spend 5.
    checked_step(
        &mut m,
        Operation::ReserveBudget {
            task: s2,
            amount: 3,
        },
    )
    .unwrap();
    checked_step(
        &mut m,
        Operation::ReleaseBudget {
            task: s2,
            amount: 2,
        },
    )
    .unwrap();
    checked_step(
        &mut m,
        Operation::SpendBudget {
            task: s2,
            amount: 5,
        },
    )
    .unwrap();
    assert_eq!(m.tasks[0].budget.spent_subtree, 8);
    assert_eq!(m.tasks[0].budget.reserved_subtree, 0);
}

#[test]
fn bounded_exhaustive_bfs_exploration_zero_violations() {
    let cold_init = AuthorityModel::new(
        COLD_ROOT_EXHAUSTIVE.bounds,
        COLD_ROOT_EXHAUSTIVE.root_budget,
    )
    .unwrap();
    let cold = explore_bfs("cold_root", cold_init, COLD_ROOT_EXHAUSTIVE);
    assert_eq!(cold.violation, None);
    assert!(cold.states_explored >= 100);
    assert!(cold.transitions_checked >= 1_000);

    let (ipc_init, _) = build_ipc_sibling_seed_state(
        IPC_SIBLING_EXHAUSTIVE.bounds,
        IPC_SIBLING_EXHAUSTIVE.root_budget,
    )
    .unwrap();
    let ipc = explore_bfs("ipc_sibling", ipc_init, IPC_SIBLING_EXHAUSTIVE);
    assert_eq!(ipc.violation, None);
    assert!(ipc.states_explored >= 100);
    assert!(ipc.transitions_checked >= 1_000);
}

#[test]
fn ten_thousand_seeded_histories_pass_with_full_coverage_and_determinism() {
    let report = verify_seeded_corpus(PUBLISHED_SEEDED_CONFIG);
    assert_eq!(report.failure, None);
    assert_eq!(report.stats.total_histories, 10_000);
    assert_eq!(report.stats.total_transitions, 640_000);

    // Verify all critical state-machine behaviors were actually exercised across the corpus.
    assert!(report.stats.generation_retirements > 100);
    assert!(report.stats.revocations > 1_000);
    assert!(report.stats.revocations_reclaimed > 1_000);
    assert!(report.stats.in_flight_revocations_rejected > 50);
    assert!(report.stats.receiver_death_rollbacks > 50);
    assert!(report.stats.cancel_sends > 100);
    assert!(report.stats.sibling_budget_denials > 1_000);
    assert!(report.stats.stale_generation_denials > 1_000);
    assert!(report.stats.post_revoke_denials > 1_000);
    assert!(report.stats.attenuation_escalation_denials > 1_000);

    // Verify deterministic JSON serialization & exact trace replay on sample seeds.
    for seed in [1u64, 42, 1337, 10_000] {
        let trace = record_seeded_trace(
            seed,
            PUBLISHED_SEEDED_CONFIG.bounds,
            PUBLISHED_SEEDED_CONFIG.root_budget,
            PUBLISHED_SEEDED_CONFIG.steps_per_history,
        )
        .unwrap();
        let json = trace_to_json(&trace);
        let parsed = trace_from_json(&json).expect("trace JSON must parse cleanly");
        assert_eq!(trace, parsed);
        replay_trace(&parsed).expect("parsed trace must replay identically");
    }
}

#[test]
fn committed_negative_fixtures_verify_against_honest_model() {
    let neg_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("negative");
    let files = [
        "attenuation_escalation.json",
        "unauthorized_rights_admission.json",
        "lineage_detached_copy.json",
        "post_revoke_admission.json",
        "stale_generation_reuse.json",
        "budget_overspend.json",
    ];
    for file in files {
        let path = neg_dir.join(file);
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()));
        let fixture = negative_fixture_from_json(&raw)
            .unwrap_or_else(|e| panic!("invalid fixture {}: {e}", path.display()));
        replay_negative_honest(&fixture)
            .unwrap_or_else(|e| panic!("honest replay failed for {}: {e}", path.display()));
    }
}
