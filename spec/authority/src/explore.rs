use alloc::collections::{BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::invariants::{check_invariants, check_state_invariants};
use crate::prng::Rng;
use crate::state::{AuthorityModel, SlotState, TaskLifecycle};
use crate::trace::{Fnv1a64, Trace, TraceStep, TRACE_SCHEMA_VERSION};
use crate::types::{
    BootstrapGrant, Bounds, Generation, Handle, MessageId, ModelError, ObjectKind, Operation,
    Outcome, Rights, SlotIndex, TaskId, TransferMode, Violation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExhaustiveConfig {
    pub bounds: Bounds,
    pub root_budget: u64,
    pub max_depth: usize,
    pub max_states_explored: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExhaustiveReport {
    pub profile: &'static str,
    pub config: ExhaustiveConfig,
    pub states_explored: usize,
    pub transitions_checked: usize,
    pub accepted_transitions: usize,
    pub rejected_transitions: usize,
    pub max_depth_reached: usize,
    pub frontier_complete: bool,
    pub violation: Option<Violation>,
}

/// Published cold-root exhaustive profile (explores from the empty Task 0 initial state).
pub const COLD_ROOT_EXHAUSTIVE: ExhaustiveConfig = ExhaustiveConfig {
    bounds: Bounds {
        max_tasks: 2,
        max_slots_per_task: 3,
        max_objects: 2,
        max_grants: 5,
        max_delegation_depth: 2,
        max_endpoint_queue: 2,
        max_generation: 2,
    },
    root_budget: 2,
    max_depth: 5,
    max_states_explored: 1_500,
};

/// Published IPC + sibling budget exhaustive profile (starts from a valid 3-task setup
/// constructed purely via `AuthorityModel::step` and exhaustively interleaves IPC,
/// revocation, deferred reclamation, task death, generation wrap, and sibling budgets).
pub const IPC_SIBLING_EXHAUSTIVE: ExhaustiveConfig = ExhaustiveConfig {
    bounds: Bounds {
        max_tasks: 3,
        max_slots_per_task: 4,
        max_objects: 3,
        max_grants: 8,
        max_delegation_depth: 3,
        max_endpoint_queue: 2,
        max_generation: 2,
    },
    root_budget: 2,
    max_depth: 4,
    max_states_explored: 1_500,
};

/// Build the IPC + sibling setup state strictly via valid `AuthorityModel::step` transitions.
pub fn build_ipc_sibling_seed_state(
    bounds: Bounds,
    root_budget: u64,
) -> Result<(AuthorityModel, Vec<Operation>), String> {
    let mut model = AuthorityModel::new(bounds, root_budget).map_err(|e| format!("{e}"))?;
    let mut setup_ops = Vec::new();

    let mut apply = |op: Operation| -> Result<Outcome, String> {
        let before = model.clone();
        let res = model.step(op);
        if let Err(v) = check_invariants(&before, op, &res, &model) {
            return Err(format!(
                "setup invariant {}: {}",
                v.invariant.code(),
                v.detail
            ));
        }
        setup_ops.push(op);
        res.map_err(|e| format!("setup step failed: {e}"))
    };

    // 1. Root task (Task 0) creates an Endpoint owned by Task 0.
    let ep_handle = match apply(Operation::IssueRoot {
        target_task: TaskId(0),
        kind: ObjectKind::Endpoint,
        rights: Rights::ALL,
    })? {
        Outcome::RootIssued { handle, .. } => handle,
        other => return Err(format!("unexpected IssueRoot outcome: {other:?}")),
    };

    // 2. Root task creates a Memory object root grant.
    let mem_handle = match apply(Operation::IssueRoot {
        target_task: TaskId(0),
        kind: ObjectKind::Memory,
        rights: Rights::ALL,
    })? {
        Outcome::RootIssued { handle, .. } => handle,
        other => return Err(format!("unexpected IssueRoot outcome: {other:?}")),
    };

    // 3. Create Sibling 1 with send handle to Task 0's Endpoint.
    let _ = apply(Operation::CreateTask {
        parent: TaskId(0),
        budget_limit: root_budget,
        bootstrap: Some(BootstrapGrant {
            source: ep_handle,
            rights: Rights::WRITE.union(Rights::TRANSFER),
        }),
    })?;

    // 4. Create Sibling 2 with derived read/transfer handle to the Memory object.
    let _ = apply(Operation::CreateTask {
        parent: TaskId(0),
        budget_limit: root_budget,
        bootstrap: Some(BootstrapGrant {
            source: mem_handle,
            rights: Rights::READ
                .union(Rights::DERIVE)
                .union(Rights::TRANSFER)
                .union(Rights::REVOKE),
        }),
    })?;

    Ok((model, setup_ops))
}

/// Bounded exhaustive BFS exploration starting from `initial`, verifying all invariants I1–I8
/// across every enumerated valid and adversarial boundary transition.
pub fn explore_bfs(
    profile: &'static str,
    initial: AuthorityModel,
    config: ExhaustiveConfig,
) -> ExhaustiveReport {
    let mut visited: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut queue: VecDeque<(AuthorityModel, usize)> = VecDeque::new();

    if let Err(v) = check_state_invariants(&initial) {
        return ExhaustiveReport {
            profile,
            config,
            states_explored: 0,
            transitions_checked: 0,
            accepted_transitions: 0,
            rejected_transitions: 0,
            max_depth_reached: 0,
            frontier_complete: false,
            violation: Some(v),
        };
    }

    let _ = visited.insert(initial.structural_state_key());
    queue.push_back((initial, 0));

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut accepted_transitions = 0usize;
    let mut rejected_transitions = 0usize;
    let mut max_depth_reached = 0usize;
    let mut frontier_complete = true;

    while let Some((state, depth)) = queue.pop_front() {
        states_explored += 1;
        if depth > max_depth_reached {
            max_depth_reached = depth;
        }
        if depth >= config.max_depth {
            continue;
        }

        let ops = enumerate_bfs_actions(&state);
        for op in ops {
            let mut next = state.clone();
            let result = next.step(op);
            transitions_checked += 1;
            if let Err(violation) = check_invariants(&state, op, &result, &next) {
                return ExhaustiveReport {
                    profile,
                    config,
                    states_explored,
                    transitions_checked,
                    accepted_transitions,
                    rejected_transitions,
                    max_depth_reached,
                    frontier_complete: false,
                    violation: Some(violation),
                };
            }
            if result.is_ok() {
                accepted_transitions += 1;
                let key = next.structural_state_key();
                if visited.insert(key) {
                    if visited.len() <= config.max_states_explored {
                        queue.push_back((next, depth + 1));
                    } else {
                        frontier_complete = false;
                    }
                }
            } else {
                rejected_transitions += 1;
            }
        }
    }

    ExhaustiveReport {
        profile,
        config,
        states_explored,
        transitions_checked,
        accepted_transitions,
        rejected_transitions,
        max_depth_reached,
        frontier_complete,
        violation: None,
    }
}

fn enumerate_bfs_actions(state: &AuthorityModel) -> Vec<Operation> {
    let mut ops = Vec::new();
    let max_tasks = state.bounds.max_tasks as usize;
    let max_objects = state.bounds.max_objects as usize;

    // Task creation (from first alive parent with room).
    if state.tasks.len() < max_tasks {
        for task in &state.tasks {
            if !task.lifecycle.is_alive() {
                continue;
            }
            ops.push(Operation::CreateTask {
                parent: task.id,
                budget_limit: task.budget.limit,
                bootstrap: None,
            });
            if let Some((slot_idx, generation, _)) = first_occupied_slot(task) {
                ops.push(Operation::CreateTask {
                    parent: task.id,
                    budget_limit: task.budget.limit,
                    bootstrap: Some(BootstrapGrant {
                        source: Handle {
                            slot: slot_idx,
                            generation,
                        },
                        rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    }),
                });
            }
            break;
        }
    }

    // Root object issuance on Task 0 (Memory and Endpoint).
    if state.objects.len() < max_objects && state.tasks[0].lifecycle.is_alive() {
        ops.push(Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Memory,
            rights: Rights::ALL,
        });
        ops.push(Operation::IssueRoot {
            target_task: TaskId(0),
            kind: ObjectKind::Endpoint,
            rights: Rights::ALL,
        });
    }

    // Per-task operations (handles, IPC, budgets, task lifecycle).
    for task in &state.tasks {
        match task.lifecycle {
            TaskLifecycle::Alive => {
                // Budget ops (including over-budget negative probe).
                ops.push(Operation::ReserveBudget {
                    task: task.id,
                    amount: 1,
                });
                if task.budget.reserved_self > 0 {
                    ops.push(Operation::SpendBudget {
                        task: task.id,
                        amount: 1,
                    });
                    ops.push(Operation::ReleaseBudget {
                        task: task.id,
                        amount: 1,
                    });
                }

                // Collect live occupied handles for this task.
                let mut occupied: Vec<(Handle, crate::types::GrantId)> = Vec::new();
                for (idx, slot) in task.slots.iter().enumerate() {
                    if let SlotState::Occupied { generation, grant } = slot.state {
                        occupied.push((
                            Handle {
                                slot: SlotIndex(idx as u16),
                                generation,
                            },
                            grant,
                        ));
                    } else if slot.highest_issued > 0 {
                        // Negative probe: stale generation on emptied/retired slot.
                        ops.push(Operation::Admit {
                            task: task.id,
                            handle: Handle {
                                slot: SlotIndex(idx as u16),
                                generation: Generation(1),
                            },
                            required: Rights::READ,
                            cost: 0,
                        });
                    }
                }

                for &(h, grant_id) in &occupied {
                    let g = &state.grants[grant_id.0 as usize];
                    let is_ep = state.objects[g.object.0 as usize].kind == ObjectKind::Endpoint;

                    // Admit (cost 0 and cost 1)
                    ops.push(Operation::Admit {
                        task: task.id,
                        handle: h,
                        required: Rights::READ,
                        cost: 0,
                    });
                    ops.push(Operation::Admit {
                        task: task.id,
                        handle: h,
                        required: Rights::READ,
                        cost: 1,
                    });

                    // Derive (valid attenuation + invalid escalation probe)
                    let reduced = g.rights.intersection(Rights::READ.union(Rights::TRANSFER));
                    ops.push(Operation::Derive {
                        task: task.id,
                        source: h,
                        new_rights: reduced,
                    });
                    if !g.rights.contains(Rights::MANAGE) {
                        ops.push(Operation::Derive {
                            task: task.id,
                            source: h,
                            new_rights: g.rights.union(Rights::MANAGE),
                        });
                    }

                    ops.push(Operation::Copy {
                        task: task.id,
                        source: h,
                    });
                    ops.push(Operation::Move {
                        task: task.id,
                        source: h,
                    });
                    ops.push(Operation::CloseHandle {
                        task: task.id,
                        handle: h,
                    });
                    if g.rights.contains(Rights::REVOKE) {
                        ops.push(Operation::Revoke {
                            task: task.id,
                            handle: h,
                        });
                    }

                    if is_ep {
                        ops.push(Operation::Receive {
                            receiver: task.id,
                            endpoint: h,
                        });
                        for &(payload_h, _) in &occupied {
                            ops.push(Operation::Send {
                                sender: task.id,
                                endpoint: h,
                                payload: payload_h,
                                mode: TransferMode::Move,
                            });
                            ops.push(Operation::Send {
                                sender: task.id,
                                endpoint: h,
                                payload: payload_h,
                                mode: TransferMode::Copy,
                            });
                        }
                    }
                }

                if task.id != TaskId(0) {
                    ops.push(Operation::KillTask { task: task.id });
                }
            }
            TaskLifecycle::Dying { .. } => {
                ops.push(Operation::ReclaimTask { task: task.id });
            }
            TaskLifecycle::Dead { .. } => {}
        }
    }

    // Cancel any currently queued message.
    for obj in &state.objects {
        if let Some(ep) = &obj.endpoint {
            if let Some(msg) = ep.queue.front() {
                ops.push(Operation::CancelSend {
                    sender: msg.sender,
                    message_id: msg.id,
                });
            }
        }
    }

    // Deferred revocation reclamation when any receipt is pending.
    if state.revocations.iter().any(|r| r.reclaimed_at.is_none()) {
        ops.push(Operation::ReclaimRevoked);
    }

    ops
}

fn first_occupied_slot(
    task: &crate::state::Task,
) -> Option<(SlotIndex, Generation, crate::types::GrantId)> {
    for (idx, slot) in task.slots.iter().enumerate() {
        if let SlotState::Occupied { generation, grant } = slot.state {
            return Some((SlotIndex(idx as u16), generation, grant));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Seeded Random-Walk Verification (10,000+ Deterministic Histories)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeededConfig {
    pub bounds: Bounds,
    pub root_budget: u64,
    pub seed_start: u64,
    pub seed_count: u64,
    pub steps_per_history: usize,
}

pub const PUBLISHED_SEEDED_CONFIG: SeededConfig = SeededConfig {
    bounds: Bounds {
        max_tasks: 5,
        max_slots_per_task: 6,
        max_objects: 6,
        max_grants: 28,
        max_delegation_depth: 4,
        max_endpoint_queue: 4,
        max_generation: 4,
    },
    root_budget: 20,
    seed_start: 1,
    seed_count: 10_000,
    steps_per_history: 64,
};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoverageStats {
    pub total_histories: u64,
    pub total_transitions: u64,
    pub accepted_transitions: u64,
    pub rejected_transitions: u64,
    pub generation_retirements: u64,
    pub revocations: u64,
    pub revocations_reclaimed: u64,
    pub in_flight_revocations_rejected: u64,
    pub receiver_death_rollbacks: u64,
    pub cancel_sends: u64,
    pub sibling_budget_denials: u64,
    pub stale_generation_denials: u64,
    pub post_revoke_denials: u64,
    pub attenuation_escalation_denials: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeededFailure {
    Init(ModelError),
    Violation { step: usize, violation: Violation },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededCorpusReport {
    pub config: SeededConfig,
    pub stats: CoverageStats,
    pub corpus_digest_hex: String,
    pub failure: Option<(u64, SeededFailure)>,
}

/// Generate and verify one deterministic seeded history, returning the complete replayable `Trace`.
pub fn record_seeded_trace(
    seed: u64,
    bounds: Bounds,
    root_budget: u64,
    steps: usize,
) -> Result<Trace, SeededFailure> {
    let mut stats = CoverageStats::default();
    let mut digest = Fnv1a64::new();
    let mut trace_steps = Vec::with_capacity(steps);
    execute_seeded_history(
        seed,
        bounds,
        root_budget,
        steps,
        Some(&mut trace_steps),
        &mut stats,
        &mut digest,
    )?;
    Ok(Trace {
        schema_version: TRACE_SCHEMA_VERSION,
        seed: Some(seed),
        bounds,
        root_budget,
        steps: trace_steps,
    })
}

fn execute_seeded_history(
    seed: u64,
    bounds: Bounds,
    root_budget: u64,
    steps: usize,
    mut trace_out: Option<&mut Vec<TraceStep>>,
    stats: &mut CoverageStats,
    digest: &mut Fnv1a64,
) -> Result<(), SeededFailure> {
    let mut model = AuthorityModel::new(bounds, root_budget).map_err(SeededFailure::Init)?;
    let mut rng = Rng::from_seed(seed);
    let mut remembered_handles: Vec<(TaskId, Handle)> = Vec::new();

    stats.total_histories += 1;
    digest.update_u64(seed);

    for step_idx in 0..steps {
        let op = pick_seeded_operation(&model, &mut rng, &remembered_handles);
        let before = model.clone();
        let result = model.step(op);

        if let Err(violation) = check_invariants(&before, op, &result, &model) {
            return Err(SeededFailure::Violation {
                step: step_idx,
                violation,
            });
        }

        stats.total_transitions += 1;
        digest.update_step(op, &result, model.epoch);

        match &result {
            Ok(outcome) => {
                stats.accepted_transitions += 1;
                record_outcome_handles(op, *outcome, &mut remembered_handles);
                match *outcome {
                    Outcome::HandleClosed { retired: true } => stats.generation_retirements += 1,
                    Outcome::Revoked { .. } => stats.revocations += 1,
                    Outcome::RevocationsReclaimed {
                        completed_receipts, ..
                    } => {
                        if completed_receipts > 0 {
                            stats.revocations_reclaimed += u64::from(completed_receipts);
                        }
                    }
                    Outcome::TransferRejectedRevoked { .. } => {
                        stats.in_flight_revocations_rejected += 1;
                    }
                    Outcome::TaskKilled {
                        rolled_back_messages,
                        ..
                    } => {
                        stats.receiver_death_rollbacks += u64::from(rolled_back_messages);
                    }
                    Outcome::TransferCancelled { .. } => stats.cancel_sends += 1,
                    _ => {}
                }
                // Count any slot retirements caused by Move / Receive / ReclaimRevoked / ReclaimTask.
                if !matches!(outcome, Outcome::HandleClosed { .. }) {
                    let newly_retired = count_retired_slots(&model) - count_retired_slots(&before);
                    stats.generation_retirements += newly_retired;
                }
            }
            Err(err) => {
                stats.rejected_transitions += 1;
                match err {
                    ModelError::InsufficientBudget => stats.sibling_budget_denials += 1,
                    ModelError::StaleGeneration | ModelError::SlotRetired => {
                        stats.stale_generation_denials += 1;
                    }
                    ModelError::GrantRevoked => stats.post_revoke_denials += 1,
                    ModelError::RightsEscalation => stats.attenuation_escalation_denials += 1,
                    _ => {}
                }
            }
        }

        if let Some(steps_vec) = trace_out.as_deref_mut() {
            steps_vec.push(TraceStep {
                index: step_idx,
                op,
                result,
                epoch_after: model.epoch,
            });
        }
    }

    Ok(())
}

/// Run the full seeded verification corpus (default 10,000 histories × 64 steps = 640,000 transitions).
pub fn verify_seeded_corpus(config: SeededConfig) -> SeededCorpusReport {
    let mut stats = CoverageStats::default();
    let mut digest = Fnv1a64::new();

    for offset in 0..config.seed_count {
        let seed = config.seed_start + offset;
        if let Err(failure) = execute_seeded_history(
            seed,
            config.bounds,
            config.root_budget,
            config.steps_per_history,
            None,
            &mut stats,
            &mut digest,
        ) {
            return SeededCorpusReport {
                config,
                stats,
                corpus_digest_hex: digest.finish_hex(),
                failure: Some((seed, failure)),
            };
        }
    }

    SeededCorpusReport {
        config,
        stats,
        corpus_digest_hex: digest.finish_hex(),
        failure: None,
    }
}

fn count_retired_slots(model: &AuthorityModel) -> u64 {
    model
        .tasks
        .iter()
        .flat_map(|t| t.slots.iter())
        .filter(|s| s.state == SlotState::Retired)
        .count() as u64
}

fn record_outcome_handles(op: Operation, outcome: Outcome, remembered: &mut Vec<(TaskId, Handle)>) {
    if remembered.len() >= 48 {
        return;
    }
    match (op, outcome) {
        (
            Operation::CreateTask { .. },
            Outcome::TaskCreated {
                task,
                bootstrap_handle: Some(h),
                ..
            },
        ) => remembered.push((task, h)),
        (Operation::IssueRoot { target_task, .. }, Outcome::RootIssued { handle, .. }) => {
            remembered.push((target_task, handle))
        }
        (Operation::Derive { task, .. }, Outcome::Derived { handle, .. })
        | (Operation::Copy { task, .. }, Outcome::Copied { handle, .. }) => {
            remembered.push((task, handle))
        }
        (Operation::Move { task, .. }, Outcome::Moved { new_handle, .. }) => {
            remembered.push((task, new_handle))
        }
        (Operation::Receive { receiver, .. }, Outcome::TransferReceived { handle, .. }) => {
            remembered.push((receiver, handle))
        }
        _ => {}
    }
}

fn pick_seeded_operation(
    model: &AuthorityModel,
    rng: &mut Rng,
    remembered: &[(TaskId, Handle)],
) -> Operation {
    let alive_tasks: Vec<TaskId> = model
        .tasks
        .iter()
        .filter(|t| t.lifecycle.is_alive())
        .map(|t| t.id)
        .collect();
    let dying_tasks: Vec<TaskId> = model
        .tasks
        .iter()
        .filter(|t| matches!(t.lifecycle, TaskLifecycle::Dying { .. }))
        .map(|t| t.id)
        .collect();

    // Early bootstrap bias so histories rapidly build multi-task, multi-endpoint trees.
    if model.objects.is_empty() && !alive_tasks.is_empty() {
        let target = alive_tasks[rng.gen_range(alive_tasks.len())];
        return Operation::IssueRoot {
            target_task: target,
            kind: ObjectKind::Endpoint,
            rights: Rights::ALL,
        };
    }
    if model.tasks.len() < 3 && !alive_tasks.is_empty() && rng.gen_bool(2, 5) {
        let parent = alive_tasks[rng.gen_range(alive_tasks.len())];
        let parent_limit = model.tasks[parent.0 as usize].budget.limit;
        let bootstrap = pick_live_handle(model, parent, rng).map(|(h, rights)| {
            let mask =
                Rights::from_bits(rng.gen_u8() | Rights::WRITE.bits() | Rights::TRANSFER.bits());
            BootstrapGrant {
                source: h,
                rights: rights.intersection(mask),
            }
        });
        return Operation::CreateTask {
            parent,
            budget_limit: parent_limit,
            bootstrap,
        };
    }

    // Collect queued messages for Receive/CancelSend selection.
    let queued: Vec<(TaskId, MessageId)> = model
        .objects
        .iter()
        .filter_map(|o| o.endpoint.as_ref())
        .flat_map(|ep| ep.queue.iter())
        .map(|m| (m.sender, m.id))
        .collect();

    let roll = rng.gen_range(100);

    // 1. IssueRoot (10%)
    if roll < 10 && !alive_tasks.is_empty() {
        let target = alive_tasks[rng.gen_range(alive_tasks.len())];
        let kind = if rng.gen_bool(1, 2) {
            ObjectKind::Endpoint
        } else {
            ObjectKind::ALL[rng.gen_range(ObjectKind::ALL.len())]
        };
        let rights = if rng.gen_bool(3, 4) {
            Rights::ALL
        } else {
            Rights::from_bits(rng.gen_u8() | Rights::READ.bits() | Rights::DERIVE.bits())
        };
        return Operation::IssueRoot {
            target_task: target,
            kind,
            rights,
        };
    }

    // 2. CreateTask (7%)
    if roll < 17 && !alive_tasks.is_empty() {
        let parent = alive_tasks[rng.gen_range(alive_tasks.len())];
        let parent_limit = model.tasks[parent.0 as usize].budget.limit;
        let cap = if parent_limit > 1 && rng.gen_bool(1, 3) {
            1 + (rng.next_u64() % parent_limit)
        } else {
            parent_limit
        };
        let bootstrap = pick_live_handle(model, parent, rng).map(|(h, rights)| BootstrapGrant {
            source: h,
            rights: rights.intersection(Rights::from_bits(
                rng.gen_u8() | Rights::WRITE.bits() | Rights::TRANSFER.bits(),
            )),
        });
        return Operation::CreateTask {
            parent,
            budget_limit: cap,
            bootstrap,
        };
    }

    // 3. Derive (10%, including deliberate rights escalation attempts)
    if roll < 27 && !alive_tasks.is_empty() {
        let task = alive_tasks[rng.gen_range(alive_tasks.len())];
        if let Some((h, rights)) = pick_live_handle(model, task, rng) {
            let new_rights = if rng.gen_bool(1, 5) {
                // Adversarial escalation probe
                rights.union(Rights::MANAGE).union(Rights::EXECUTE)
            } else {
                rights.intersection(Rights::from_bits(rng.gen_u8()))
            };
            return Operation::Derive {
                task,
                source: h,
                new_rights,
            };
        }
    }

    // 4. Copy / Move / CloseHandle (15% — drives slot reuse and generation wrap retirement)
    if roll < 42 && !alive_tasks.is_empty() {
        let task = alive_tasks[rng.gen_range(alive_tasks.len())];
        if let Some((h, _)) = pick_live_handle(model, task, rng) {
            return match rng.gen_range(3) {
                0 => Operation::Copy { task, source: h },
                1 => Operation::Move { task, source: h },
                _ => Operation::CloseHandle { task, handle: h },
            };
        }
    }

    // 5. Send (14%)
    if roll < 56 && !alive_tasks.is_empty() {
        let sender = alive_tasks[rng.gen_range(alive_tasks.len())];
        if let Some((ep_h, payload_h)) = pick_send_pair(model, sender, rng) {
            let mode = if rng.gen_bool(1, 2) {
                TransferMode::Move
            } else {
                TransferMode::Copy
            };
            return Operation::Send {
                sender,
                endpoint: ep_h,
                payload: payload_h,
                mode,
            };
        }
    }

    // 6. Receive / CancelSend (12%)
    if roll < 68 {
        if !queued.is_empty() && rng.gen_bool(1, 3) {
            let (sender, message_id) = queued[rng.gen_range(queued.len())];
            return Operation::CancelSend { sender, message_id };
        }
        if let Some((receiver, ep_h)) = pick_endpoint_owner_handle(model, rng) {
            return Operation::Receive {
                receiver,
                endpoint: ep_h,
            };
        }
    }

    // 7. Admit (11%, mixing live handles and adversarial stale/revoked handles)
    if roll < 79 {
        let required = match rng.gen_range(4) {
            0 => Rights::READ,
            1 => Rights::WRITE,
            2 => Rights::SIGNAL,
            _ => Rights::MANAGE,
        };
        let cost = if rng.gen_bool(1, 2) {
            0
        } else {
            1 + (rng.next_u64() % 4)
        };
        if !remembered.is_empty() && rng.gen_bool(2, 5) {
            let (task, handle) = remembered[rng.gen_range(remembered.len())];
            return Operation::Admit {
                task,
                handle,
                required,
                cost,
            };
        }
        if !alive_tasks.is_empty() {
            let task = alive_tasks[rng.gen_range(alive_tasks.len())];
            if let Some((handle, _)) = pick_live_handle(model, task, rng) {
                return Operation::Admit {
                    task,
                    handle,
                    required,
                    cost,
                };
            }
        }
    }

    // 8. Revoke & ReclaimRevoked (9%)
    if roll < 88 {
        if model.revocations.iter().any(|r| r.reclaimed_at.is_none()) && rng.gen_bool(2, 5) {
            return Operation::ReclaimRevoked;
        }
        if !alive_tasks.is_empty() {
            let task = alive_tasks[rng.gen_range(alive_tasks.len())];
            if let Some((handle, _)) = pick_live_handle(model, task, rng) {
                return Operation::Revoke { task, handle };
            }
        }
    }

    // 9. Budget accounting (7% — stresses concurrent sibling contention)
    if roll < 95 && !alive_tasks.is_empty() {
        let task = alive_tasks[rng.gen_range(alive_tasks.len())];
        let reserved = model.tasks[task.0 as usize].budget.reserved_self;
        let amount = 1 + (rng.next_u64() % 8);
        return match rng.gen_range(3) {
            0 => Operation::ReserveBudget { task, amount },
            1 if reserved > 0 => Operation::SpendBudget {
                task,
                amount: 1 + (rng.next_u64() % reserved),
            },
            2 if reserved > 0 => Operation::ReleaseBudget {
                task,
                amount: 1 + (rng.next_u64() % reserved),
            },
            _ => Operation::ReserveBudget { task, amount },
        };
    }

    // 10. KillTask / ReclaimTask (5%)
    if !dying_tasks.is_empty() && rng.gen_bool(2, 3) {
        let task = dying_tasks[rng.gen_range(dying_tasks.len())];
        return Operation::ReclaimTask { task };
    }
    if alive_tasks.len() > 1 {
        // Prefer killing non-root tasks so the root tree keeps exercising work.
        let candidates: Vec<TaskId> = alive_tasks
            .iter()
            .copied()
            .filter(|&t| t != TaskId(0))
            .collect();
        let task = candidates[rng.gen_range(candidates.len())];
        return Operation::KillTask { task };
    }

    // Fallback: IssueRoot or ReserveBudget on Task 0 (or adversarial op on Task 0).
    Operation::ReserveBudget {
        task: TaskId(0),
        amount: 1,
    }
}

fn pick_live_handle(
    model: &AuthorityModel,
    task_id: TaskId,
    rng: &mut Rng,
) -> Option<(Handle, Rights)> {
    let task = &model.tasks[task_id.0 as usize];
    let mut handles = Vec::new();
    for (idx, slot) in task.slots.iter().enumerate() {
        if let SlotState::Occupied { generation, grant } = slot.state {
            handles.push((
                Handle {
                    slot: SlotIndex(idx as u16),
                    generation,
                },
                model.grants[grant.0 as usize].rights,
            ));
        }
    }
    if handles.is_empty() {
        None
    } else {
        Some(handles[rng.gen_range(handles.len())])
    }
}

fn pick_send_pair(
    model: &AuthorityModel,
    sender: TaskId,
    rng: &mut Rng,
) -> Option<(Handle, Handle)> {
    let task = &model.tasks[sender.0 as usize];
    let mut endpoints = Vec::new();
    let mut all = Vec::new();
    for (idx, slot) in task.slots.iter().enumerate() {
        if let SlotState::Occupied { generation, grant } = slot.state {
            let h = Handle {
                slot: SlotIndex(idx as u16),
                generation,
            };
            all.push(h);
            let obj = model.grants[grant.0 as usize].object;
            if model.objects[obj.0 as usize].kind == ObjectKind::Endpoint {
                endpoints.push(h);
            }
        }
    }
    if all.is_empty() {
        return None;
    }
    let ep_h = if !endpoints.is_empty() && rng.gen_bool(4, 5) {
        endpoints[rng.gen_range(endpoints.len())]
    } else {
        // Occasionally probe WrongObjectKind negative path.
        all[rng.gen_range(all.len())]
    };
    let payload_h = all[rng.gen_range(all.len())];
    Some((ep_h, payload_h))
}

fn pick_endpoint_owner_handle(model: &AuthorityModel, rng: &mut Rng) -> Option<(TaskId, Handle)> {
    let mut candidates = Vec::new();
    for task in &model.tasks {
        if !task.lifecycle.is_alive() {
            continue;
        }
        for (idx, slot) in task.slots.iter().enumerate() {
            if let SlotState::Occupied { generation, grant } = slot.state {
                let obj = &model.objects[model.grants[grant.0 as usize].object.0 as usize];
                if let Some(ep) = &obj.endpoint {
                    if ep.owner == task.id {
                        candidates.push((
                            task.id,
                            Handle {
                                slot: SlotIndex(idx as u16),
                                generation,
                            },
                        ));
                    }
                }
            }
        }
    }
    if candidates.is_empty() {
        None
    } else {
        Some(candidates[rng.gen_range(candidates.len())])
    }
}
