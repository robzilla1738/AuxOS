//! Isolated test/verification-only fault injection harness.
//!
//! Strictly compiled only under `#[cfg(any(test, feature = "fault-injection"))]`.
//! Production builds (`AuthorityModel::step`) never include or invoke any code in this module.

use alloc::collections::{BTreeSet, VecDeque};
use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::invariants::check_invariants;
use crate::state::{AuthorityModel, Grant, SlotState};
use crate::trace::{replay_negative_honest, NegativeFixture, TRACE_SCHEMA_VERSION};
use crate::types::{
    Bounds, Generation, GrantId, Handle, InvariantId, ModelError, ObjectKind, Operation, Outcome,
    Rights, SlotIndex, TaskId, Violation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultMode {
    /// Deliberately skips `new_rights.is_subset_of(parent.rights)` in `Derive`.
    SkipAttenuationCheck,
    /// Deliberately skips `grant.rights.contains(required)` in `Admit`.
    SkipAdmitRightsCheck,
    /// Deliberately detaches copied grant lineage (`parent: None, depth: 0`) in `Copy`.
    DetachCopyLineage,
    /// Deliberately skips `is_grant_revoked` check in `Admit`.
    AllowPostRevokeAdmission,
    /// Deliberately skips `generation == handle.generation` check in `Admit`.
    SkipGenerationCheck,
    /// Deliberately checks only child's local budget limit in `ReserveBudget`, ignoring ancestors.
    SkipParentBudgetCheck,
}

impl FaultMode {
    pub const ALL: [FaultMode; 6] = [
        FaultMode::SkipAttenuationCheck,
        FaultMode::SkipAdmitRightsCheck,
        FaultMode::DetachCopyLineage,
        FaultMode::AllowPostRevokeAdmission,
        FaultMode::SkipGenerationCheck,
        FaultMode::SkipParentBudgetCheck,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            FaultMode::SkipAttenuationCheck => "SkipAttenuationCheck",
            FaultMode::SkipAdmitRightsCheck => "SkipAdmitRightsCheck",
            FaultMode::DetachCopyLineage => "DetachCopyLineage",
            FaultMode::AllowPostRevokeAdmission => "AllowPostRevokeAdmission",
            FaultMode::SkipGenerationCheck => "SkipGenerationCheck",
            FaultMode::SkipParentBudgetCheck => "SkipParentBudgetCheck",
        }
    }

    pub const fn fixture_filename(self) -> &'static str {
        match self {
            FaultMode::SkipAttenuationCheck => "attenuation_escalation.json",
            FaultMode::SkipAdmitRightsCheck => "unauthorized_rights_admission.json",
            FaultMode::DetachCopyLineage => "lineage_detached_copy.json",
            FaultMode::AllowPostRevokeAdmission => "post_revoke_admission.json",
            FaultMode::SkipGenerationCheck => "stale_generation_reuse.json",
            FaultMode::SkipParentBudgetCheck => "budget_overspend.json",
        }
    }

    pub const fn expected_invariant(self) -> InvariantId {
        match self {
            FaultMode::SkipAttenuationCheck
            | FaultMode::SkipAdmitRightsCheck
            | FaultMode::DetachCopyLineage => InvariantId::I1MonotonicAttenuation,
            FaultMode::AllowPostRevokeAdmission => InvariantId::I2PostRevokeNonAdmission,
            FaultMode::SkipGenerationCheck => InvariantId::I4SlotGenerationSafety,
            FaultMode::SkipParentBudgetCheck => InvariantId::I6BudgetConservation,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SkipAttenuationCheck" => Some(FaultMode::SkipAttenuationCheck),
            "SkipAdmitRightsCheck" => Some(FaultMode::SkipAdmitRightsCheck),
            "DetachCopyLineage" => Some(FaultMode::DetachCopyLineage),
            "AllowPostRevokeAdmission" => Some(FaultMode::AllowPostRevokeAdmission),
            "SkipGenerationCheck" => Some(FaultMode::SkipGenerationCheck),
            "SkipParentBudgetCheck" => Some(FaultMode::SkipParentBudgetCheck),
            _ => None,
        }
    }
}

/// Execute `op` using a deliberately buggy transition for `fault`.
pub fn step_with_fault(
    model: &mut AuthorityModel,
    op: Operation,
    fault: FaultMode,
) -> Result<Outcome, ModelError> {
    match (fault, op) {
        (
            FaultMode::SkipAttenuationCheck,
            Operation::Derive {
                task,
                source,
                new_rights,
            },
        ) => faulty_derive_skip_attenuation(model, task, source, new_rights),
        (
            FaultMode::SkipAdmitRightsCheck,
            Operation::Admit {
                task,
                handle,
                required,
                cost,
            },
        ) => faulty_admit_skip_rights(model, task, handle, required, cost),
        (FaultMode::DetachCopyLineage, Operation::Copy { task, source }) => {
            faulty_copy_detach_lineage(model, task, source)
        }
        (
            FaultMode::AllowPostRevokeAdmission,
            Operation::Admit {
                task,
                handle,
                required,
                cost,
            },
        ) => faulty_admit_allow_revoked(model, task, handle, required, cost),
        (
            FaultMode::SkipGenerationCheck,
            Operation::Admit {
                task,
                handle,
                required,
                cost,
            },
        ) => faulty_admit_skip_generation(model, task, handle, required, cost),
        (FaultMode::SkipParentBudgetCheck, Operation::ReserveBudget { task, amount }) => {
            faulty_reserve_skip_parent(model, task, amount)
        }
        _ => model.step(op),
    }
}

fn faulty_derive_skip_attenuation(
    model: &mut AuthorityModel,
    task_id: TaskId,
    source: Handle,
    new_rights: Rights,
) -> Result<Outcome, ModelError> {
    let src_grant_id = model.resolve_handle(task_id, source)?;
    let src_grant = &model.grants[src_grant_id.0 as usize];
    if !src_grant.rights.contains(Rights::DERIVE) {
        return Err(ModelError::MissingRights);
    }
    // BUG INJECTED: intentionally skips `if !new_rights.is_subset_of(src_grant.rights)`.
    if src_grant.depth >= model.bounds.max_delegation_depth {
        return Err(ModelError::DelegationDepthExceeded);
    }
    if model.grants.len() + model.pending_copy_grants() >= model.bounds.max_grants as usize {
        return Err(ModelError::GrantLimitReached);
    }
    let handle = model
        .next_free_handle(task_id)
        .ok_or(ModelError::SlotsFull)?;
    let object = src_grant.object;
    let depth = src_grant.depth + 1;
    let epoch = model.advance_epoch();
    let grant_id = GrantId(model.grants.len() as u32);
    model.grants.push(Grant {
        id: grant_id,
        object,
        rights: new_rights,
        parent: Some(src_grant_id),
        depth,
        issued_at: epoch,
        revoked_at: None,
        last_admitted_at: None,
        last_delivered_at: None,
    });
    model.install_handle(task_id, handle, grant_id);
    Ok(Outcome::Derived {
        grant: grant_id,
        handle,
    })
}

fn faulty_admit_skip_rights(
    model: &mut AuthorityModel,
    task_id: TaskId,
    handle: Handle,
    required: Rights,
    cost: u64,
) -> Result<Outcome, ModelError> {
    if required.is_empty() {
        return Err(ModelError::EmptyRightsRequested);
    }
    let grant_id = model.resolve_handle(task_id, handle)?;
    // BUG INJECTED: intentionally skips `if !grant.rights.contains(required)`.
    let object = model.grants[grant_id.0 as usize].object;
    let chain = if cost > 0 {
        let c = model.ancestor_chain(task_id)?;
        model.check_budget_available(&c, cost)?;
        Some(c)
    } else {
        None
    };
    let epoch = model.advance_epoch();
    model.grants[grant_id.0 as usize].last_admitted_at = Some(epoch);
    if let Some(chain) = chain {
        model.tasks[task_id.0 as usize].budget.spent_self += cost;
        for anc in chain {
            model.tasks[anc.0 as usize].budget.spent_subtree += cost;
        }
    }
    Ok(Outcome::Admitted {
        object,
        grant: grant_id,
        spent: cost,
    })
}

fn faulty_copy_detach_lineage(
    model: &mut AuthorityModel,
    task_id: TaskId,
    source: Handle,
) -> Result<Outcome, ModelError> {
    let src_grant_id = model.resolve_handle(task_id, source)?;
    let src_grant = &model.grants[src_grant_id.0 as usize];
    if !src_grant.rights.contains(Rights::TRANSFER) {
        return Err(ModelError::MissingRights);
    }
    if src_grant.depth >= model.bounds.max_delegation_depth {
        return Err(ModelError::DelegationDepthExceeded);
    }
    if model.grants.len() + model.pending_copy_grants() >= model.bounds.max_grants as usize {
        return Err(ModelError::GrantLimitReached);
    }
    let handle = model
        .next_free_handle(task_id)
        .ok_or(ModelError::SlotsFull)?;
    let object = src_grant.object;
    let rights = src_grant.rights;
    let epoch = model.advance_epoch();
    let grant_id = GrantId(model.grants.len() as u32);
    // BUG INJECTED: detaches copied grant from parent lineage (`parent: None, depth: 0`).
    model.grants.push(Grant {
        id: grant_id,
        object,
        rights,
        parent: None,
        depth: 0,
        issued_at: epoch,
        revoked_at: None,
        last_admitted_at: None,
        last_delivered_at: None,
    });
    model.install_handle(task_id, handle, grant_id);
    Ok(Outcome::Copied {
        grant: grant_id,
        handle,
    })
}

fn faulty_admit_allow_revoked(
    model: &mut AuthorityModel,
    task_id: TaskId,
    handle: Handle,
    required: Rights,
    cost: u64,
) -> Result<Outcome, ModelError> {
    if required.is_empty() {
        return Err(ModelError::EmptyRightsRequested);
    }
    let task = model.task(task_id)?;
    if !task.lifecycle.is_alive() {
        return Err(ModelError::TaskNotAlive);
    }
    let slot = task
        .slots
        .get(handle.slot.0 as usize)
        .ok_or(ModelError::SlotOutOfRange)?;
    let grant_id = match slot.state {
        SlotState::Occupied { generation, grant } if generation == handle.generation => grant,
        _ => return Err(ModelError::SlotEmpty),
    };
    // BUG INJECTED: intentionally skips `if model.is_grant_revoked(grant_id)`.
    let grant = &model.grants[grant_id.0 as usize];
    if !grant.rights.contains(required) {
        return Err(ModelError::MissingRights);
    }
    let object = grant.object;
    let chain = if cost > 0 {
        let c = model.ancestor_chain(task_id)?;
        model.check_budget_available(&c, cost)?;
        Some(c)
    } else {
        None
    };
    let epoch = model.advance_epoch();
    model.grants[grant_id.0 as usize].last_admitted_at = Some(epoch);
    if let Some(chain) = chain {
        model.tasks[task_id.0 as usize].budget.spent_self += cost;
        for anc in chain {
            model.tasks[anc.0 as usize].budget.spent_subtree += cost;
        }
    }
    Ok(Outcome::Admitted {
        object,
        grant: grant_id,
        spent: cost,
    })
}

fn faulty_admit_skip_generation(
    model: &mut AuthorityModel,
    task_id: TaskId,
    handle: Handle,
    required: Rights,
    cost: u64,
) -> Result<Outcome, ModelError> {
    if required.is_empty() {
        return Err(ModelError::EmptyRightsRequested);
    }
    let task = model.task(task_id)?;
    if !task.lifecycle.is_alive() {
        return Err(ModelError::TaskNotAlive);
    }
    let slot = task
        .slots
        .get(handle.slot.0 as usize)
        .ok_or(ModelError::SlotOutOfRange)?;
    // BUG INJECTED: accepts any Occupied slot regardless of `handle.generation`.
    let grant_id = match slot.state {
        SlotState::Occupied { grant, .. } => grant,
        _ => return Err(ModelError::SlotEmpty),
    };
    if model.is_grant_revoked(grant_id) {
        return Err(ModelError::GrantRevoked);
    }
    let grant = &model.grants[grant_id.0 as usize];
    if !grant.rights.contains(required) {
        return Err(ModelError::MissingRights);
    }
    let object = grant.object;
    let epoch = model.advance_epoch();
    model.grants[grant_id.0 as usize].last_admitted_at = Some(epoch);
    Ok(Outcome::Admitted {
        object,
        grant: grant_id,
        spent: cost,
    })
}

fn faulty_reserve_skip_parent(
    model: &mut AuthorityModel,
    task_id: TaskId,
    amount: u64,
) -> Result<Outcome, ModelError> {
    if amount == 0 {
        return Err(ModelError::ZeroBudgetAmount);
    }
    let task = model.task(task_id)?;
    if !task.lifecycle.is_alive() {
        return Err(ModelError::TaskNotAlive);
    }
    // BUG INJECTED: checks only `task`'s local limit, ignoring parent/ancestor pool usage.
    let local_used = task
        .budget
        .reserved_subtree
        .checked_add(task.budget.spent_subtree)
        .and_then(|s| s.checked_add(amount))
        .ok_or(ModelError::BudgetOverflow)?;
    if local_used > task.budget.limit {
        return Err(ModelError::InsufficientBudget);
    }
    let chain = model.ancestor_chain(task_id)?;
    let _ = model.advance_epoch();
    model.tasks[task_id.0 as usize].budget.reserved_self += amount;
    for anc in chain {
        model.tasks[anc.0 as usize].budget.reserved_subtree += amount;
    }
    Ok(Outcome::BudgetReserved {
        task: task_id,
        reserved_self: model.tasks[task_id.0 as usize].budget.reserved_self,
    })
}

/// Deterministic BFS counterexample finder: discovers the shortest sequence of operations
/// where `fault` causes an invariant violation caught by `check_invariants`.
pub fn find_minimal_counterexample(fault: FaultMode) -> Result<NegativeFixture, String> {
    let bounds = Bounds {
        max_tasks: 3,
        max_slots_per_task: 2,
        max_objects: 2,
        max_grants: 4,
        max_delegation_depth: 2,
        max_endpoint_queue: 2,
        max_generation: 3,
    };
    let root_budget = 2;
    let initial =
        AuthorityModel::new(bounds, root_budget).map_err(|e| format!("init failed: {e}"))?;

    let mut visited: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut queue: VecDeque<(AuthorityModel, Vec<Operation>)> = VecDeque::new();
    let _ = visited.insert(initial.structural_state_key());
    queue.push_back((initial, Vec::new()));

    while let Some((state, path)) = queue.pop_front() {
        if path.len() >= 6 {
            continue;
        }
        for op in fault_search_actions(&state, fault) {
            let mut next = state.clone();
            let res = step_with_fault(&mut next, op, fault);
            if let Err(violation) = check_invariants(&state, op, &res, &next) {
                let mut steps = path.clone();
                steps.push(op);

                // Record what the honest model produces on the exact failing step.
                let expected_honest_error = state.clone().step(op).err();

                return Ok(NegativeFixture {
                    schema_version: TRACE_SCHEMA_VERSION,
                    fault_kind: fault.as_str().to_string(),
                    expected_invariant: violation.invariant,
                    bounds,
                    root_budget,
                    steps,
                    expected_honest_error,
                    fault_violation_detail: violation.detail,
                });
            }
            if res.is_ok() {
                let key = next.structural_state_key();
                if visited.insert(key) {
                    let mut next_path = path.clone();
                    next_path.push(op);
                    queue.push_back((next, next_path));
                }
            }
        }
    }

    Err(format!(
        "fault {} produced no counterexample within depth 6",
        fault.as_str()
    ))
}

fn fault_search_actions(state: &AuthorityModel, fault: FaultMode) -> Vec<Operation> {
    let mut ops = Vec::new();
    match fault {
        FaultMode::SkipAttenuationCheck => {
            if state.objects.is_empty() {
                ops.push(Operation::IssueRoot {
                    target_task: TaskId(0),
                    kind: ObjectKind::Memory,
                    rights: Rights::READ.union(Rights::DERIVE),
                });
            }
            for (idx, slot) in state.tasks[0].slots.iter().enumerate() {
                if let SlotState::Occupied { generation, .. } = slot.state {
                    ops.push(Operation::Derive {
                        task: TaskId(0),
                        source: Handle {
                            slot: SlotIndex(idx as u16),
                            generation,
                        },
                        new_rights: Rights::READ.union(Rights::WRITE),
                    });
                }
            }
        }
        FaultMode::SkipAdmitRightsCheck => {
            if state.objects.is_empty() {
                ops.push(Operation::IssueRoot {
                    target_task: TaskId(0),
                    kind: ObjectKind::Memory,
                    rights: Rights::READ,
                });
            }
            for (idx, slot) in state.tasks[0].slots.iter().enumerate() {
                if let SlotState::Occupied { generation, .. } = slot.state {
                    ops.push(Operation::Admit {
                        task: TaskId(0),
                        handle: Handle {
                            slot: SlotIndex(idx as u16),
                            generation,
                        },
                        required: Rights::WRITE,
                        cost: 0,
                    });
                }
            }
        }
        FaultMode::DetachCopyLineage => {
            if state.objects.is_empty() {
                ops.push(Operation::IssueRoot {
                    target_task: TaskId(0),
                    kind: ObjectKind::Memory,
                    rights: Rights::READ.union(Rights::TRANSFER).union(Rights::REVOKE),
                });
            }
            for (idx, slot) in state.tasks[0].slots.iter().enumerate() {
                if let SlotState::Occupied { generation, .. } = slot.state {
                    ops.push(Operation::Copy {
                        task: TaskId(0),
                        source: Handle {
                            slot: SlotIndex(idx as u16),
                            generation,
                        },
                    });
                }
            }
        }
        FaultMode::AllowPostRevokeAdmission => {
            if state.objects.is_empty() {
                ops.push(Operation::IssueRoot {
                    target_task: TaskId(0),
                    kind: ObjectKind::Memory,
                    rights: Rights::READ.union(Rights::DERIVE).union(Rights::REVOKE),
                });
            }
            for (idx, slot) in state.tasks[0].slots.iter().enumerate() {
                if let SlotState::Occupied { generation, .. } = slot.state {
                    let h = Handle {
                        slot: SlotIndex(idx as u16),
                        generation,
                    };
                    ops.push(Operation::Derive {
                        task: TaskId(0),
                        source: h,
                        new_rights: Rights::READ,
                    });
                    ops.push(Operation::Revoke {
                        task: TaskId(0),
                        handle: h,
                    });
                    ops.push(Operation::Admit {
                        task: TaskId(0),
                        handle: h,
                        required: Rights::READ,
                        cost: 0,
                    });
                }
            }
        }
        FaultMode::SkipGenerationCheck => {
            ops.push(Operation::IssueRoot {
                target_task: TaskId(0),
                kind: ObjectKind::Memory,
                rights: Rights::READ,
            });
            for (idx, slot) in state.tasks[0].slots.iter().enumerate() {
                if let SlotState::Occupied { generation, .. } = slot.state {
                    ops.push(Operation::CloseHandle {
                        task: TaskId(0),
                        handle: Handle {
                            slot: SlotIndex(idx as u16),
                            generation,
                        },
                    });
                    if generation.0 > 1 {
                        ops.push(Operation::Admit {
                            task: TaskId(0),
                            handle: Handle {
                                slot: SlotIndex(idx as u16),
                                generation: Generation(1),
                            },
                            required: Rights::READ,
                            cost: 0,
                        });
                    }
                }
            }
        }
        FaultMode::SkipParentBudgetCheck => {
            if state.tasks.len() < state.bounds.max_tasks as usize {
                ops.push(Operation::CreateTask {
                    parent: TaskId(0),
                    budget_limit: state.tasks[0].budget.limit,
                    bootstrap: None,
                });
            }
            for task in &state.tasks {
                if task.id != TaskId(0) {
                    ops.push(Operation::ReserveBudget {
                        task: task.id,
                        amount: 2,
                    });
                    ops.push(Operation::ReserveBudget {
                        task: task.id,
                        amount: 1,
                    });
                }
            }
        }
    }
    ops
}

/// Replay a `NegativeFixture` under BOTH the honest model (must reject cleanly) and its
/// declared `FaultMode` (must trigger `check_invariants` with `fixture.expected_invariant`).
pub fn verify_negative_fixture(fixture: &NegativeFixture) -> Result<Violation, String> {
    replay_negative_honest(fixture)?;

    let fault = FaultMode::parse(&fixture.fault_kind)
        .ok_or_else(|| format!("unknown fault_kind '{}'", fixture.fault_kind))?;
    let mut model = AuthorityModel::new(fixture.bounds, fixture.root_budget)
        .map_err(|e| format!("init failed: {e}"))?;

    for (idx, &op) in fixture.steps.iter().enumerate() {
        let before = model.clone();
        let res = step_with_fault(&mut model, op, fault);
        if let Err(violation) = check_invariants(&before, op, &res, &model) {
            if idx + 1 != fixture.steps.len() {
                return Err(format!(
                    "violation occurred early at step {} of {}",
                    idx,
                    fixture.steps.len()
                ));
            }
            if violation.invariant != fixture.expected_invariant {
                return Err(format!(
                    "expected invariant {}, got {}",
                    fixture.expected_invariant.code(),
                    violation.invariant.code()
                ));
            }
            return Ok(violation);
        }
    }

    Err(format!(
        "fault {} was NOT caught by invariant checker!",
        fixture.fault_kind
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::trace::{negative_fixture_from_json, negative_fixture_to_json};

    #[test]
    fn fault_injection_detects_all_invalid_transitions_deterministically() {
        for fault in FaultMode::ALL {
            let first = find_minimal_counterexample(fault).expect("minimal counterexample");
            let second = find_minimal_counterexample(fault).expect("minimal counterexample");
            assert_eq!(
                first, second,
                "counterexample discovery must be deterministic"
            );
            assert_eq!(first.expected_invariant, fault.expected_invariant());

            let violation = verify_negative_fixture(&first).expect("fixture must verify");
            assert_eq!(violation.invariant, fault.expected_invariant());

            // Verify canonical JSON round-trip.
            let json = negative_fixture_to_json(&first);
            let parsed = negative_fixture_from_json(&json).expect("json round-trip");
            assert_eq!(first, parsed);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn committed_negative_fixtures_match_minimal_counterexamples_and_trigger_invariants() {
        let neg_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("negative");
        for fault in FaultMode::ALL {
            let path = neg_dir.join(fault.fixture_filename());
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()));
            let parsed = negative_fixture_from_json(&raw)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let minimal = find_minimal_counterexample(fault).expect("minimal counterexample");
            assert_eq!(
                parsed,
                minimal,
                "fixture {} must match minimal BFS counterexample",
                path.display()
            );
            assert_eq!(raw, negative_fixture_to_json(&minimal));
            let violation = verify_negative_fixture(&parsed)
                .unwrap_or_else(|e| panic!("fault verify {}: {e}", path.display()));
            assert_eq!(violation.invariant, fault.expected_invariant());
        }
    }
}
