//! Production kernel CAPS self-test using the shared `auxos-kernel-caps` facade.

use auxos_kernel_caps::{
    Bounds, CapabilitySpace, Handle, ModelError, ObjectKind, Operation, Outcome, Rights, TaskId,
};

fn model_ok(result: Result<Outcome, ModelError>) -> Result<Outcome, &'static str> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(_) => Err("caps_model_error"),
    }
}

fn issue_root(
    space: &mut CapabilitySpace,
    kind: ObjectKind,
    rights: Rights,
) -> Result<Handle, &'static str> {
    match model_ok(space.step(Operation::IssueRoot {
        target_task: TaskId(0),
        kind,
        rights,
    }))? {
        Outcome::RootIssued { handle, .. } => Ok(handle),
        _ => Err("caps_issue_root"),
    }
}

fn derived_handle(outcome: Outcome) -> Result<Handle, &'static str> {
    match outcome {
        Outcome::Derived { handle, .. } => Ok(handle),
        _ => Err("caps_derive_outcome"),
    }
}

fn selftest_derivation_revocation() -> Result<(), &'static str> {
    let bounds = Bounds {
        max_tasks: 2,
        max_slots_per_task: 6,
        max_objects: 4,
        max_grants: 12,
        max_delegation_depth: 1,
        max_endpoint_queue: 1,
        max_generation: 2,
    };
    let mut space = CapabilitySpace::new(bounds, 4).map_err(|_| "caps_init")?;
    let branch_root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL)?;
    let sibling_root = issue_root(&mut space, ObjectKind::Memory, Rights::ALL)?;
    let child_rights = Rights::READ.union(Rights::DERIVE).union(Rights::TRANSFER);
    let branch_child = derived_handle(model_ok(space.derive(
        TaskId(0),
        branch_root,
        child_rights,
    ))?)?;
    // Escalation and depth limits are refused.
    if !matches!(
        space.derive(TaskId(0), branch_child, Rights::READ.union(Rights::WRITE),),
        Err(ModelError::RightsEscalation)
    ) {
        return Err("caps_escalation");
    }
    if !matches!(
        space.derive(TaskId(0), branch_child, Rights::READ),
        Err(ModelError::DelegationDepthExceeded)
    ) {
        return Err("caps_depth_limit");
    }
    let sibling_child = derived_handle(model_ok(space.derive(
        TaskId(0),
        sibling_root,
        Rights::READ.union(Rights::TRANSFER),
    ))?)?;
    let revoked = model_ok(space.revoke(TaskId(0), branch_root))?;
    let receipt_id = match revoked {
        Outcome::Revoked { receipt_id, .. } => receipt_id,
        _ => return Err("caps_revoke_outcome"),
    };
    if space.pending_revocations() != 1 {
        return Err("caps_pending_receipt");
    }
    let progress = match space.revocation_progress(receipt_id) {
        Some(progress) => progress,
        None => return Err("caps_receipt_progress"),
    };
    if progress.reclaimed_at.is_some() {
        return Err("caps_deferred_reclamation");
    }
    if !matches!(
        space.admit(TaskId(0), branch_child, Rights::READ, 0),
        Err(ModelError::GrantRevoked)
    ) {
        return Err("caps_post_revoke_child");
    }
    if !matches!(
        space.admit(TaskId(0), branch_root, Rights::READ, 0),
        Err(ModelError::GrantRevoked)
    ) {
        return Err("caps_post_revoke");
    }
    if !matches!(
        space.admit(TaskId(0), sibling_child, Rights::READ, 0),
        Ok(Outcome::Admitted { .. })
    ) {
        return Err("caps_sibling_independence");
    }
    let _ = model_ok(space.reclaim_revoked())?;
    if space.pending_revocations() != 0 {
        return Err("caps_reclaim_completion");
    }
    let progress = match space.revocation_progress(receipt_id) {
        Some(progress) => progress,
        None => return Err("caps_receipt_progress"),
    };
    if progress.reclaimed_at.is_none() || progress.reclaimed_slots != 2 {
        return Err("caps_reclaim_progress");
    }
    match space.admit(TaskId(0), branch_root, Rights::READ, 0) {
        Err(ModelError::StaleGeneration) => {}
        _ => return Err("caps_reclaim_generation"),
    }
    if !matches!(
        space.admit(TaskId(0), sibling_child, Rights::READ, 0),
        Ok(Outcome::Admitted { .. })
    ) {
        return Err("caps_sibling_after_reclaim");
    }
    Ok(())
}

fn selftest_generation_retirement() -> Result<(), &'static str> {
    let bounds = Bounds {
        max_tasks: 2,
        max_slots_per_task: 3,
        max_objects: 4,
        max_grants: 8,
        max_delegation_depth: 1,
        max_endpoint_queue: 1,
        max_generation: 2,
    };
    let mut space = CapabilitySpace::new(bounds, 4).map_err(|_| "caps_init")?;
    let first = issue_root(&mut space, ObjectKind::Memory, Rights::ALL)?;
    match model_ok(space.close_handle(TaskId(0), first))? {
        Outcome::HandleClosed { retired: false } => {}
        _ => return Err("caps_generation_close"),
    }
    let second = issue_root(&mut space, ObjectKind::Memory, Rights::ALL)?;
    if second.generation.0 != 2 {
        return Err("caps_generation_bump");
    }
    match space.admit(TaskId(0), first, Rights::READ, 0) {
        Err(ModelError::StaleGeneration) => {}
        _ => return Err("caps_stale_generation"),
    }
    match model_ok(space.close_handle(TaskId(0), second))? {
        Outcome::HandleClosed { retired: true } => {}
        _ => return Err("caps_slot_retirement"),
    }
    if space.retired_slot_count() != 1 {
        return Err("caps_retired_count");
    }
    match space.admit(TaskId(0), second, Rights::READ, 0) {
        Err(ModelError::SlotRetired) => Ok(()),
        _ => Err("caps_slot_retired"),
    }
}

pub(crate) fn selftest() -> Result<(), &'static str> {
    selftest_derivation_revocation()?;
    selftest_generation_retirement()
}
