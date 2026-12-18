//! SHARE collaboration contract drill: text convergence under reorder/duplicate/partition,
//! per-person views and authorization, explicit three-way conflict reporting, local approval
//! enforcement, imported approval rejection, and pending-effect reconciliation before commit
//! ownership reassignment.

use auxos_collaboration_service::{
    ApplyOutcome, Approval, ApprovalOrigin, BranchId, BranchState, CollabError,
    CollaborationService, CrdtText, DataField, EffectResolution, EffectStatus, MAX_BRANCHES,
    MAX_DOC_OPS, MAX_TEXT_BYTES, MAX_VIEWS, OpId, Rights, TextOp, TextOpKind, ViewId,
    commit_action_digest, three_way_merge, transfer_action_digest,
};

const ALICE: u32 = 1;
const BOB: u32 = 2;
const CAROL: u32 = 3;
const DAVE: u32 = 4;
const EVE: u32 = 5;

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(inner) => inner,
        None => unreachable!(),
    }
}

fn render_text(text: &CrdtText) -> String {
    let mut buffer = [0u8; MAX_TEXT_BYTES];
    let length = must_ok(text.render(&mut buffer));
    match core::str::from_utf8(&buffer[..length]) {
        Ok(value) => value.to_string(),
        Err(_) => unreachable!(),
    }
}

fn branch_text(service: &CollaborationService, actor: u32, branch: BranchId) -> String {
    let mut buffer = [0u8; MAX_TEXT_BYTES];
    let length = must_ok(service.read_branch_text(actor, branch, &mut buffer));
    match core::str::from_utf8(&buffer[..length]) {
        Ok(value) => value.to_string(),
        Err(_) => unreachable!(),
    }
}

fn view_text(service: &CollaborationService, actor: u32, view: ViewId) -> String {
    let mut buffer = [0u8; MAX_TEXT_BYTES];
    let length = must_ok(service.view_text(actor, view, &mut buffer));
    match core::str::from_utf8(&buffer[..length]) {
        Ok(value) => value.to_string(),
        Err(_) => unreachable!(),
    }
}

fn all_ops(text: &CrdtText) -> Vec<TextOp> {
    let mut ops = Vec::new();
    for index in 0..text.operation_count() {
        if let Some(op) = text.op_at(index) {
            ops.push(op);
        }
    }
    ops
}

fn assert_field(state: &BranchState, key: &[u8], expected: &[u8]) {
    let Some(field) = state.field(key) else {
        unreachable!();
    };
    assert_eq!(field.value(), expected);
}

fn assert_branch_field(
    service: &CollaborationService,
    actor: u32,
    branch: BranchId,
    key: &[u8],
    expected: &[u8],
) {
    let Some(field) = must_ok(service.branch_field(actor, branch, key)) else {
        unreachable!();
    };
    assert_eq!(field.value(), expected);
}

fn drill_crdt_convergence() {
    let mut base = CrdtText::new(1);
    for ch in "abc".chars() {
        let index = base.visible_len();
        let _inserted = must_ok(base.local_insert(index, ch));
    }
    let base_ops = all_ops(&base);

    let mut replica_one = base.with_replica(10);
    let mut replica_two = base.with_replica(20);
    let mut replica_three = base.with_replica(30);

    let op_x = must_ok(replica_one.local_insert(1, 'X'));
    let op_delete_a = must_ok(replica_two.local_delete(0));
    let op_z = must_ok(replica_three.local_insert(3, 'Z'));

    let mut expected = CrdtText::new(99);
    for op in &base_ops {
        let _ = must_ok(expected.apply_op(op));
    }
    let _ = must_ok(expected.apply_op(&op_x));
    let _ = must_ok(expected.apply_op(&op_delete_a));
    let _ = must_ok(expected.apply_op(&op_z));
    assert_eq!(render_text(&expected), "XbcZ");

    // Duplicate delivery is idempotent and does not change text.
    assert_eq!(must_ok(expected.apply_op(&op_x)), ApplyOutcome::Duplicate);
    assert_eq!(
        must_ok(expected.apply_op(&op_delete_a)),
        ApplyOutcome::Duplicate
    );
    assert_eq!(render_text(&expected), "XbcZ");

    // Reordered delivery: delete arrives before its insert target, and child inserts arrive
    // before their origins.
    let mut reordered = CrdtText::new(101);
    for op in [op_delete_a, op_z, op_x] {
        let _ = must_ok(reordered.apply_op(&op));
    }
    for op in base_ops.iter().rev() {
        let _ = must_ok(reordered.apply_op(op));
    }
    assert_eq!(render_text(&reordered), "XbcZ");

    // Reorder plus duplicate deliveries in a different order.
    let mut shuffled = CrdtText::new(102);
    let delivery = [
        op_x,
        op_x,
        op_z,
        base_ops[2],
        op_delete_a,
        base_ops[0],
        op_z,
        base_ops[1],
        op_delete_a,
        base_ops[2],
        op_x,
        base_ops[0],
        base_ops[1],
    ];
    for op in delivery {
        let _ = must_ok(shuffled.apply_op(&op));
    }
    assert_eq!(render_text(&shuffled), "XbcZ");
    assert_eq!(reordered.visible_len(), expected.visible_len());
    assert_eq!(shuffled.visible_len(), expected.visible_len());

    // Partitioned replicas exchange operations pairwise in both directions.
    let mut left = replica_one.clone();
    let mut middle = replica_two.clone();
    let mut right = replica_three.clone();
    let left_stats = must_ok(left.merge(&middle));
    assert_eq!(left_stats.applied, 1);
    let middle_stats = must_ok(middle.merge(&replica_three));
    assert_eq!(middle_stats.applied, 1);
    let right_stats = must_ok(right.merge(&left));
    assert_eq!(right_stats.applied, 2);
    let _ = must_ok(left.merge(&replica_three));
    let _ = must_ok(middle.merge(&right));
    assert_eq!(render_text(&left), "XbcZ");
    assert_eq!(render_text(&middle), "XbcZ");
    assert_eq!(render_text(&right), "XbcZ");

    let duplicate_stats = must_ok(left.merge(&right));
    assert_eq!(duplicate_stats.applied, 0);
    assert_eq!(duplicate_stats.duplicates, right.operation_count());

    // Local sequential insert after a tombstone keeps visible position deterministic.
    let mut sequential = CrdtText::new(7);
    for ch in "abcd".chars() {
        let index = sequential.visible_len();
        let _ = must_ok(sequential.local_insert(index, ch));
    }
    let _ = must_ok(sequential.local_delete(1));
    assert_eq!(render_text(&sequential), "acd");
    let _ = must_ok(sequential.local_insert(1, 'X'));
    assert_eq!(render_text(&sequential), "aXcd");

    // Malformed operations and colliding IDs fail closed.
    let self_referential = TextOp {
        id: OpId::new(500, 9),
        kind: TextOpKind::Insert {
            origin: Some(OpId::new(500, 9)),
            ch: 'q',
        },
    };
    assert_eq!(
        must_err(expected.apply_op(&self_referential)),
        CollabError::InvalidOperation
    );
    let zero_replica = TextOp {
        id: OpId::new(1, 0),
        kind: TextOpKind::Insert {
            origin: None,
            ch: 'q',
        },
    };
    assert_eq!(
        must_err(expected.apply_op(&zero_replica)),
        CollabError::InvalidOperation
    );
    let collision = TextOp {
        id: op_x.id,
        kind: TextOpKind::Delete {
            target: base_ops[0].id,
        },
    };
    assert_eq!(
        must_err(expected.apply_op(&collision)),
        CollabError::IdCollision
    );
    let mut zero_replica_doc = CrdtText::new(0);
    assert_eq!(
        must_err(zero_replica_doc.local_insert(0, 'a')),
        CollabError::InvalidOperation
    );
    assert_eq!(
        must_err(expected.local_insert(99, 'a')),
        CollabError::InvalidIndex
    );
    let mut tiny = [0u8; 1];
    assert_eq!(
        must_err(expected.render(&mut tiny)),
        CollabError::BufferTooSmall
    );
}

fn drill_views_and_branches() {
    let mut service = CollaborationService::new();
    let branch = must_ok(service.create_branch(ALICE, "shared"));
    assert_eq!(branch, 1);
    assert_eq!(branch_text(&service, ALICE, branch), "shared");
    assert_eq!(
        must_err(service.open_view(BOB, branch)),
        CollabError::NotMember
    );
    assert_eq!(
        must_err(service.fork_branch(BOB, branch)),
        CollabError::NotMember
    );
    assert_eq!(
        must_err(service.add_member(CAROL, branch, BOB, Rights::READ)),
        CollabError::NotMember
    );

    let rights = Rights::READ.union(Rights::EDIT);
    must_ok(service.add_member(ALICE, branch, BOB, rights));
    assert_eq!(
        must_err(service.add_member(ALICE, branch, BOB, rights)),
        CollabError::MemberExists
    );
    must_ok(service.add_member(ALICE, branch, CAROL, Rights::READ));
    must_ok(service.add_member(ALICE, branch, DAVE, Rights::READ));
    assert_eq!(
        must_err(service.add_member(ALICE, branch, EVE, Rights::READ)),
        CollabError::MemberLimitReached
    );

    let alice_view = must_ok(service.open_view(ALICE, branch));
    let bob_view = must_ok(service.open_view(BOB, branch));
    assert_eq!(view_text(&service, ALICE, alice_view), "shared");
    assert_eq!(view_text(&service, BOB, bob_view), "shared");
    assert_eq!(
        must_err(service.view_text(ALICE, bob_view, &mut [0u8; MAX_TEXT_BYTES])),
        CollabError::ViewNotOwned
    );
    assert_eq!(
        must_err(service.view_insert(BOB, alice_view, 0, '!')),
        CollabError::ViewNotOwned
    );
    assert_eq!(
        must_err(service.view_delete(ALICE, bob_view, 0)),
        CollabError::ViewNotOwned
    );
    assert_eq!(
        must_err(service.view_info(ALICE, bob_view)),
        CollabError::ViewNotOwned
    );

    // Bob's personal edit stays out of Alice's view and the shared branch until synchronization.
    let _bob_op = must_ok(service.view_insert(BOB, bob_view, 6, '!'));
    assert_eq!(view_text(&service, BOB, bob_view), "shared!");
    assert_eq!(view_text(&service, ALICE, alice_view), "shared");
    assert_eq!(branch_text(&service, ALICE, branch), "shared");
    let bob_info = must_ok(service.view_info(BOB, bob_view));
    assert_eq!(bob_info.viewer, BOB);
    assert_eq!(bob_info.branch_id, branch);
    assert_eq!(bob_info.visible_len, 7);

    let receipt = must_ok(service.sync_view(BOB, bob_view));
    assert_eq!(receipt.applied_to_branch, 1);
    assert_eq!(branch_text(&service, ALICE, branch), "shared!");
    assert_eq!(view_text(&service, ALICE, alice_view), "shared");
    let _ = must_ok(service.sync_view(ALICE, alice_view));
    assert_eq!(view_text(&service, ALICE, alice_view), "shared!");

    // Partitioned views edit independently, then synchronize through the branch in both orders.
    let _bob_insert = must_ok(service.view_insert(BOB, bob_view, 7, 'B'));
    let _alice_insert = must_ok(service.view_insert(ALICE, alice_view, 0, 'A'));
    assert_eq!(view_text(&service, BOB, bob_view), "shared!B");
    assert_eq!(view_text(&service, ALICE, alice_view), "Ashared!");
    let bob_sync = must_ok(service.sync_view(BOB, bob_view));
    assert_eq!(bob_sync.applied_to_branch, 1);
    assert_eq!(branch_text(&service, ALICE, branch), "shared!B");
    let alice_sync = must_ok(service.sync_view(ALICE, alice_view));
    assert_eq!(alice_sync.applied_to_branch, 1);
    assert_eq!(view_text(&service, ALICE, alice_view), "Ashared!B");
    assert_eq!(branch_text(&service, ALICE, branch), "Ashared!B");
    let bob_resync = must_ok(service.sync_view(BOB, bob_view));
    assert_eq!(bob_resync.applied_to_branch, 0);
    assert_eq!(view_text(&service, BOB, bob_view), "Ashared!B");
    assert_eq!(branch_text(&service, ALICE, branch), "Ashared!B");

    // Duplicate synchronization is idempotent.
    let duplicate_sync = must_ok(service.sync_view(BOB, bob_view));
    assert_eq!(duplicate_sync.applied_to_branch, 0);
    assert!(duplicate_sync.duplicates > 0);

    // Bob has no MERGE right on this branch.
    let fork = must_ok(service.fork_branch(ALICE, branch));
    assert_eq!(
        must_err(service.open_view(BOB, fork)),
        CollabError::NotMember
    );
    must_ok(service.add_member(ALICE, fork, BOB, Rights::READ));
    let baseline = must_ok(service.branch_snapshot(ALICE, fork));
    assert_eq!(
        must_err(service.merge_branches(BOB, branch, fork, &baseline)),
        CollabError::InsufficientRights
    );
    assert_eq!(
        must_err(service.merge_branches(CAROL, branch, fork, &baseline)),
        CollabError::InsufficientRights
    );

    // Revocation blocks future reads and edits immediately; the owner must transfer first.
    assert_eq!(
        must_err(service.revoke_member(ALICE, branch, ALICE)),
        CollabError::OwnerMustBeTransferred
    );
    must_ok(service.revoke_member(ALICE, branch, BOB));
    assert_eq!(
        must_err(service.view_text(BOB, bob_view, &mut [0u8; MAX_TEXT_BYTES])),
        CollabError::NotMember
    );
    assert_eq!(
        must_err(service.view_insert(BOB, bob_view, 0, 'x')),
        CollabError::NotMember
    );
    assert_eq!(
        must_err(service.sync_view(BOB, bob_view)),
        CollabError::NotMember
    );
    // Fresh grants on the forked branch are independent of revocation on the source branch.
    assert_eq!(must_ok(service.branch_info(BOB, fork)).id, fork);

    // Capacity limits are explicit.
    let branch_two = must_ok(service.create_branch(ALICE, "two"));
    let branch_three = must_ok(service.create_branch(ALICE, "three"));
    assert_eq!(branch_three, MAX_BRANCHES as BranchId);
    assert_eq!(
        must_err(service.create_branch(ALICE, "five")),
        CollabError::BranchLimitReached
    );
    assert!(branch_two > branch);
    for _ in 0..(MAX_VIEWS - 2) {
        let _ = must_ok(service.open_view(ALICE, branch_two));
    }
    let extra_view = service.open_view(ALICE, branch_two);
    assert!(matches!(extra_view, Err(CollabError::ViewLimitReached)));
    assert_eq!(must_ok(service.view_info(ALICE, alice_view)).viewer, ALICE);
}

fn drill_three_way_merge() {
    let mut base = must_ok(BranchState::from_text(1, "base"));
    must_ok(base.set_field(b"title", b"Draft"));
    must_ok(base.set_field(b"mode", b"sync"));
    must_ok(base.set_field(b"obsolete", b"keep"));

    let mut ours = base.with_text_replica(2);
    let _ours_edit = must_ok(ours.text_mut().local_insert(4, '!'));
    must_ok(ours.set_field(b"title", b"Final"));
    let _removed = must_ok(ours.remove_field(b"obsolete"));
    let mut theirs = base.with_text_replica(3);
    let _theirs_edit = must_ok(theirs.text_mut().local_insert(4, '?'));
    must_ok(theirs.set_field(b"mode", b"async"));

    let clean = must_ok(three_way_merge(&base, &ours, &theirs));
    assert!(clean.is_clean());
    assert!(clean.conflicts().is_empty());
    let merged = must_some(clean.merged());
    let mut buffer = [0u8; MAX_TEXT_BYTES];
    let length = must_ok(merged.text().render(&mut buffer));
    assert_eq!(&buffer[..length], b"base?!");
    assert_field(merged, b"title", b"Final");
    assert_field(merged, b"mode", b"async");
    assert!(merged.field(b"obsolete").is_none());

    // Divergent field edits and delete/modify disagreements produce explicit conflicts.
    let mut ours_conflict = base.with_text_replica(4);
    let _ = must_ok(ours_conflict.text_mut().local_insert(4, 'A'));
    must_ok(ours_conflict.set_field(b"title", b"Mine"));
    let _removed_mode = must_ok(ours_conflict.remove_field(b"mode"));
    let mut theirs_conflict = base.with_text_replica(5);
    let _ = must_ok(theirs_conflict.text_mut().local_insert(4, 'B'));
    must_ok(theirs_conflict.set_field(b"title", b"Theirs"));
    must_ok(theirs_conflict.set_field(b"mode", b"async"));

    let conflict = must_ok(three_way_merge(&base, &ours_conflict, &theirs_conflict));
    assert!(!conflict.is_clean());
    assert!(conflict.merged().is_none());
    let report = conflict.conflicts();
    assert_eq!(report.len(), 2);
    let mut title_seen = false;
    let mut mode_seen = false;
    for index in 0..report.len() {
        let item = must_some(report.conflict(index));
        if item.key() == b"title" {
            title_seen = true;
            assert_eq!(must_some(item.base()).value(), b"Draft");
            assert_eq!(must_some(item.ours()).value(), b"Mine");
            assert_eq!(must_some(item.theirs()).value(), b"Theirs");
        }
        if item.key() == b"mode" {
            mode_seen = true;
            assert_eq!(must_some(item.base()).value(), b"sync");
            assert!(item.ours().is_none());
            assert_eq!(must_some(item.theirs()).value(), b"async");
        }
    }
    assert!(title_seen && mode_seen);

    // Field validation and limits.
    assert_eq!(
        must_err(DataField::new(b"", b"v")),
        CollabError::InvalidField
    );
    let mut full = BranchState::new(6);
    for index in 0..8u8 {
        let key = [b'k', index + 1];
        must_ok(full.set_field(&key, b"v"));
    }
    assert_eq!(
        must_err(full.set_field(b"overflow", b"v")),
        CollabError::FieldLimitReached
    );

    // Service-level merge: clean merge mutates target and advances revision; conflicts do not.
    let mut service = CollaborationService::new();
    let source = must_ok(service.create_branch(ALICE, "base"));
    let _rev = must_ok(service.set_branch_field(ALICE, source, b"title", b"Draft"));
    let target = must_ok(service.fork_branch(ALICE, source));
    let base_snapshot = must_ok(service.branch_snapshot(ALICE, target));
    let target_view = must_ok(service.open_view(ALICE, target));
    let _ = must_ok(service.view_insert(ALICE, target_view, 4, '!'));
    let _ = must_ok(service.sync_view(ALICE, target_view));
    let _rev = must_ok(service.set_branch_field(ALICE, target, b"title", b"Final"));
    let _rev = must_ok(service.set_branch_field(ALICE, source, b"mode", b"async"));
    let before_merge = must_ok(service.branch_info(ALICE, target));

    let clean_service = must_ok(service.merge_branches(ALICE, target, source, &base_snapshot));
    assert!(clean_service.is_clean());
    let after_merge = must_ok(service.branch_info(ALICE, target));
    assert_eq!(after_merge.revision, before_merge.revision + 1);
    assert_eq!(branch_text(&service, ALICE, target), "base!");
    assert_branch_field(&service, ALICE, target, b"title", b"Final");
    assert_branch_field(&service, ALICE, target, b"mode", b"async");
    assert_branch_field(&service, ALICE, source, b"title", b"Draft");

    let _rev = must_ok(service.set_branch_field(ALICE, target, b"title", b"Mine"));
    let _rev = must_ok(service.set_branch_field(ALICE, source, b"title", b"Theirs"));
    let before_conflict = must_ok(service.branch_info(ALICE, target));
    let target_text_before = branch_text(&service, ALICE, target);
    let conflict_service = must_ok(service.merge_branches(ALICE, target, source, &base_snapshot));
    assert!(!conflict_service.is_clean());
    assert_eq!(conflict_service.conflicts().len(), 1);
    assert_eq!(
        must_some(conflict_service.conflicts().conflict(0)).key(),
        b"title"
    );
    assert_eq!(
        must_ok(service.branch_info(ALICE, target)).revision,
        before_conflict.revision
    );
    assert_branch_field(&service, ALICE, target, b"title", b"Mine");
    assert_eq!(branch_text(&service, ALICE, target), target_text_before);
    assert_eq!(
        must_err(service.merge_branches(ALICE, target, target, &base_snapshot)),
        CollabError::InvalidArgument
    );
}

fn drill_commit_ownership() {
    let mut service = CollaborationService::new();
    let branch = must_ok(service.create_branch(ALICE, "doc"));
    assert_eq!(
        must_err(service.add_member(ALICE, branch, 0, Rights::READ)),
        CollabError::InvalidPrincipal
    );
    let bob_rights = Rights::READ.union(Rights::EDIT);
    must_ok(service.add_member(ALICE, branch, BOB, bob_rights));

    let info = must_ok(service.branch_info(ALICE, branch));
    assert_eq!(info.commit_owner, ALICE);
    assert_eq!(info.revision, 1);
    assert_eq!(info.pending_effects, 0);
    assert_eq!(
        must_err(service.revoke_member(ALICE, branch, ALICE)),
        CollabError::OwnerMustBeTransferred
    );

    let effect_digest = [0x5A; 32];
    let digest = commit_action_digest(branch, info.revision, &effect_digest);
    assert_eq!(
        must_err(service.grant_local_approval(BOB, branch, digest, 20, 10)),
        CollabError::ApproverUnauthorized
    );
    assert_eq!(
        must_err(service.grant_local_approval(ALICE, branch, digest, 10, 10)),
        CollabError::ApprovalExpired
    );
    let commit_approval = must_ok(service.grant_local_approval(ALICE, branch, digest, 20, 10));
    assert_eq!(commit_approval.origin(), ApprovalOrigin::Local);
    assert_eq!(commit_approval.approver(), ALICE);
    assert_eq!(commit_approval.branch_id(), branch);
    assert_eq!(commit_approval.action_digest(), digest);

    // Only the designated commit owner may commit; a failed attempt leaves approval unconsumed.
    assert_eq!(
        must_err(service.commit_external(BOB, branch, effect_digest, &commit_approval, 10)),
        CollabError::NotCommitOwner
    );
    assert_eq!(
        must_err(service.commit_external(ALICE, branch, [0x11; 32], &commit_approval, 10)),
        CollabError::ApprovalMismatch
    );

    // Imported approvals are rejected even with matching branch/digest fields.
    let imported_commit = Approval::imported(commit_approval.id(), ALICE, branch, digest, 20);
    assert_eq!(imported_commit.origin(), ApprovalOrigin::Imported);
    assert_eq!(
        must_err(service.commit_external(ALICE, branch, effect_digest, &imported_commit, 10)),
        CollabError::ImportedApprovalRejected
    );
    assert_eq!(
        must_err(service.import_approval(&imported_commit)),
        CollabError::ImportedApprovalRejected
    );
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 0);

    let transfer_digest = transfer_action_digest(branch, ALICE, BOB, info.revision);
    let imported_transfer = Approval::imported(999, ALICE, branch, transfer_digest, 20);
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, BOB, &imported_transfer, 10)),
        CollabError::ImportedApprovalRejected
    );
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, CAROL, &imported_transfer, 10)),
        CollabError::ImportedApprovalRejected
    );

    let receipt =
        must_ok(service.commit_external(ALICE, branch, effect_digest, &commit_approval, 10));
    assert_eq!(receipt.owner, ALICE);
    assert_eq!(receipt.branch_id, branch);
    assert_eq!(receipt.revision, info.revision);
    assert_eq!(receipt.commit_id, 1);
    assert_eq!(receipt.effect_id, 1);
    assert_eq!(receipt.state_digest, info.state_digest);
    assert_eq!(receipt.effect_digest, effect_digest);
    assert_eq!(
        must_err(service.commit_external(ALICE, branch, effect_digest, &commit_approval, 10)),
        CollabError::ApprovalUsed
    );
    let record = must_ok(service.commit_record(ALICE, branch, receipt.commit_id));
    assert_eq!(record.owner, ALICE);
    assert_eq!(record.revision, info.revision);
    assert_eq!(record.state_digest, info.state_digest);
    assert_eq!(record.effect_digest, effect_digest);
    assert_eq!(record.approval_id, commit_approval.id());
    let effect = must_ok(service.effect_record(ALICE, branch, receipt.effect_id));
    assert_eq!(effect.status, EffectStatus::Pending);
    assert_eq!(effect.commit_id, Some(receipt.commit_id));
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 1);
    assert_eq!(
        must_err(service.commit_record(ALICE, branch, 77)),
        CollabError::CommitNotFound
    );
    assert_eq!(
        must_err(service.effect_record(ALICE, branch, 77)),
        CollabError::EffectNotFound
    );

    // Reassignment requires reconciling pending effects and a fresh local approval.
    let current = must_ok(service.branch_info(ALICE, branch));
    assert_eq!(current.revision, info.revision);
    let transfer_digest = transfer_action_digest(branch, ALICE, BOB, current.revision);
    let transfer_approval =
        must_ok(service.grant_local_approval(ALICE, branch, transfer_digest, 20, 10));
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, CAROL, &transfer_approval, 10)),
        CollabError::NotEligibleOwner
    );
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, ALICE, &transfer_approval, 10)),
        CollabError::NotEligibleOwner
    );
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, BOB, &transfer_approval, 10)),
        CollabError::PendingEffectsUnreconciled
    );
    assert_eq!(
        must_ok(service.branch_info(ALICE, branch)).commit_owner,
        ALICE
    );
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 1);

    let reconciled = must_ok(service.reconcile_effect(
        BOB,
        branch,
        receipt.effect_id,
        EffectResolution::Committed,
    ));
    assert_eq!(
        reconciled.status,
        EffectStatus::Reconciled(EffectResolution::Committed)
    );
    assert_eq!(
        must_err(service.reconcile_effect(
            ALICE,
            branch,
            receipt.effect_id,
            EffectResolution::Failed
        )),
        CollabError::EffectAlreadyReconciled
    );
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 0);

    // The same unconsumed approval remains usable after reconciliation.
    let transfer =
        must_ok(service.transfer_commit_owner(ALICE, branch, BOB, &transfer_approval, 10));
    assert_eq!(transfer.previous_owner, ALICE);
    assert_eq!(transfer.new_owner, BOB);
    assert_eq!(transfer.revision, current.revision + 1);
    assert_eq!(transfer.approval_id, transfer_approval.id());
    let after_transfer = must_ok(service.branch_info(ALICE, branch));
    assert_eq!(after_transfer.commit_owner, BOB);
    assert_eq!(after_transfer.revision, current.revision + 1);
    assert_eq!(
        must_err(service.commit_external(ALICE, branch, effect_digest, &commit_approval, 10)),
        CollabError::NotCommitOwner
    );

    // The new owner commits externally with a fresh local approval; old approvals cannot
    // authorize the new revision's actions.
    let effect_two = [0x77; 32];
    let revision_two = after_transfer.revision;
    let digest_two = commit_action_digest(branch, revision_two, &effect_two);
    assert_eq!(
        must_err(service.commit_external(BOB, branch, effect_two, &commit_approval, 10)),
        CollabError::ApprovalMismatch
    );
    let expired_approval = must_ok(service.grant_local_approval(ALICE, branch, digest_two, 15, 10));
    assert_eq!(
        must_err(service.commit_external(BOB, branch, effect_two, &expired_approval, 16)),
        CollabError::ApprovalExpired
    );
    let approval_two = must_ok(service.grant_local_approval(ALICE, branch, digest_two, 30, 10));
    let receipt_two = must_ok(service.commit_external(BOB, branch, effect_two, &approval_two, 10));
    assert_eq!(receipt_two.owner, BOB);
    assert_eq!(receipt_two.commit_id, 2);
    assert_eq!(receipt_two.effect_id, 2);
    assert_eq!(receipt_two.revision, revision_two);
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 1);
    assert_eq!(
        must_err(service.revoke_member(ALICE, branch, BOB)),
        CollabError::OwnerMustBeTransferred
    );
    assert_eq!(
        must_err(service.transfer_commit_owner(BOB, branch, ALICE, &approval_two, 10)),
        CollabError::ApprovalMismatch
    );
}

#[test]
fn share_drill() {
    drill_crdt_convergence();
    drill_views_and_branches();
    drill_three_way_merge();
    drill_commit_ownership();
    println!(
        "SHARE_DRILL status=pass reorder=1 duplicate=1 partition=1 convergence=1 views=1 authorization=1 fresh_grants=1 three_way_clean=1 three_way_conflict=1 commit_owner=1 imported_approval_rejected=1 pending_effect_reconciled=1 ownership_transfer=1"
    );
}

#[test]
fn approvals_reject_expiry_boundary_and_imported_before_other_validation() {
    let mut service = CollaborationService::new();
    let branch = must_ok(service.create_branch(ALICE, "doc"));
    let authority = must_ok(service.branch_info(ALICE, branch));
    let effect_digest = [0x33; 32];
    let digest = commit_action_digest(branch, authority.revision, &effect_digest);
    assert_eq!(
        must_err(service.grant_local_approval(ALICE, branch, digest, 10, 10)),
        CollabError::ApprovalExpired
    );
    let approval = must_ok(service.grant_local_approval(ALICE, branch, digest, 20, 10));

    // `expires_at` is exclusive: an attempt at the expiry tick fails without consuming the
    // approval or creating commit/effect records.
    assert_eq!(
        must_err(service.commit_external(ALICE, branch, effect_digest, &approval, 20)),
        CollabError::ApprovalExpired
    );
    assert_eq!(must_ok(service.pending_effect_count(ALICE, branch)), 0);
    assert_eq!(
        must_err(service.commit_record(ALICE, branch, 1)),
        CollabError::CommitNotFound
    );
    let receipt = must_ok(service.commit_external(ALICE, branch, effect_digest, &approval, 19));
    assert_eq!(receipt.approval_id, approval.id());

    // Imported approvals are rejected before principal validation.
    let imported = Approval::imported(approval.id(), ALICE, branch, digest, 30);
    assert_eq!(
        must_err(service.commit_external(0, branch, effect_digest, &imported, 10)),
        CollabError::ImportedApprovalRejected
    );
    assert_eq!(
        must_err(service.transfer_commit_owner(0, branch, 0, &imported, 10)),
        CollabError::ImportedApprovalRejected
    );

    let _reconciled = must_ok(service.reconcile_effect(
        ALICE,
        branch,
        receipt.effect_id,
        EffectResolution::Committed,
    ));
    must_ok(service.add_member(ALICE, branch, BOB, Rights::READ.union(Rights::EDIT)));
    let transfer_digest = transfer_action_digest(branch, ALICE, BOB, authority.revision);
    let transfer_approval =
        must_ok(service.grant_local_approval(ALICE, branch, transfer_digest, 25, 10));
    assert_eq!(
        must_err(service.transfer_commit_owner(ALICE, branch, BOB, &transfer_approval, 25)),
        CollabError::ApprovalExpired
    );
    let transfer =
        must_ok(service.transfer_commit_owner(ALICE, branch, BOB, &transfer_approval, 24));
    assert_eq!(transfer.approval_id, transfer_approval.id());
}

#[test]
fn crdt_merge_is_atomic_on_id_collision_and_capacity() {
    let mut left = CrdtText::new(7);
    let _left_op = must_ok(left.local_insert(0, 'a'));
    let mut colliding = CrdtText::new(7);
    let _colliding_op = must_ok(colliding.local_insert(0, 'b'));
    let _colliding_tail = must_ok(colliding.local_insert(1, 'c'));
    assert_eq!(must_err(left.merge(&colliding)), CollabError::IdCollision);
    assert_eq!(left.operation_count(), 1);
    assert_eq!(render_text(&left), "a");

    let mut full = CrdtText::new(8);
    for _ in 0..MAX_DOC_OPS {
        let index = full.visible_len();
        let _op = must_ok(full.local_insert(index, 'x'));
    }
    let mut extra = CrdtText::new(9);
    let _extra_op = must_ok(extra.local_insert(0, 'y'));
    assert_eq!(must_err(full.merge(&extra)), CollabError::DocumentFull);
    assert_eq!(full.operation_count(), MAX_DOC_OPS);
    assert_eq!(render_text(&full).len(), MAX_DOC_OPS);

    let mut duplicate_source = CrdtText::new(99);
    for index in 0..full.operation_count() {
        let Some(op) = full.op_at(index) else {
            unreachable!();
        };
        let _ = must_ok(duplicate_source.apply_op(&op));
    }
    let stats = must_ok(full.merge(&duplicate_source));
    assert_eq!(stats.applied, 0);
    assert_eq!(stats.duplicates, MAX_DOC_OPS);
}

#[test]
fn sync_view_capacity_failure_leaves_view_and_branch_unchanged() {
    let mut service = CollaborationService::new();
    let initial = "a".repeat(81);
    let branch = must_ok(service.create_branch(ALICE, &initial));
    let view_a = must_ok(service.open_view(ALICE, branch));
    let view_b = must_ok(service.open_view(ALICE, branch));
    for _ in 0..(MAX_DOC_OPS - 81) {
        let _ = must_ok(service.view_insert(ALICE, view_a, 81, 'b'));
        let _ = must_ok(service.view_insert(ALICE, view_b, 81, 'c'));
    }
    let receipt = must_ok(service.sync_view(ALICE, view_a));
    assert_eq!(receipt.applied_to_branch, MAX_DOC_OPS - 81);
    assert_eq!(receipt.branch_revision, 2);
    let branch_after_a = branch_text(&service, ALICE, branch);
    assert_eq!(
        branch_after_a,
        format!("{initial}{}", "b".repeat(MAX_DOC_OPS - 81))
    );
    let view_b_before = view_text(&service, ALICE, view_b);
    assert_eq!(
        view_b_before,
        format!("{initial}{}", "c".repeat(MAX_DOC_OPS - 81))
    );
    let view_b_info_before = must_ok(service.view_info(ALICE, view_b));

    assert_eq!(
        must_err(service.sync_view(ALICE, view_b)),
        CollabError::DocumentFull
    );
    assert_eq!(branch_text(&service, ALICE, branch), branch_after_a);
    assert_eq!(must_ok(service.branch_info(ALICE, branch)).revision, 2);
    assert_eq!(view_text(&service, ALICE, view_b), view_b_before);
    assert_eq!(
        must_ok(service.view_info(ALICE, view_b)),
        view_b_info_before
    );
}
