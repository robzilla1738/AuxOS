//! Contract drill for agent groups, attenuation, flow control, checkpoints, restart,
//! reauthorization, typed handoffs, stop controls, and accounting reconciliation.

use auxos_agents_service::{
    AccountingAudit, AgentError, AgentService, AgentState, Amounts, CapGrant, CheckpointSummary,
    GroupConfig, HandoffBody, HandoffKind, Lease, Rights, StopReason, TaskView,
};

const ROOT_LIMITS: Amounts = Amounts::new(1_000_000, 1_000_000, 1_000_000, 100_000);
const ROOT_RECOVERY: Amounts = Amounts::new(1_000, 4_096, 4_096, 0);
const PARENT_LIMITS: Amounts = Amounts::new(100_000, 100_000, 100_000, 10_000);
const CHILD_LIMITS: Amounts = Amounts::new(50_000, 50_000, 50_000, 5_000);
const GRANDCHILD_LIMITS: Amounts = Amounts::new(20_000, 20_000, 20_000, 2_000);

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

fn full_group(queue_capacity: u8) -> GroupConfig {
    GroupConfig {
        rights_ceiling: Rights::ALL,
        max_agents: 6,
        queue_capacity,
    }
}

fn audit_ok(service: &AgentService) -> AccountingAudit {
    must_ok(service.accounting_audit())
}

fn assert_quiescent(service: &AgentService, expected_cpu: u64) {
    let audit = audit_ok(service);
    assert!(audit.balanced);
    assert!(audit.quiescent_clean);
    assert_eq!(audit.expected_cpu_ticks, expected_cpu);
    assert_eq!(audit.unexplained_cpu_ticks, 0);
    assert_eq!(audit.reconciliation.root_charged.cpu, expected_cpu);
    assert_eq!(audit.orphan_tasks, 0);
    assert_eq!(audit.reconciliation.active_tasks, 1);
    assert_eq!(audit.live_agents, 0);
    assert_eq!(audit.remaining_allocation_bytes, 0);
    assert_eq!(audit.outstanding_reserved, Amounts::zero());
}

#[test]
fn agent_lifecycle_drill() {
    let mut service = must_ok(AgentService::new(ROOT_LIMITS, ROOT_RECOVERY));
    let cap_all = [CapGrant::new(1, Rights::ALL)];
    let group = must_ok(service.create_group(full_group(2), &cap_all));

    let parent = must_ok(service.spawn_root_agent(group, PARENT_LIMITS, Rights::ALL, &cap_all));
    let child_rights = Rights::ALL.difference(Rights::MANAGE);
    let child_caps = [CapGrant::new(
        1,
        Rights::READ.union(Rights::WRITE).union(Rights::DERIVE),
    )];
    let child = must_ok(service.spawn_child_agent(parent, CHILD_LIMITS, child_rights, &child_caps));
    let grandchild_rights = child_rights.difference(Rights::REVOKE);
    let grandchild_caps = [CapGrant::new(1, Rights::READ.union(Rights::WRITE))];
    let grandchild = must_ok(service.spawn_child_agent(
        child,
        GRANDCHILD_LIMITS,
        grandchild_rights,
        &grandchild_caps,
    ));

    let parent_view = must_ok(service.agent_view(parent.agent).ok_or(()));
    let child_view = must_ok(service.agent_view(child.agent).ok_or(()));
    let grandchild_view = must_ok(service.agent_view(grandchild.agent).ok_or(()));
    assert_eq!(parent_view.parent, None);
    assert_eq!(parent_view.depth, 0);
    assert_eq!(child_view.parent, Some(parent.agent));
    assert_eq!(child_view.depth, 1);
    assert_eq!(child_view.rights, child_rights);
    assert_eq!(child_view.cap_count, 1);
    assert_eq!(grandchild_view.parent, Some(child.agent));
    assert_eq!(grandchild_view.depth, 2);
    assert_eq!(grandchild_view.rights, grandchild_rights);
    assert_eq!(grandchild_view.inbox_capacity, 2);

    // Attenuation rejects elevated rights and capabilities at the group and parent edges.
    let limited_group = must_ok(service.create_group(
        GroupConfig {
            rights_ceiling: Rights::READ.union(Rights::WRITE),
            max_agents: 2,
            queue_capacity: 1,
        },
        &[CapGrant::new(1, Rights::READ.union(Rights::WRITE))],
    ));
    assert_eq!(
        must_err(service.spawn_root_agent(
            limited_group,
            PARENT_LIMITS,
            Rights::READ.union(Rights::EXECUTE),
            &[CapGrant::new(1, Rights::READ)],
        )),
        AgentError::RightsEscalation
    );
    assert_eq!(
        must_err(service.spawn_child_agent(
            child,
            GRANDCHILD_LIMITS,
            child_rights.union(Rights::MANAGE),
            &grandchild_caps,
        )),
        AgentError::RightsEscalation
    );
    assert!(matches!(
        must_err(service.spawn_child_agent(
            child,
            GRANDCHILD_LIMITS,
            grandchild_rights,
            &[CapGrant::new(1, Rights::ALL)],
        )),
        AgentError::CapabilityEscalation
    ));

    // Accounting allocations and CPU charges are recorded through live leases.
    must_ok(service.allocate_memory(parent, 4_096));
    must_ok(service.allocate_pinned(parent, 512));
    let parent_charge = must_ok(service.charge_cpu(parent, 100));
    assert_eq!(parent_charge.direct_ticks, 100);
    must_ok(service.allocate_memory(child, 2_048));
    let child_charge = must_ok(service.charge_cpu(child, 40));
    assert_eq!(child_charge.direct_ticks, 40);
    must_ok(service.allocate_memory(grandchild, 1_024));
    must_ok(service.allocate_pinned(grandchild, 128));
    let grandchild_charge = must_ok(service.charge_cpu(grandchild, 10));
    assert_eq!(grandchild_charge.direct_ticks, 10);

    let live_audit = audit_ok(&service);
    assert!(live_audit.balanced);
    assert!(!live_audit.quiescent_clean);
    assert_eq!(live_audit.live_agents, 3);
    assert_eq!(live_audit.orphan_tasks, 0);
    assert_eq!(live_audit.unexplained_cpu_ticks, 0);
    assert_eq!(live_audit.remaining_allocation_bytes, 7_168 + 640);

    // Committed output is exactly-once per logical key.
    let committed = must_ok(service.commit_output(child, 77, 0x1234_5678));
    assert_eq!(committed.id, 1);
    assert_eq!(committed.agent, child.agent);
    assert_eq!(
        must_err(service.commit_output(child, 77, 0x1234_5678)),
        AgentError::DuplicateOutput
    );
    assert_eq!(service.committed_output_count(), 1);

    // Typed handoffs enforce capacity, preserve order, and survive drain/re-send.
    let first_id =
        must_ok(service.send_handoff(parent, child.agent, HandoffBody::Work { job: 1, units: 2 }));
    let second_id =
        must_ok(service.send_handoff(parent, child.agent, HandoffBody::Work { job: 2, units: 3 }));
    assert_eq!((first_id, second_id), (1, 2));
    assert_eq!(
        must_err(service.send_handoff(parent, child.agent, HandoffBody::Ack { job: 3 },)),
        AgentError::QueueFull
    );
    assert_eq!(service.stats().backpressure_events, 1);
    let received = must_ok(service.receive_handoff(child));
    assert_eq!(received.id, 1);
    assert_eq!(received.from, parent.agent);
    assert_eq!(received.to, child.agent);
    assert_eq!(received.from_generation, 1);
    assert_eq!(received.body.kind(), HandoffKind::Work);
    assert_eq!(received.body, HandoffBody::Work { job: 1, units: 2 });
    let third_id =
        must_ok(service.send_handoff(parent, child.agent, HandoffBody::Work { job: 3, units: 4 }));
    assert_eq!(third_id, 3);
    let result_id = must_ok(service.send_handoff(
        child,
        grandchild.agent,
        HandoffBody::Result {
            job: 1,
            digest: 0xAA,
            bytes: 64,
        },
    ));
    assert_eq!(result_id, 4);
    let result_handoff = must_ok(service.receive_handoff(grandchild));
    assert_eq!(result_handoff.body.kind(), HandoffKind::Result);
    assert_eq!(result_handoff.body.job(), 1);
    assert_eq!(service.pending_handoff_count(), 2);

    // Per-agent checkpoint captures task accounting and stream watermarks.
    let agent_checkpoint = must_ok(service.checkpoint_agent(child));
    assert_eq!(agent_checkpoint.agent, child.agent);
    assert_eq!(agent_checkpoint.generation, 1);
    assert_eq!(agent_checkpoint.epoch, 1);
    assert_eq!(agent_checkpoint.committed_outputs, 1);
    assert_eq!(agent_checkpoint.last_handoff_id, 4);
    assert_eq!(agent_checkpoint.inbox_len, 2);
    let task_view: TaskView = agent_checkpoint.task;
    assert_eq!(task_view.id, child_view.task);
    assert_eq!(task_view.charged_self.cpu, 40);
    assert_eq!(task_view.charged_self.memory, 2_048);
    let stored = must_ok(
        service
            .agent_view(child.agent)
            .and_then(|view| view.checkpoint)
            .ok_or(()),
    );
    assert_eq!(stored, agent_checkpoint);

    // Whole-service checkpoint captures all three live agents and accounting state.
    let checkpoint: CheckpointSummary = must_ok(service.capture_checkpoint());
    assert_eq!(checkpoint.id, 1);
    assert_eq!(checkpoint.epoch, 1);
    assert_eq!(checkpoint.live_agents, 3);
    assert_eq!(checkpoint.running_agents, 3);
    assert_eq!(checkpoint.interrupted_agents, 0);
    assert_eq!(checkpoint.checkpointed_agents, 1);
    assert_eq!(checkpoint.committed_outputs, 1);
    assert_eq!(checkpoint.pending_handoffs, 2);
    assert_eq!(checkpoint.active_tasks, 4);
    assert_eq!(checkpoint.total_cpu_charged, 150);

    // Restart interrupts parent and children, revokes every token, and keeps durable state.
    let restart = must_ok(service.restart_from_checkpoint(checkpoint.id));
    assert_eq!(restart.checkpoint, checkpoint.id);
    assert_eq!(restart.previous_epoch, 1);
    assert_eq!(restart.epoch, 2);
    assert_eq!(restart.interrupted_agents, 3);
    assert_eq!(restart.revoked_tokens, 3);
    assert_eq!(restart.preserved_outputs, 1);
    assert_eq!(restart.pending_handoffs, 2);
    assert_eq!(restart.checkpointed_agents, 1);
    assert!(restart.ledger_reconciled);
    assert_eq!(restart.restart_count, 1);
    assert_eq!(service.epoch(), 2);
    for id in [parent.agent, child.agent, grandchild.agent] {
        let view = must_ok(service.agent_view(id).ok_or(()));
        assert_eq!(view.state, AgentState::Interrupted);
        assert!(!view.has_authority);
        assert_eq!(view.rights, Rights::NONE);
        assert_eq!(view.cap_count, 0);
    }
    assert_eq!(
        must_ok(service.agent_view(child.agent).ok_or(())).inbox_len,
        2
    );
    assert_eq!(
        must_ok(service.agent_view(child.agent).ok_or(())).checkpoint,
        Some(agent_checkpoint)
    );

    // Every pre-restart lease is dead; even forged current-epoch leases cannot act.
    assert_eq!(
        must_err(service.charge_cpu(parent, 1)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.allocate_memory(child, 1)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.send_handoff(parent, child.agent, HandoffBody::Ack { job: 9 },)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.receive_handoff(child)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.commit_output(grandchild, 99, 1)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.checkpoint_agent(child)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.stop_agent(parent, child.agent, StopReason::Requested)),
        AgentError::StaleEpoch
    );
    let forged = Lease { epoch: 2, ..parent };
    assert_eq!(
        must_err(service.charge_cpu(forged, 1)),
        AgentError::AgentNotRunning
    );
    assert_eq!(
        must_err(service.restart_from_checkpoint(checkpoint.id)),
        AgentError::CheckpointNotFound
    );
    assert_eq!(
        must_ok(service.output_view(77).ok_or(())).agent,
        child.agent
    );

    // Explicit reauthorization restores reduced authority top-down with fresh generations.
    let reduced_parent_rights = Rights::ALL.difference(Rights::MANAGE);
    let reduced_parent_caps = [CapGrant::new(
        1,
        Rights::READ.union(Rights::WRITE).union(Rights::DERIVE),
    )];
    let parent2 = must_ok(service.reauthorize_root(
        parent.agent,
        reduced_parent_rights,
        &reduced_parent_caps,
    ));
    assert_eq!(parent2.agent, parent.agent);
    assert_eq!(parent2.generation, 2);
    assert_eq!(parent2.epoch, 2);
    assert_ne!(parent2.token, parent.token);
    assert_eq!(
        must_err(service.charge_cpu(parent, 1)),
        AgentError::StaleEpoch
    );
    let forced_old_token = Lease { epoch: 2, ..parent };
    assert_eq!(
        must_err(service.charge_cpu(forced_old_token, 1)),
        AgentError::StaleGeneration
    );
    assert_eq!(
        must_err(service.reauthorize_root(parent.agent, Rights::ALL, &reduced_parent_caps,)),
        AgentError::AgentNotInterrupted
    );
    assert_eq!(
        must_err(service.reauthorize_child(child, child.agent, Rights::ALL, &grandchild_caps)),
        AgentError::StaleEpoch
    );
    assert_eq!(
        must_err(service.reauthorize_child(
            parent2,
            child.agent,
            Rights::ALL,
            &[CapGrant::new(1, Rights::READ)],
        )),
        AgentError::RightsEscalation
    );
    assert!(matches!(
        must_err(service.reauthorize_child(
            parent2,
            child.agent,
            reduced_parent_rights,
            &[CapGrant::new(1, Rights::ALL)],
        )),
        AgentError::CapabilityEscalation
    ));
    let child2 = must_ok(service.reauthorize_child(
        parent2,
        child.agent,
        reduced_parent_rights,
        &reduced_parent_caps,
    ));
    assert_eq!(child2.generation, 2);
    assert_ne!(child2.token, child.token);
    let grandchild_rights2 = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::EXECUTE)
        .union(Rights::SIGNAL)
        .union(Rights::DERIVE);
    let grandchild2 = must_ok(service.reauthorize_child(
        child2,
        grandchild.agent,
        grandchild_rights2,
        &grandchild_caps,
    ));
    assert_eq!(grandchild2.generation, 2);
    assert_ne!(grandchild2.token, grandchild.token);

    // Pending typed handoffs remain ordered after restart and drain exactly once.
    let second = must_ok(service.receive_handoff(child2));
    assert_eq!(second.id, 2);
    assert_eq!(second.body, HandoffBody::Work { job: 2, units: 3 });
    let third = must_ok(service.receive_handoff(child2));
    assert_eq!(third.id, 3);
    assert_eq!(third.body, HandoffBody::Work { job: 3, units: 4 });
    assert_eq!(
        must_err(service.receive_handoff(child2)),
        AgentError::QueueEmpty
    );
    assert_eq!(
        must_err(service.receive_handoff(grandchild2)),
        AgentError::QueueEmpty
    );

    // Durable output key rejects duplicate commit after restart; new key commits once.
    assert_eq!(
        must_err(service.commit_output(child2, 77, 0x1234_5678)),
        AgentError::DuplicateOutput
    );
    let second_output = must_ok(service.commit_output(child2, 78, 0x8765_4321));
    assert_eq!(second_output.id, 2);
    assert_eq!(second_output.epoch, 2);
    assert_eq!(second_output.agent_generation, 2);
    assert_eq!(service.committed_output_count(), 2);
    assert_eq!(service.stats().reauthorizations, 3);
    assert_eq!(service.stats().handoffs_received, 4);

    // A checkpoint captured after reauthorization is invalidated by stop controls.
    let post_restart_checkpoint = must_ok(service.capture_checkpoint());
    assert_eq!(post_restart_checkpoint.epoch, 2);
    assert_eq!(post_restart_checkpoint.committed_outputs, 2);
    assert_eq!(post_restart_checkpoint.running_agents, 3);

    // Self-stop of the parent halts the whole subtree and reclaims all accounting.
    let stop = must_ok(service.stop_agent(parent2, parent2.agent, StopReason::Cancelled));
    assert_eq!(stop.stopped_agents, 3);
    assert_eq!(stop.revoked_tokens, 3);
    assert_eq!(stop.dropped_handoffs, 0);
    assert_eq!(stop.accounting.failed_tasks, 3);
    assert_eq!(stop.accounting.reclaimed_private_bytes, 7_168);
    assert_eq!(stop.accounting.reclaimed_pinned_bytes, 640);
    assert_eq!(stop.accounting.preserved_cpu_ticks, 150);
    assert_eq!(service.active_agent_count(), 0);
    assert_eq!(service.pending_handoff_count(), 0);

    for id in [parent.agent, child.agent, grandchild.agent] {
        assert!(service.agent_view(id).is_none());
    }
    assert_eq!(
        must_err(service.charge_cpu(child2, 1)),
        AgentError::UnknownAgent
    );
    assert_eq!(
        must_err(service.send_handoff(child2, child2.agent, HandoffBody::Cancel { job: 7 },)),
        AgentError::UnknownAgent
    );
    assert_eq!(
        must_err(service.restart_from_checkpoint(post_restart_checkpoint.id)),
        AgentError::CheckpointNotFound
    );
    assert_eq!(service.committed_output_count(), 2);
    assert!(service.output_view(78).is_some());
    assert_eq!(service.stats().dropped_handoffs, 0);
    assert_quiescent(&service, 150);

    println!(
        "AGENT_DRILL status=pass parent_child_stop=1 restart_no_revived_authority=1 duplicate_output_prevented=1 allocation_charge_reconciled=1 flow_control_typed_handoffs=1 reauthorization=1"
    );
}

#[test]
fn interrupted_stop_and_group_controls() {
    let mut service = must_ok(AgentService::new(ROOT_LIMITS, ROOT_RECOVERY));
    let group = must_ok(service.create_group(full_group(1), &[CapGrant::new(1, Rights::ALL)]));
    let parent = must_ok(service.spawn_root_agent(
        group,
        PARENT_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    let child = must_ok(service.spawn_child_agent(
        parent,
        CHILD_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    must_ok(service.allocate_memory(parent, 1_000));
    must_ok(service.allocate_memory(child, 500));
    let parent_charge = must_ok(service.charge_cpu(parent, 20));
    assert_eq!(parent_charge.requested, 20);
    let child_charge = must_ok(service.charge_cpu(child, 5));
    assert_eq!(child_charge.requested, 5);
    let queued_id =
        must_ok(service.send_handoff(parent, child.agent, HandoffBody::Work { job: 11, units: 1 }));
    assert_eq!(queued_id, 1);
    let checkpoint = must_ok(service.capture_checkpoint());
    let restart = must_ok(service.restart_from_checkpoint(checkpoint.id));
    assert_eq!(restart.interrupted_agents, 2);
    assert_eq!(restart.revoked_tokens, 2);
    assert_eq!(restart.pending_handoffs, 1);

    // Root stop controls halt interrupted parent and child, dropping queued handoffs.
    let stop = must_ok(service.stop_agent_as_root(parent.agent, StopReason::Requested));
    assert_eq!(stop.stopped_agents, 2);
    assert_eq!(stop.revoked_tokens, 0);
    assert_eq!(stop.dropped_handoffs, 1);
    assert_eq!(stop.accounting.failed_tasks, 2);
    assert_eq!(stop.accounting.reclaimed_private_bytes, 1_500);
    assert_eq!(stop.accounting.preserved_cpu_ticks, 25);
    assert_eq!(
        must_err(service.reauthorize_root(
            parent.agent,
            Rights::READ,
            &[CapGrant::new(1, Rights::READ)],
        )),
        AgentError::UnknownAgent
    );
    assert_eq!(
        must_err(service.restart_from_checkpoint(checkpoint.id)),
        AgentError::CheckpointNotFound
    );
    assert_quiescent(&service, 25);

    // Group stop cascades over multiple top-level trees and closes the group permanently.
    let root2 = must_ok(service.spawn_root_agent(
        group,
        PARENT_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    let child2 = must_ok(service.spawn_child_agent(
        root2,
        CHILD_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    let root3 = must_ok(service.spawn_root_agent(
        group,
        PARENT_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    must_ok(service.allocate_memory(root2, 300));
    must_ok(service.allocate_pinned(child2, 70));
    let root2_charge = must_ok(service.charge_cpu(root2, 9));
    assert_eq!(root2_charge.requested, 9);
    let root3_charge = must_ok(service.charge_cpu(root3, 4));
    assert_eq!(root3_charge.requested, 4);
    let queued_id = must_ok(service.send_handoff(root3, child2.agent, HandoffBody::Ack { job: 1 }));
    assert_eq!(queued_id, 2);
    let group_stop = must_ok(service.stop_group(group, StopReason::GroupStopped));
    assert_eq!(group_stop.stopped_agents, 3);
    assert_eq!(group_stop.revoked_tokens, 3);
    assert_eq!(group_stop.dropped_handoffs, 1);
    assert_eq!(group_stop.accounting.failed_tasks, 3);
    assert_eq!(group_stop.accounting.reclaimed_private_bytes, 300);
    assert_eq!(group_stop.accounting.reclaimed_pinned_bytes, 70);
    assert_eq!(group_stop.accounting.preserved_cpu_ticks, 13);
    let view = must_ok(service.group_view(group).ok_or(()));
    assert!(view.closed);
    assert_eq!(view.member_count, 0);
    assert_eq!(
        must_err(service.stop_group(group, StopReason::GroupStopped)),
        AgentError::GroupClosed
    );
    assert_eq!(
        must_err(service.spawn_root_agent(
            group,
            PARENT_LIMITS,
            Rights::READ,
            &[CapGrant::new(1, Rights::READ)],
        )),
        AgentError::GroupClosed
    );
    assert_quiescent(&service, 25 + 13);
}

#[test]
fn validation_rights_and_capacity_edges() {
    let mut service = must_ok(AgentService::new(ROOT_LIMITS, ROOT_RECOVERY));
    assert_eq!(
        must_err(service.create_group(
            GroupConfig {
                rights_ceiling: Rights::ALL,
                max_agents: 0,
                queue_capacity: 1,
            },
            &[],
        )),
        AgentError::InvalidConfiguration
    );
    assert_eq!(
        must_err(service.create_group(
            GroupConfig {
                rights_ceiling: Rights::ALL,
                max_agents: 1,
                queue_capacity: 5,
            },
            &[],
        )),
        AgentError::InvalidConfiguration
    );
    assert_eq!(
        must_err(service.create_group(
            GroupConfig {
                rights_ceiling: Rights::READ,
                max_agents: 1,
                queue_capacity: 1,
            },
            &[CapGrant::new(1, Rights::WRITE)],
        )),
        AgentError::RightsEscalation
    );
    assert_eq!(
        must_err(service.create_group(
            full_group(1),
            &[
                CapGrant::new(1, Rights::READ),
                CapGrant::new(1, Rights::WRITE)
            ],
        )),
        AgentError::DuplicateCapability
    );
    assert_eq!(
        must_err(service.create_group(
            full_group(1),
            &[
                CapGrant::new(1, Rights::READ),
                CapGrant::new(2, Rights::READ),
                CapGrant::new(3, Rights::READ),
                CapGrant::new(4, Rights::READ),
                CapGrant::new(5, Rights::READ),
            ],
        )),
        AgentError::TooManyCapabilities
    );

    let group = must_ok(service.create_group(
        GroupConfig {
            rights_ceiling: Rights::ALL,
            max_agents: 1,
            queue_capacity: 1,
        },
        &[CapGrant::new(1, Rights::READ.union(Rights::WRITE))],
    ));
    let lone = must_ok(service.spawn_root_agent(
        group,
        PARENT_LIMITS,
        Rights::READ,
        &[CapGrant::new(1, Rights::READ)],
    ));
    assert_eq!(
        must_err(service.spawn_root_agent(
            group,
            PARENT_LIMITS,
            Rights::READ,
            &[CapGrant::new(1, Rights::READ)],
        )),
        AgentError::GroupFull
    );
    assert_eq!(
        must_err(service.send_handoff(lone, lone.agent, HandoffBody::Ack { job: 1 },)),
        AgentError::MissingRight
    );
    assert_eq!(
        must_err(service.allocate_memory(lone, 10)),
        AgentError::MissingRight
    );
    assert_eq!(
        must_err(service.charge_cpu(lone, 10)),
        AgentError::MissingRight
    );
    assert_eq!(
        must_err(service.receive_handoff(lone)),
        AgentError::QueueEmpty
    );
    assert_eq!(service.group_view(42), None);
    assert_eq!(service.agent_view(42), None);
    assert!(service.output_view(42).is_none());

    let wide = must_ok(service.create_group(
        GroupConfig {
            rights_ceiling: Rights::ALL,
            max_agents: 8,
            queue_capacity: 1,
        },
        &[CapGrant::new(1, Rights::ALL)],
    ));
    let mut lease = must_ok(service.spawn_root_agent(
        wide,
        PARENT_LIMITS,
        Rights::ALL,
        &[CapGrant::new(1, Rights::ALL)],
    ));
    assert_eq!(
        must_err(service.send_handoff(lease, lease.agent, HandoffBody::Ack { job: 1 },)),
        AgentError::InvalidTarget
    );
    assert_eq!(
        must_err(service.send_handoff(lease, 999, HandoffBody::Ack { job: 1 },)),
        AgentError::UnknownAgent
    );
    let mut depth = 0u8;
    while depth < 4 {
        lease = must_ok(service.spawn_child_agent(
            lease,
            CHILD_LIMITS,
            Rights::ALL,
            &[CapGrant::new(1, Rights::ALL)],
        ));
        depth += 1;
    }
    assert_eq!(must_ok(service.agent_view(lease.agent).ok_or(())).depth, 4);
    assert_eq!(
        must_err(service.spawn_child_agent(
            lease,
            CHILD_LIMITS,
            Rights::ALL,
            &[CapGrant::new(1, Rights::ALL)],
        )),
        AgentError::MaxDepthExceeded
    );
}
