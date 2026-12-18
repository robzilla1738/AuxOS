//! Regression coverage for independent review findings in the agent service.

use auxos_agents_service::{
    AgentError, AgentService, Amounts, CapGrant, GroupConfig, HandoffBody, Lease, Rights,
    StopReason,
};

const ROOT_LIMITS: Amounts = Amounts::new(1_000_000, 1_000_000, 1_000_000, 100_000);
const ROOT_RECOVERY: Amounts = Amounts::new(1_000, 4_096, 4_096, 0);
const AGENT_LIMITS: Amounts = Amounts::new(100_000, 100_000, 100_000, 10_000);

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

fn full_group(max_agents: u8) -> GroupConfig {
    GroupConfig {
        rights_ceiling: Rights::ALL,
        max_agents,
        queue_capacity: 1,
    }
}

#[test]
fn restart_does_not_reuse_ids_or_revive_discarded_leases() {
    let mut service = must_ok(AgentService::new(ROOT_LIMITS, ROOT_RECOVERY));
    let cap_all = [CapGrant::new(1, Rights::ALL)];
    let group = must_ok(service.create_group(full_group(4), &cap_all));

    let first = must_ok(service.spawn_root_agent(group, AGENT_LIMITS, Rights::ALL, &cap_all));
    assert_eq!((first.agent, first.token), (1, 1));
    let checkpoint = must_ok(service.capture_checkpoint());

    // Mutations after the snapshot consume IDs that must never be reissued after restore.
    let discarded = must_ok(service.spawn_root_agent(group, AGENT_LIMITS, Rights::ALL, &cap_all));
    assert_eq!((discarded.agent, discarded.token), (2, 2));
    let discarded_handoff = must_ok(service.send_handoff(
        first,
        discarded.agent,
        HandoffBody::Work { job: 1, units: 1 },
    ));
    let discarded_output = must_ok(service.commit_output(discarded, 10, 0xabc));
    let discarded_group = must_ok(service.create_group(full_group(1), &cap_all));

    let restart = must_ok(service.restart_from_checkpoint(checkpoint.id));
    assert_eq!(restart.epoch, 2);

    // The discarded lease, even with the current epoch forged in, must not resolve to a new agent.
    let forged = Lease {
        epoch: service.epoch(),
        ..discarded
    };
    assert_eq!(
        must_err(service.charge_cpu(forged, 1)),
        AgentError::UnknownAgent
    );

    let replacement = must_ok(service.spawn_root_agent(group, AGENT_LIMITS, Rights::ALL, &cap_all));
    assert_ne!(replacement.agent, discarded.agent);
    assert_ne!(replacement.token, discarded.token);
    assert!(replacement.agent > discarded.agent);
    assert!(replacement.token > discarded.token);

    let replacement2 =
        must_ok(service.spawn_root_agent(group, AGENT_LIMITS, Rights::ALL, &cap_all));
    let next_handoff =
        must_ok(service.send_handoff(replacement, replacement2.agent, HandoffBody::Ack { job: 1 }));
    assert!(next_handoff > discarded_handoff);

    let next_output = must_ok(service.commit_output(replacement, 11, 0xdef));
    assert!(next_output.id > discarded_output.id);

    let next_group = must_ok(service.create_group(full_group(1), &cap_all));
    assert!(next_group > discarded_group);
    assert_eq!(must_ok(service.capture_checkpoint()).id, 2);
}

#[test]
fn stop_agent_reports_unknown_targets() {
    let mut service = must_ok(AgentService::new(ROOT_LIMITS, ROOT_RECOVERY));
    let cap_all = [CapGrant::new(1, Rights::ALL)];
    let group = must_ok(service.create_group(full_group(1), &cap_all));
    let lease = must_ok(service.spawn_root_agent(group, AGENT_LIMITS, Rights::ALL, &cap_all));
    assert_eq!(
        must_err(service.stop_agent(lease, 999, StopReason::Requested)),
        AgentError::UnknownAgent
    );
    assert!(service.agent_view(lease.agent).is_some());
}
