//! Bootstrap capability distribution, bounded queues, isolated restart, storm,
//! monotonic clock, and pending-operation ownership tests.

use auxos_kernel_caps::Rights;
use auxos_supervisor_service::{
    BootCapability, CapabilityRequest, MAX_BOOT_CAPABILITIES, MAX_OPERATIONS, MAX_SERVICES,
    OperationFailure, OperationStatus, RestartFailure, RestartPolicy, ServiceId, ServiceSpec,
    ServiceState, Supervisor, SupervisorError,
};

fn must_ok<T>(result: Result<T, SupervisorError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, SupervisorError>) -> SupervisorError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn policy(max_restarts: u8, window_ticks: u64, backoff_ticks: u64) -> RestartPolicy {
    RestartPolicy {
        max_restarts,
        window_ticks,
        backoff_ticks,
    }
}

fn spec(
    id: ServiceId,
    policy: RestartPolicy,
    queue_capacity: u8,
    capabilities: &[CapabilityRequest],
) -> ServiceSpec {
    match ServiceSpec::new(id, policy, queue_capacity, capabilities) {
        Ok(spec) => spec,
        Err(_) => unreachable!(),
    }
}

fn boot_caps() -> [BootCapability; 3] {
    [
        BootCapability {
            cap: 1,
            rights: Rights::READ
                .union(Rights::WRITE)
                .union(Rights::TRANSFER)
                .union(Rights::SIGNAL),
        },
        BootCapability {
            cap: 2,
            rights: Rights::READ.union(Rights::SIGNAL),
        },
        BootCapability {
            cap: 3,
            rights: Rights::READ,
        },
    ]
}

#[test]
fn bootstrap_distributes_attenuated_capabilities_and_drops_surplus_authority() {
    let caps = boot_caps();
    let specs = [
        spec(
            1,
            policy(2, 100, 10),
            2,
            &[
                CapabilityRequest::new(1, Rights::READ.union(Rights::TRANSFER)),
                CapabilityRequest::new(2, Rights::SIGNAL),
            ],
        ),
        spec(
            2,
            policy(2, 100, 10),
            2,
            &[CapabilityRequest::new(1, Rights::READ)],
        ),
        spec(
            3,
            policy(1, 50, 5),
            1,
            &[CapabilityRequest::new(
                2,
                Rights::READ.union(Rights::SIGNAL),
            )],
        ),
    ];
    let mut supervisor = must_ok(Supervisor::bootstrap(&caps, &specs, 100));
    assert_eq!(supervisor.now_ticks(), 100);
    assert_eq!(supervisor.supervisor_retained_rights(), Rights::NONE);
    assert_eq!(supervisor.dropped_boot_capabilities(), 1);
    assert_eq!(supervisor.service_count(), 3);
    assert_eq!(supervisor.live_handle_count(), 4);

    let h1 = must_ok(supervisor.handle_for(1, 0));
    assert_eq!(h1.generation, 1);
    let (cap, rights) = must_ok(supervisor.capability_for(1, 0));
    assert_eq!(cap, 1);
    assert_eq!(rights, Rights::READ.union(Rights::TRANSFER));
    let rights = must_ok(supervisor.validate_handle(1, h1));
    assert_eq!(rights, Rights::READ.union(Rights::TRANSFER));
    assert!(!rights.contains(Rights::WRITE));
    let h1b = must_ok(supervisor.handle_for(1, 1));
    assert_eq!(must_ok(supervisor.validate_handle(1, h1b)), Rights::SIGNAL);
    let h2 = must_ok(supervisor.handle_for(2, 0));
    assert_eq!(must_ok(supervisor.validate_handle(2, h2)), Rights::READ);
    let h3 = must_ok(supervisor.handle_for(3, 0));
    assert_eq!(
        must_ok(supervisor.validate_handle(3, h3)),
        Rights::READ.union(Rights::SIGNAL)
    );
    assert_eq!(
        must_err(supervisor.validate_handle(
            1,
            auxos_supervisor_service::ServiceHandle {
                slot: 2,
                generation: 1
            }
        )),
        SupervisorError::StaleOperation
    );
    assert_eq!(
        must_err(supervisor.validate_handle(
            1,
            auxos_supervisor_service::ServiceHandle {
                slot: 0,
                generation: 2
            }
        )),
        SupervisorError::StaleOperation
    );
    assert_eq!(
        must_err(supervisor.validate_handle(
            99,
            auxos_supervisor_service::ServiceHandle {
                slot: 0,
                generation: 1
            }
        )),
        SupervisorError::InvalidService
    );

    // Negative bootstrap validation.
    let dup_caps = [
        BootCapability {
            cap: 1,
            rights: Rights::READ,
        },
        BootCapability {
            cap: 1,
            rights: Rights::WRITE,
        },
    ];
    let one = [spec(
        1,
        policy(0, 1, 0),
        1,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&dup_caps, &one, 0)),
        SupervisorError::InvalidConfiguration
    );
    let missing = [spec(
        1,
        policy(0, 1, 0),
        1,
        &[CapabilityRequest::new(99, Rights::READ)],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&caps, &missing, 0)),
        SupervisorError::MissingBootCapability
    );
    let escalated = [spec(
        1,
        policy(0, 1, 0),
        1,
        &[CapabilityRequest::new(
            1,
            Rights::READ.union(Rights::MANAGE),
        )],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&caps, &escalated, 0)),
        SupervisorError::RightsEscalation
    );
    let duplicate_request = [spec(
        1,
        policy(0, 1, 0),
        1,
        &[
            CapabilityRequest::new(1, Rights::READ),
            CapabilityRequest::new(1, Rights::TRANSFER),
        ],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&caps, &duplicate_request, 0)),
        SupervisorError::DuplicateCapability
    );
    let mut too_many = Vec::new();
    for id in 1..=MAX_SERVICES + 1 {
        too_many.push(spec(
            id as u8,
            policy(0, 1, 0),
            1,
            &[CapabilityRequest::new(1, Rights::READ)],
        ));
    }
    assert_eq!(
        must_err(Supervisor::bootstrap(&caps, &too_many, 0)),
        SupervisorError::TooManyServices
    );
    let mut too_many_caps = Vec::new();
    for cap in 1..=MAX_BOOT_CAPABILITIES + 1 {
        too_many_caps.push(BootCapability {
            cap: cap as u16,
            rights: Rights::READ,
        });
    }
    let one_small = [spec(
        1,
        policy(0, 1, 0),
        1,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&too_many_caps, &one_small, 0)),
        SupervisorError::TooManyBootCapabilities
    );
    assert_eq!(
        must_err(ServiceSpec::new(
            1,
            policy(0, 1, 0),
            0,
            &[CapabilityRequest::new(1, Rights::READ)]
        )),
        SupervisorError::InvalidConfiguration
    );
    assert_eq!(
        must_err(ServiceSpec::new(
            1,
            policy(1, 0, 0),
            1,
            &[CapabilityRequest::new(1, Rights::READ)]
        )),
        SupervisorError::InvalidConfiguration
    );
    assert_eq!(
        must_err(Supervisor::bootstrap(
            &caps,
            &[
                spec(
                    1,
                    policy(0, 1, 0),
                    1,
                    &[CapabilityRequest::new(1, Rights::READ)]
                ),
                spec(
                    1,
                    policy(0, 1, 0),
                    1,
                    &[CapabilityRequest::new(1, Rights::READ)]
                )
            ],
            0
        )),
        SupervisorError::InvalidConfiguration
    );
    let id_zero = [spec(
        0,
        policy(0, 1, 0),
        1,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    assert_eq!(
        must_err(Supervisor::bootstrap(&caps, &id_zero, 0)),
        SupervisorError::InvalidConfiguration
    );
    let _ = &mut supervisor;
}

#[test]
fn bounded_queues_operation_table_and_lifecycle() {
    let caps = boot_caps();
    let specs = [spec(
        1,
        policy(1, 100, 10),
        2,
        &[CapabilityRequest::new(
            1,
            Rights::READ.union(Rights::TRANSFER),
        )],
    )];
    let mut supervisor = must_ok(Supervisor::bootstrap(&caps, &specs, 0));
    let op1 = must_ok(supervisor.submit_operation(1, false));
    let op2 = must_ok(supervisor.submit_operation(1, true));
    assert_eq!(op1, 1);
    assert_eq!(op2, 2);
    assert_eq!(supervisor.service_queue_len(1), Ok(2));
    assert_eq!(
        must_err(supervisor.submit_operation(1, false)),
        SupervisorError::QueueFull
    );
    let begun = must_ok(supervisor.begin_operation(1, op1));
    assert_eq!(begun.status, OperationStatus::InFlight);
    assert!(!begun.privileged);
    assert_eq!(supervisor.service_queue_len(1), Ok(1));
    let op3 = must_ok(supervisor.submit_operation(1, false));
    assert_eq!(op3, 3);
    assert_eq!(
        must_err(supervisor.complete_operation(1, op2, 7)),
        SupervisorError::StaleOperation
    );
    let queued = must_ok(supervisor.operation(op2));
    assert_eq!(queued.status, OperationStatus::Queued);
    let completed = must_ok(supervisor.complete_operation(1, op1, 42));
    assert_eq!(completed.status, OperationStatus::Completed { result: 42 });
    assert_eq!(
        must_err(supervisor.complete_operation(1, op1, 7)),
        SupervisorError::StaleOperation
    );
    let reaped = must_ok(supervisor.reap_operation(op1));
    assert_eq!(reaped.op_id, op1);
    assert_eq!(
        must_err(supervisor.operation(op1)),
        SupervisorError::UnknownOperation
    );
    assert_eq!(
        must_err(supervisor.reap_operation(op2)),
        SupervisorError::OperationNotTerminal
    );
    assert_eq!(
        must_err(supervisor.begin_operation(1, 999)),
        SupervisorError::UnknownOperation
    );
    let _ = must_ok(supervisor.begin_operation(1, op2));
    let _ = must_ok(supervisor.complete_operation(1, op2, -1));
    let _ = must_ok(supervisor.begin_operation(1, op3));
    let _ = must_ok(supervisor.complete_operation(1, op3, 0));
    assert_eq!(supervisor.active_operations(), 0);

    // Global bounded operation table: 8 rounds x 4 in-flight = 32 records.
    let specs = [spec(
        2,
        policy(1, 100, 10),
        4,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    let mut full = must_ok(Supervisor::bootstrap(&caps, &specs, 0));
    let mut round = 0usize;
    let mut last_op = 0u64;
    let mut first_op = 0u64;
    while round < MAX_OPERATIONS / 4 {
        let mut batch = [0u64; 4];
        let mut index = 0usize;
        while index < 4 {
            batch[index] = must_ok(full.submit_operation(2, index == 0));
            if round == 0 && index == 0 {
                first_op = batch[index];
            }
            index += 1;
        }
        let mut index = 0usize;
        while index < 4 {
            let _ = must_ok(full.begin_operation(2, batch[index]));
            last_op = batch[index];
            index += 1;
        }
        round += 1;
    }
    assert_eq!(full.active_operations(), MAX_OPERATIONS);
    assert_eq!(
        must_err(full.submit_operation(2, false)),
        SupervisorError::OperationLimit
    );
    let death = must_ok(full.kill_service(2));
    assert_eq!(death.pending_operations_failed, MAX_OPERATIONS as u16);
    assert_eq!(death.privileged_operations_failed, 8);
    assert_eq!(death.handles_released, 1);
    assert!(death.restart_scheduled);
    assert_eq!(full.active_operations(), 0);
    assert_eq!(
        must_ok(full.operation(last_op)).status,
        OperationStatus::Failed {
            reason: OperationFailure::ServiceDied
        }
    );
    assert_eq!(
        must_err(full.complete_operation(2, last_op, 1)),
        SupervisorError::ServiceNotRunning
    );
    let _ = must_ok(full.reap_operation(first_op));
    let restart = must_ok(full.run_due_restarts(10));
    assert_eq!(restart.restarted, 1);
    let new_op = must_ok(full.submit_operation(2, true));
    assert!(new_op > last_op);
    let _ = must_ok(full.begin_operation(2, new_op));
    let done = must_ok(full.complete_operation(2, new_op, 5));
    assert_eq!(done.status, OperationStatus::Completed { result: 5 });
    assert_eq!(done.generation, 2);
    assert_eq!(
        must_err(full.complete_operation(2, last_op, 1)),
        SupervisorError::StaleOperation
    );
    assert_eq!(
        must_err(full.begin_operation(2, last_op)),
        SupervisorError::StaleOperation
    );
    let _ = must_ok(full.reap_operation(last_op));
    assert_eq!(
        must_err(full.complete_operation(2, last_op, 1)),
        SupervisorError::UnknownOperation
    );
}

#[test]
fn kill_each_service_in_turn_restart_isolation_storm_and_monotonic_clock() {
    let caps = boot_caps();
    let specs = [
        spec(
            1,
            policy(2, 100, 10),
            2,
            &[
                CapabilityRequest::new(1, Rights::READ.union(Rights::TRANSFER)),
                CapabilityRequest::new(2, Rights::SIGNAL),
            ],
        ),
        spec(
            2,
            policy(2, 100, 10),
            2,
            &[CapabilityRequest::new(1, Rights::READ)],
        ),
        spec(
            3,
            policy(1, 50, 5),
            1,
            &[CapabilityRequest::new(
                2,
                Rights::READ.union(Rights::SIGNAL),
            )],
        ),
    ];
    let mut supervisor = must_ok(Supervisor::bootstrap(&caps, &specs, 0));
    let baseline_handles = supervisor.live_handle_count();
    assert_eq!(baseline_handles, 4);

    // Monotonic clock rejects regression without mutating clock or state.
    must_ok(supervisor.advance_clock(5));
    assert_eq!(
        must_err(supervisor.advance_clock(4)),
        SupervisorError::MonotonicRegression
    );
    assert_eq!(
        must_err(supervisor.run_due_restarts(4)),
        SupervisorError::MonotonicRegression
    );
    assert_eq!(supervisor.now_ticks(), 5);

    let mut now = 5u64;
    let mut killed = 0u32;
    let mut restarts = 0u32;
    let mut pending_failed = 0u32;
    let mut expected_rights: [Rights; 3] = [Rights::NONE; 3];
    for service_id in 1u8..=3u8 {
        let handle = must_ok(supervisor.handle_for(service_id, 0));
        expected_rights[usize::from(service_id - 1)] =
            must_ok(supervisor.validate_handle(service_id, handle));
    }
    for service_id in 1u8..=3u8 {
        let status = must_ok(supervisor.service_status(service_id));
        let ServiceState::Running { generation } = status.state else {
            unreachable!()
        };
        let cap_count = status.live_handles;
        let mut old_handles = [auxos_supervisor_service::ServiceHandle {
            slot: 0,
            generation: 0,
        }; 4];
        let mut slot = 0u8;
        while slot < cap_count {
            let handle = must_ok(supervisor.handle_for(service_id, slot));
            assert_eq!(handle.generation, generation);
            let rights = must_ok(supervisor.validate_handle(service_id, handle));
            if slot == 0 {
                expected_rights[usize::from(service_id - 1)] = rights;
            }
            old_handles[usize::from(slot)] = handle;
            slot += 1;
        }
        let privileged = must_ok(supervisor.submit_operation(service_id, true));
        let _ = must_ok(supervisor.begin_operation(service_id, privileged));
        let queued = must_ok(supervisor.submit_operation(service_id, false));
        assert_eq!(supervisor.service_queue_len(service_id), Ok(1));

        let report = must_ok(supervisor.kill_service(service_id));
        assert_eq!(report.generation, generation);
        assert_eq!(report.handles_released, cap_count);
        assert_eq!(report.pending_operations_failed, 2);
        assert_eq!(report.privileged_operations_failed, 1);
        assert!(report.restart_scheduled);
        let backoff = match service_id {
            1 | 2 => 10,
            _ => 5,
        };
        assert_eq!(report.next_restart_ticks, Some(now + backoff));
        let down = must_ok(supervisor.service_status(service_id));
        assert_eq!(
            down.state,
            ServiceState::PendingRestart {
                generation: generation + 1,
                not_before: now + backoff
            }
        );
        assert_eq!(down.live_handles, 0);
        assert_eq!(down.queue_len, 0);
        assert_eq!(
            supervisor.live_handle_count(),
            baseline_handles - usize::from(cap_count)
        );
        for old in old_handles.iter().take(usize::from(cap_count)) {
            assert_eq!(
                must_err(supervisor.validate_handle(service_id, *old)),
                SupervisorError::StaleOperation
            );
        }
        assert_eq!(
            must_ok(supervisor.operation(privileged)).status,
            OperationStatus::Failed {
                reason: OperationFailure::ServiceDied
            }
        );
        assert_eq!(
            must_ok(supervisor.operation(queued)).status,
            OperationStatus::Failed {
                reason: OperationFailure::ServiceDied
            }
        );
        assert_eq!(supervisor.active_operations(), 0);
        assert_eq!(
            must_err(supervisor.complete_operation(service_id, privileged, 1)),
            SupervisorError::ServiceNotRunning
        );
        // Early tick does not restart before backoff; due tick restarts isolated.
        must_ok(supervisor.advance_clock(now + backoff - 1));
        let early = must_ok(supervisor.run_due_restarts(now + backoff - 1));
        assert_eq!(early.restarted, 0);
        let due = must_ok(supervisor.run_due_restarts(now + backoff));
        assert_eq!(due.restarted, 1);
        assert_eq!(due.now_ticks, now + backoff);
        let up = must_ok(supervisor.service_status(service_id));
        let ServiceState::Running {
            generation: new_generation,
        } = up.state
        else {
            unreachable!()
        };
        assert_eq!(new_generation, generation + 1);
        assert_eq!(up.live_handles, cap_count);
        assert_eq!(up.total_restarts, 1);
        assert_eq!(supervisor.live_handle_count(), baseline_handles);
        let mut slot = 0u8;
        while slot < cap_count {
            let new_handle = must_ok(supervisor.handle_for(service_id, slot));
            assert_eq!(new_handle.generation, new_generation);
            let rights = must_ok(supervisor.validate_handle(service_id, new_handle));
            assert_eq!(
                rights,
                must_ok(supervisor.validate_handle(service_id, new_handle))
            );
            slot += 1;
        }
        assert_eq!(
            must_err(supervisor.validate_handle(service_id, old_handles[0])),
            SupervisorError::StaleOperation
        );
        assert_eq!(
            must_err(supervisor.complete_operation(service_id, privileged, 1)),
            SupervisorError::StaleOperation
        );
        assert_eq!(
            must_err(supervisor.begin_operation(service_id, privileged)),
            SupervisorError::StaleOperation
        );
        let fresh = must_ok(supervisor.submit_operation(service_id, true));
        assert!(fresh > queued);
        let _ = must_ok(supervisor.begin_operation(service_id, fresh));
        let done = must_ok(supervisor.complete_operation(service_id, fresh, 9));
        assert_eq!(done.status, OperationStatus::Completed { result: 9 });
        assert_eq!(done.generation, new_generation);
        let _ = must_ok(supervisor.reap_operation(privileged));
        let _ = must_ok(supervisor.reap_operation(queued));
        let _ = must_ok(supervisor.reap_operation(fresh));
        // Other services stay untouched and their handles remain valid.
        for other in 1u8..=3u8 {
            if other != service_id {
                let handle = must_ok(supervisor.handle_for(other, 0));
                let rights = must_ok(supervisor.validate_handle(other, handle));
                assert_eq!(rights, expected_rights[usize::from(other - 1)]);
            }
        }
        killed += 1;
        restarts += 1;
        pending_failed += 2;
        now += backoff;
    }
    assert_eq!(killed, 3);
    assert_eq!(restarts, 3);
    assert_eq!(pending_failed, 6);
    assert_eq!(supervisor.total_restarts(), 3);
    assert_eq!(supervisor.storm_stops(), 0);
    assert_eq!(supervisor.live_handle_count(), baseline_handles);

    // Restart storm: repeated kills inside the window quarantine the service.
    let storm_spec = [spec(
        4,
        policy(1, 100, 10),
        1,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    let mut storm = must_ok(Supervisor::bootstrap(&caps, &storm_spec, 0));
    let old_handle = must_ok(storm.handle_for(4, 0));
    let first = must_ok(storm.kill_service(4));
    assert!(first.restart_scheduled);
    assert_eq!(must_ok(storm.run_due_restarts(10)).restarted, 1);
    let second = must_ok(storm.kill_service(4));
    assert!(!second.restart_scheduled);
    assert_eq!(storm.storm_stops(), 1);
    assert_eq!(
        must_ok(storm.service_status(4)).state,
        ServiceState::Failed {
            generation: 2,
            reason: RestartFailure::RestartStorm
        }
    );
    assert_eq!(storm.live_handle_count(), 0);
    assert_eq!(
        must_err(storm.validate_handle(4, old_handle)),
        SupervisorError::StaleOperation
    );
    assert_eq!(must_ok(storm.run_due_restarts(1000)).restarted, 0);
    assert_eq!(
        must_ok(storm.service_status(4)).state,
        ServiceState::Failed {
            generation: 2,
            reason: RestartFailure::RestartStorm
        }
    );
    assert_eq!(
        must_err(storm.kill_service(4)),
        SupervisorError::ServiceNotRunning
    );
    assert_eq!(
        must_ok(storm.service_status(4)).state,
        ServiceState::Failed {
            generation: 2,
            reason: RestartFailure::RestartStorm
        }
    );

    // Restart window resets after monotonic time advances past the window.
    let window_spec = [spec(
        5,
        policy(1, 50, 5),
        1,
        &[CapabilityRequest::new(1, Rights::READ)],
    )];
    let mut windowed = must_ok(Supervisor::bootstrap(&caps, &window_spec, 0));
    let _ = must_ok(windowed.kill_service(5));
    assert_eq!(must_ok(windowed.run_due_restarts(5)).restarted, 1);
    must_ok(windowed.advance_clock(55));
    let third = must_ok(windowed.kill_service(5));
    assert!(third.restart_scheduled);
    assert_eq!(third.next_restart_ticks, Some(60));
    assert_eq!(must_ok(windowed.run_due_restarts(60)).restarted, 1);
    let fourth = must_ok(windowed.kill_service(5));
    assert!(!fourth.restart_scheduled);
    assert_eq!(windowed.total_restarts(), 2);
    assert_eq!(windowed.storm_stops(), 1);

    println!(
        "SERV_DRILL status=pass services_killed=3 restarts=3 storm_stops=2 monotonic_clock=pass pending_ops_explicit=6 handle_audit=pass"
    );
}
