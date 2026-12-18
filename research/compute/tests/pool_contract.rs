use auxos_compute_pool::{
    ACCELERATED_WORKER_ID, AuthKey, CancelNotice, CaseMode, ComputePool, DataClass,
    DataReleaseGrant, DelegationDecision, DelegationRequest, EnergyBreakdown, EnergyTotals,
    InputItem, JobId, LeaseStatus, LocalReason, MAX_ACTIVE_WORKER_JOBS, MAX_PROTOCOL_LEASE_TICKS,
    PHYSICAL_MEASUREMENT_LABEL, PRIMARY_WORKER_ID, PROTOCOL_VERSION, PhysicalMeasurement,
    PoolConfig, PoolError, Purpose, QUALIFICATION_LABEL, Qualification,
    REQUIRED_ENERGY_REDUCTION_BPS, ScopedInput, SignedCancelNotice, SignedRequest, SimulatedWorker,
    TICK_MS, WorkerDescriptor, WorkerId, WorkerPermissions, WorkerProfile, Workload, WorkloadKind,
    WorkloadSpec, cancel_mac, compute_output_digest, compute_scope_digest, compute_workload_digest,
    constant_time_eq, frozen_suite, frozen_suite_sha256, frozen_suite_workers, hmac_sha256,
    receipt_mac, request_mac, result_mac, run_frozen_suite, scope_inputs, sha256, sha256_digest,
    sign_result, validate_workload,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET_MARKER: &[u8] = b"SECRET-MARKER-DO-NOT-RELEASE";

fn expect_err<T: std::fmt::Debug>(result: Result<T, PoolError>, expected: PoolError) -> TestResult {
    match result {
        Err(actual) if actual == expected => Ok(()),
        other => Err(format!("expected {expected:?}, got {other:?}").into()),
    }
}

struct Fixture {
    pool: ComputePool,
    primary: SimulatedWorker,
    primary_key: AuthKey,
    accelerated: SimulatedWorker,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut pool = ComputePool::new(PoolConfig::fixture_default())?;
        let mut workers = frozen_suite_workers();
        if workers.len() != 2 {
            return Err("expected two fixture workers".into());
        }
        let (primary_descriptor, primary_key) = workers.remove(0);
        let (accelerated_descriptor, accelerated_key) = workers.remove(0);
        let primary = SimulatedWorker::new(primary_descriptor.clone(), primary_key)?;
        let accelerated = SimulatedWorker::new(accelerated_descriptor.clone(), accelerated_key)?;
        pool.trust_worker(primary_descriptor, primary_key)?;
        pool.trust_worker(accelerated_descriptor, accelerated_key)?;
        Ok(Self {
            pool,
            primary,
            primary_key,
            accelerated,
        })
    }
}

fn input_bytes(len: u32) -> Vec<u8> {
    vec![0x11; usize::try_from(len).unwrap_or_default()]
}

fn standard_workload(job_id: JobId, now_tick: u64) -> Workload {
    Workload {
        job_id,
        spec: WorkloadSpec {
            kind: WorkloadKind::BatchCompute,
            model_version: 3,
            work_units: 20,
            output_bytes: 1_024,
            quality_floor_bps: 9_850,
            deadline_tick: now_tick + 10_000,
            data_class: DataClass::Internal,
            purpose: Purpose::BatchCompute,
        },
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: input_bytes(2_048),
            },
            InputItem {
                id: 2,
                releasable: false,
                bytes: SECRET_MARKER.to_vec(),
            },
        ],
    }
}

fn inference_workload(job_id: JobId, now_tick: u64, work_units: u32) -> Workload {
    Workload {
        job_id,
        spec: WorkloadSpec {
            kind: WorkloadKind::Inference,
            model_version: 4,
            work_units,
            output_bytes: 1_024,
            quality_floor_bps: 9_900,
            deadline_tick: now_tick + 10_000,
            data_class: DataClass::Internal,
            purpose: Purpose::Inference,
        },
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: input_bytes(2_048),
            },
            InputItem {
                id: 2,
                releasable: false,
                bytes: SECRET_MARKER.to_vec(),
            },
        ],
    }
}

fn make_grant(
    grant_id: u64,
    workload: &Workload,
    scope: &ScopedInput,
    worker_id: WorkerId,
    now_tick: u64,
    uses: u16,
) -> DataReleaseGrant {
    DataReleaseGrant {
        grant_id,
        job_id: workload.job_id,
        worker_id,
        purpose: workload.spec.purpose,
        data_class: workload.spec.data_class,
        scope_digest: *scope.digest(),
        max_input_bytes: scope.total_bytes(),
        expires_at_tick: now_tick + 10_000,
        uses,
    }
}

fn register_grant(
    pool: &mut ComputePool,
    grant_id: u64,
    workload: &Workload,
    scope: &ScopedInput,
    worker_id: WorkerId,
    now_tick: u64,
) -> TestResult {
    let grant = make_grant(grant_id, workload, scope, worker_id, now_tick, 1);
    pool.register_data_release(grant, now_tick)?;
    Ok(())
}

fn dispatch_primary(
    fixture: &mut Fixture,
    job_id: JobId,
    grant_id: u64,
    now_tick: u64,
    lease_ttl_ticks: u64,
) -> Result<(Workload, ScopedInput, u64), Box<dyn std::error::Error>> {
    let workload = standard_workload(job_id, now_tick);
    let scope = scope_inputs(&workload, &[1])?;
    register_grant(
        &mut fixture.pool,
        grant_id,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        now_tick,
    )?;
    let receipt = fixture.pool.dispatch(
        &workload,
        &scope,
        grant_id,
        &mut fixture.primary,
        lease_ttl_ticks,
        now_tick,
    )?;
    Ok((workload, scope, receipt.lease.lease_id))
}

fn manual_request(
    worker: &SimulatedWorker,
    workload: &Workload,
    scope: &ScopedInput,
    request_id: u64,
    lease_id: u64,
    now_tick: u64,
) -> Result<DelegationRequest, Box<dyn std::error::Error>> {
    let required = worker
        .descriptor()
        .profile
        .required_ticks(workload.spec.work_units)?;
    Ok(DelegationRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        lease_id,
        job_id: workload.job_id,
        worker_id: worker.worker_id(),
        issued_at_tick: now_tick,
        expires_at_tick: now_tick + required + 1,
        deadline_tick: workload.spec.deadline_tick,
        workload_digest: compute_workload_digest(workload.job_id, &workload.spec),
        kind: workload.spec.kind,
        model_version: workload.spec.model_version,
        work_units: workload.spec.work_units,
        output_bytes: workload.spec.output_bytes,
        quality_floor_bps: workload.spec.quality_floor_bps,
        data_class: workload.spec.data_class,
        purpose: workload.spec.purpose,
        input_scope_digest: *scope.digest(),
        scoped_items: scope.items().to_vec(),
        coordinator_nonce: [0x5a; 16],
    })
}

#[test]
fn frozen_suite_report_is_pinned_simulated_and_physical_blocked() -> TestResult {
    let suite = frozen_suite();
    assert_eq!(suite.name, "auxos-pool-frozen-suite-v1");
    assert_eq!(suite.cases.len(), 12);
    assert_eq!(
        suite.digest_hex(),
        "7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d"
    );
    assert_eq!(suite.digest, frozen_suite_sha256());
    let report = run_frozen_suite()?;
    let second = run_frozen_suite()?;
    assert_eq!(report, second);
    assert_eq!(report.qualification, Qualification::Simulated);
    assert_eq!(report.qualification.as_str(), QUALIFICATION_LABEL);
    assert_eq!(report.physical_measurement, PhysicalMeasurement::Blocked);
    assert_eq!(
        report.physical_measurement.as_str(),
        PHYSICAL_MEASUREMENT_LABEL
    );
    assert_eq!(report.physical_energy_target_met, None);
    assert_eq!(
        report.required_energy_reduction_bps,
        REQUIRED_ENERGY_REDUCTION_BPS
    );
    assert_eq!(report.estimated_energy_reduction_bps, 3_589);
    assert_eq!(report.local_only.median_energy_uj, 32_700);
    assert_eq!(report.delegated.median_energy_uj, 20_962);
    assert_eq!(report.local_only.total_energy_uj, 519_600);
    assert_eq!(report.delegated.total_energy_uj, 235_595);
    assert_eq!(report.local_only.median_quality_bps, 9_920);
    assert_eq!(report.local_only.min_quality_bps, 9_920);
    assert_eq!(report.delegated.median_quality_bps, 9_960);
    assert_eq!(report.delegated.min_quality_bps, 9_920);
    assert_eq!(report.local_only.failed_attempts, 0);
    assert_eq!(report.delegated.failed_attempts, 1);
    assert_eq!(
        report.delegated.energy.upload_bytes + report.delegated.energy.download_bytes,
        58_368
    );
    assert_eq!(report.local_only.energy.transfer_bytes(), 0);
    assert!(report.local_only.energy.total_uj > 0);
    assert!(report.estimated_energy_target_met);
    assert!(report.quality_maintained);
    assert!(report.estimated_pass);
    assert_eq!(report.local_only.accepted_tasks, 12);
    assert_eq!(report.delegated.accepted_tasks, 12);

    let mut local_sum: u64 = 0;
    let mut delegated_sum: u64 = 0;
    for (case, source) in report.cases.iter().zip(suite.cases.iter()) {
        assert!(case.accepted);
        assert_eq!(case.job_id, source.job_id);
        assert_eq!(
            case.local_energy_uj,
            u64::from(source.workload.spec.work_units) * 1_200 + 300
        );
        assert_eq!(case.local_quality_bps, 9_920);
        assert!(case.delegated_quality_bps >= case.local_quality_bps);
        assert!(case.delegated_quality_bps >= source.workload.spec.quality_floor_bps);
        local_sum += case.local_energy_uj;
        delegated_sum += case.delegated_energy_uj;
    }
    assert_eq!(local_sum, report.local_only.total_energy_uj);
    assert_eq!(delegated_sum, report.delegated.total_energy_uj);
    let retry_case = report
        .cases
        .iter()
        .find(|case| case.job_id == 107)
        .ok_or("missing retry case")?;
    assert!(matches!(
        retry_case.mode,
        CaseMode::DelegatedExpiredThenLocal { .. }
    ));
    assert_eq!(retry_case.failed_attempts, 1);
    assert!(retry_case.failed_energy_uj > 0);
    assert_eq!(retry_case.download_bytes, 0);
    assert_eq!(retry_case.upload_bytes, 3_072);
    let local_reasons: Vec<(JobId, LocalReason)> = report
        .cases
        .iter()
        .filter_map(|case| match case.mode {
            CaseMode::Local { reason } => Some((case.job_id, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        local_reasons,
        vec![
            (109, LocalReason::NoMatchingGrant),
            (110, LocalReason::DeadlineUnreachable),
            (111, LocalReason::NotEnergyBeneficial),
            (112, LocalReason::NoPermittedWorker),
        ]
    );
    let delegated_count = report
        .cases
        .iter()
        .filter(|case| {
            matches!(
                case.mode,
                CaseMode::Delegated { .. } | CaseMode::DelegatedExpiredThenLocal { .. }
            )
        })
        .count();
    assert_eq!(delegated_count, 8);
    let expected_line = "POOL_DRILL status=pass_simulated estimated_energy_reduction_bps=3589 required_reduction_bps=2500 median_local_energy_uj=32700 median_delegated_energy_uj=20962 quality_maintained=true delegated_tasks=8 local_tasks=4 failed_attempts=1 transfer_bytes=58368 physical_energy=blocked physical_measurement=blocked qualification=simulated suite_sha256=7c76714fd3924aad9e2a75397ddc84a525de6724c9b632eb97fe00863f07151d";
    assert_eq!(report.drill_line(), expected_line);
    println!("{expected_line}");
    Ok(())
}

#[test]
fn sha256_hmac_and_constant_time_vectors() {
    assert_eq!(
        auxos_compute_pool::hex_encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        auxos_compute_pool::hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let hmac = hmac_sha256(&[0x0b; 20], b"Hi There");
    assert_eq!(
        auxos_compute_pool::hex_encode(&hmac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert!(constant_time_eq(b"same", b"same"));
    assert!(!constant_time_eq(b"same", b"samf"));
    assert!(!constant_time_eq(b"short", b"longer"));
    let key = AuthKey::fixture("worker-debug");
    assert_eq!(format!("{key:?}"), "AuthKey(redacted)");
    assert_ne!(key, AuthKey::fixture("worker-other"));
}

#[test]
fn scoped_inputs_only_release_selected_releasable_bytes() -> TestResult {
    let workload = standard_workload(501, 1_000);
    validate_workload(&workload)?;
    let scope = scope_inputs(&workload, &[1])?;
    assert_eq!(scope.job_id(), 501);
    assert_eq!(scope.item_ids(), &[1]);
    assert_eq!(scope.items().len(), 1);
    assert_eq!(scope.total_bytes(), 2_048);
    assert_eq!(*scope.digest(), compute_scope_digest(501, scope.items()));
    let Some(item) = scope.items().first() else {
        return Err("missing scope item".into());
    };
    assert_eq!(item.id, 1);
    assert_eq!(item.bytes, input_bytes(2_048));
    assert!(
        !item
            .bytes
            .windows(SECRET_MARKER.len())
            .any(|window| window == SECRET_MARKER)
    );

    expect_err(scope_inputs(&workload, &[]), PoolError::EmptyInputScope)?;
    expect_err(scope_inputs(&workload, &[2]), PoolError::InputNotReleasable)?;
    expect_err(scope_inputs(&workload, &[99]), PoolError::UnknownInputItem)?;
    expect_err(
        scope_inputs(&workload, &[1, 1]),
        PoolError::DuplicateInputItem,
    )?;

    let multi = Workload {
        job_id: 502,
        spec: workload.spec.clone(),
        inputs: vec![
            InputItem {
                id: 3,
                releasable: true,
                bytes: b"three".to_vec(),
            },
            InputItem {
                id: 1,
                releasable: true,
                bytes: b"one".to_vec(),
            },
        ],
    };
    let first = scope_inputs(&multi, &[3, 1])?;
    let second = scope_inputs(&multi, &[1, 3])?;
    assert_eq!(first.item_ids(), &[1, 3]);
    assert_eq!(first.items(), second.items());
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first.total_bytes(), 8);

    let duplicate_ids = Workload {
        job_id: 503,
        spec: workload.spec.clone(),
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: vec![1],
            },
            InputItem {
                id: 1,
                releasable: true,
                bytes: vec![2],
            },
        ],
    };
    expect_err(
        scope_inputs(&duplicate_ids, &[1]),
        PoolError::InvalidWorkload,
    )?;
    let bad_job = Workload {
        job_id: 0,
        spec: workload.spec.clone(),
        inputs: vec![],
    };
    expect_err(scope_inputs(&bad_job, &[1]), PoolError::InvalidWorkload)?;
    let bad_floor = Workload {
        job_id: 504,
        spec: WorkloadSpec {
            quality_floor_bps: 10_001,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    expect_err(validate_workload(&bad_floor), PoolError::InvalidWorkload)?;
    Ok(())
}

#[test]
fn scope_from_another_workload_is_rejected() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload_a = standard_workload(510, 1_000);
    let scope_a = scope_inputs(&workload_a, &[1])?;
    let mut workload_b = standard_workload(510, 1_000);
    if let Some(item) = workload_b.inputs.first_mut() {
        item.bytes = b"different payload".to_vec();
    }
    let required_scope = scope_inputs(&workload_b, &[1])?;
    register_grant(
        &mut fixture.pool,
        910,
        &workload_b,
        &required_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload_b, &scope_a, 910, &mut fixture.primary, 29, 1_000),
        PoolError::InvalidScope,
    )?;
    assert_eq!(fixture.pool.lease(1), None);
    let Some(grant) = fixture.pool.grant(910) else {
        return Err("missing grant".into());
    };
    assert_eq!(grant.remaining_uses, 1);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn local_execution_and_delegation_planning() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload = standard_workload(520, 1_000);
    let local = fixture.pool.execute_local(&workload, 1_000)?;
    assert_eq!(local.energy.local_compute_uj, 24_000);
    assert_eq!(local.energy.local_overhead_uj, 300);
    assert_eq!(local.energy.total_uj, 24_300);
    assert_eq!(local.quality_bps, 9_920);
    assert_eq!(local.required_ticks, 21);

    let tight = Workload {
        job_id: 521,
        spec: WorkloadSpec {
            deadline_tick: 1_020,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    expect_err(
        fixture.pool.execute_local(&tight, 1_000),
        PoolError::DeadlineMissed,
    )?;
    let high_quality = Workload {
        job_id: 522,
        spec: WorkloadSpec {
            quality_floor_bps: 9_921,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    expect_err(
        fixture.pool.execute_local(&high_quality, 1_000),
        PoolError::QualityBelowFloor,
    )?;

    let scope = scope_inputs(&workload, &[1])?;
    match fixture.pool.plan_delegation(&workload, &scope, 1_000)? {
        DelegationDecision::LocalOnly {
            local_energy,
            reason,
        } => {
            assert_eq!(local_energy.total_uj, 24_300);
            assert_eq!(reason, LocalReason::NoMatchingGrant);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }

    register_grant(
        &mut fixture.pool,
        920,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match fixture.pool.plan_delegation(&workload, &scope, 1_000)? {
        DelegationDecision::Delegate {
            worker_id,
            grant_id,
            lease_ttl_ticks,
            estimated_energy,
        } => {
            assert_eq!(worker_id, PRIMARY_WORKER_ID);
            assert_eq!(grant_id, 920);
            assert_eq!(lease_ttl_ticks, 29);
            assert_eq!(estimated_energy.total_uj, 7_192);
            assert_eq!(estimated_energy.local_overhead_uj, 320);
            assert_eq!(estimated_energy.local_transfer_uj, 56);
            assert_eq!(estimated_energy.remote_compute_uj, 4_800);
            assert_eq!(estimated_energy.remote_standby_uj, 1_680);
            assert_eq!(estimated_energy.remote_transfer_uj, 44);
            assert_eq!(estimated_energy.wan_transfer_uj, 292);
            assert_eq!(estimated_energy.upload_bytes, 2_048);
            assert_eq!(estimated_energy.download_bytes, 1_024);
        }
        other => return Err(format!("expected delegate, got {other:?}").into()),
    }

    let local_only_kind = Workload {
        job_id: 523,
        spec: WorkloadSpec {
            kind: WorkloadKind::LocalOnly,
            purpose: Purpose::Analysis,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    let local_only_scope = scope_inputs(&local_only_kind, &[1])?;
    register_grant(
        &mut fixture.pool,
        921,
        &local_only_kind,
        &local_only_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match fixture
        .pool
        .plan_delegation(&local_only_kind, &local_only_scope, 1_000)?
    {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::NoPermittedWorker);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }

    let quality_gate = Workload {
        job_id: 524,
        spec: WorkloadSpec {
            quality_floor_bps: 9_961,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    let quality_scope = scope_inputs(&quality_gate, &[1])?;
    register_grant(
        &mut fixture.pool,
        922,
        &quality_gate,
        &quality_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match fixture
        .pool
        .plan_delegation(&quality_gate, &quality_scope, 1_000)?
    {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::NoPermittedWorker);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }

    let too_tight_for_remote = Workload {
        job_id: 525,
        spec: WorkloadSpec {
            deadline_tick: 1_028,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    let tight_scope = scope_inputs(&too_tight_for_remote, &[1])?;
    register_grant(
        &mut fixture.pool,
        923,
        &too_tight_for_remote,
        &tight_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match fixture
        .pool
        .plan_delegation(&too_tight_for_remote, &tight_scope, 1_000)?
    {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::DeadlineUnreachable);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }

    let transfer_heavy = Workload {
        job_id: 526,
        spec: WorkloadSpec {
            work_units: 6,
            output_bytes: 32_768,
            ..workload.spec.clone()
        },
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: input_bytes(204_800),
            },
            InputItem {
                id: 2,
                releasable: false,
                bytes: SECRET_MARKER.to_vec(),
            },
        ],
    };
    let heavy_scope = scope_inputs(&transfer_heavy, &[1])?;
    register_grant(
        &mut fixture.pool,
        924,
        &transfer_heavy,
        &heavy_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match fixture
        .pool
        .plan_delegation(&transfer_heavy, &heavy_scope, 1_000)?
    {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::NotEnergyBeneficial);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }

    let inference = inference_workload(527, 1_000, 80);
    let inference_scope = scope_inputs(&inference, &[1])?;
    register_grant(
        &mut fixture.pool,
        925,
        &inference,
        &inference_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    register_grant(
        &mut fixture.pool,
        926,
        &inference,
        &inference_scope,
        ACCELERATED_WORKER_ID,
        1_000,
    )?;
    match fixture
        .pool
        .plan_delegation(&inference, &inference_scope, 1_000)?
    {
        DelegationDecision::Delegate {
            worker_id,
            grant_id,
            lease_ttl_ticks,
            estimated_energy,
        } => {
            assert_eq!(worker_id, ACCELERATED_WORKER_ID);
            assert_eq!(grant_id, 926);
            assert_eq!(lease_ttl_ticks, 93);
            assert_eq!(estimated_energy.total_uj, 21_358);
        }
        other => return Err(format!("expected delegate, got {other:?}").into()),
    }

    let _revoked = fixture.pool.revoke_worker(PRIMARY_WORKER_ID, 1_000)?;
    match fixture.pool.plan_delegation(&workload, &scope, 1_000)? {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::NoPermittedWorker);
        }
        other => return Err(format!("expected local, got {other:?}").into()),
    }
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn dispatch_authenticates_receipts_scopes_inputs_and_consumes_grant() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload = standard_workload(530, 1_000);
    let scope = scope_inputs(&workload, &[1])?;
    register_grant(
        &mut fixture.pool,
        930,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    let receipt = fixture
        .pool
        .dispatch(&workload, &scope, 930, &mut fixture.primary, 29, 1_000)?;
    let lease = &receipt.lease;
    assert_eq!(lease.lease_id, 1);
    assert_eq!(lease.request_id, 1);
    assert_eq!(lease.job_id, 530);
    assert_eq!(lease.worker_id, PRIMARY_WORKER_ID);
    assert_eq!(lease.grant_id, 930);
    assert_eq!(lease.input_scope_digest, *scope.digest());
    assert_eq!(lease.input_bytes, 2_048);
    assert_eq!(lease.output_bytes, 1_024);
    assert_eq!(lease.required_ticks, 28);
    assert_eq!(lease.granted_at_tick, 1_000);
    assert_eq!(lease.expires_at_tick, 1_029);
    assert_eq!(lease.hard_expires_at_tick, 1_500);
    assert_eq!(lease.deadline_tick, 11_000);
    assert_eq!(lease.status, LeaseStatus::Active);
    assert_eq!(lease.ended_at_tick, None);
    assert_eq!(lease.energy, None);
    assert_eq!(
        receipt.worker_receipt.receipt.protocol_version,
        PROTOCOL_VERSION
    );
    assert_eq!(receipt.worker_receipt.receipt.request_id, 1);
    assert_eq!(receipt.worker_receipt.receipt.lease_id, 1);
    assert_eq!(receipt.worker_receipt.receipt.worker_id, PRIMARY_WORKER_ID);
    assert_eq!(receipt.worker_receipt.receipt.accepted_at_tick, 1_000);
    assert!(constant_time_eq(
        &receipt_mac(&fixture.primary_key, &receipt.worker_receipt.receipt),
        &receipt.worker_receipt.mac
    ));
    let Some(grant) = fixture.pool.grant(930) else {
        return Err("missing grant".into());
    };
    assert_eq!(grant.remaining_uses, 0);
    assert_eq!(fixture.pool.ledger().dispatches, 1);
    assert_eq!(fixture.pool.active_lease_count(), 1);
    assert_eq!(fixture.primary.active_job_count(), 1);
    let Some(received) = fixture.primary.received_items(1) else {
        return Err("missing received items".into());
    };
    assert_eq!(received, scope.items());
    assert_eq!(received.len(), 1);
    assert_eq!(received.first().map(|item| item.id), Some(1));
    assert!(!received.iter().any(|item| {
        item.bytes
            .windows(SECRET_MARKER.len())
            .any(|window| window == SECRET_MARKER)
    }));
    fixture.pool.verify_invariants()?;

    let missing = standard_workload(531, 1_000);
    let missing_scope = scope_inputs(&missing, &[1])?;
    expect_err(
        fixture.pool.dispatch(
            &missing,
            &missing_scope,
            999,
            &mut fixture.primary,
            29,
            1_000,
        ),
        PoolError::DataReleaseMissing,
    )?;

    let wrong_worker = standard_workload(532, 1_000);
    let wrong_scope = scope_inputs(&wrong_worker, &[1])?;
    register_grant(
        &mut fixture.pool,
        932,
        &wrong_worker,
        &wrong_scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    let wrong_key_worker = SimulatedWorker::new(
        fixture.primary.descriptor().clone(),
        AuthKey::fixture("wrong-worker-key"),
    )?;
    let mut wrong_key_worker = wrong_key_worker;
    expect_err(
        fixture.pool.dispatch(
            &wrong_worker,
            &wrong_scope,
            932,
            &mut wrong_key_worker,
            29,
            1_000,
        ),
        PoolError::AuthenticationFailed,
    )?;
    let Some(grant) = fixture.pool.grant(932) else {
        return Err("missing grant".into());
    };
    assert_eq!(grant.remaining_uses, 1);
    let mut mismatched_descriptor = fixture.primary.descriptor().clone();
    mismatched_descriptor.profile.compute_uj_per_unit += 1;
    let mut mismatched_worker = SimulatedWorker::new(mismatched_descriptor, fixture.primary_key)?;
    expect_err(
        fixture.pool.dispatch(
            &wrong_worker,
            &wrong_scope,
            932,
            &mut mismatched_worker,
            29,
            1_000,
        ),
        PoolError::WorkerDescriptorMismatch,
    )?;
    assert_eq!(fixture.pool.active_lease_count(), 1);
    assert_eq!(fixture.pool.ledger().dispatches, 1);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn data_release_grant_bindings_deny_incorrect_release() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload = standard_workload(540, 1_000);
    let scope = scope_inputs(&workload, &[1])?;

    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 999, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseMissing,
    )?;
    let mut grant = make_grant(940, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.job_id += 1;
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 940, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseJobMismatch,
    )?;

    let mut grant = make_grant(941, &workload, &scope, ACCELERATED_WORKER_ID, 1_000, 1);
    fixture.pool.register_data_release(grant.clone(), 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 941, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseWorkerMismatch,
    )?;
    grant.grant_id = 942;
    grant.worker_id = PRIMARY_WORKER_ID;
    grant.purpose = Purpose::Render;
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 942, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleasePurposeMismatch,
    )?;

    let mut grant = make_grant(943, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.data_class = DataClass::Public;
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 943, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseClassMismatch,
    )?;

    let mut grant = make_grant(944, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.scope_digest = [0x99; 32];
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 944, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseScopeMismatch,
    )?;

    let mut grant = make_grant(945, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.max_input_bytes = scope.total_bytes() - 1;
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 945, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseSizeExceeded,
    )?;

    let mut grant = make_grant(946, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.expires_at_tick = 1_005;
    fixture.pool.register_data_release(grant, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 946, &mut fixture.primary, 29, 1_005),
        PoolError::DataReleaseExpired,
    )?;

    let mut grant = make_grant(947, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    grant.uses = 0;
    expect_err(
        fixture.pool.register_data_release(grant, 1_000),
        PoolError::InvalidGrant,
    )?;
    let mut expired_grant = make_grant(948, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    expired_grant.expires_at_tick = 1_000;
    expect_err(
        fixture.pool.register_data_release(expired_grant, 1_000),
        PoolError::InvalidGrant,
    )?;
    let duplicate = make_grant(940, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    expect_err(
        fixture.pool.register_data_release(duplicate, 1_000),
        PoolError::DataReleaseAlreadyExists,
    )?;

    register_grant(
        &mut fixture.pool,
        949,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    let _lease = fixture
        .pool
        .dispatch(&workload, &scope, 949, &mut fixture.primary, 29, 1_000)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 949, &mut fixture.primary, 29, 1_000),
        PoolError::DataReleaseExhausted,
    )?;

    register_grant(
        &mut fixture.pool,
        950,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    let _revoked = fixture.pool.revoke_data_release(950, 1_001)?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 950, &mut fixture.primary, 29, 1_001),
        PoolError::DataReleaseRevoked,
    )?;
    assert_eq!(
        fixture.pool.lease(1).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn permissions_and_machine_bounds_fail_closed() -> TestResult {
    let mut fixture = Fixture::new()?;
    let base = standard_workload(550, 1_000);
    let base_scope = scope_inputs(&base, &[1])?;

    let local_only = Workload {
        job_id: 551,
        spec: WorkloadSpec {
            kind: WorkloadKind::LocalOnly,
            ..base.spec.clone()
        },
        inputs: base.inputs.clone(),
    };
    let scope = scope_inputs(&local_only, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&local_only, &scope, 1, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerNotPermitted,
    )?;

    let private = Workload {
        job_id: 552,
        spec: WorkloadSpec {
            data_class: DataClass::Private,
            ..base.spec.clone()
        },
        inputs: base.inputs.clone(),
    };
    let scope = scope_inputs(&private, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&private, &scope, 1, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerNotPermitted,
    )?;

    let big_input = Workload {
        job_id: 553,
        spec: WorkloadSpec {
            deadline_tick: 11_000,
            ..base.spec.clone()
        },
        inputs: vec![
            InputItem {
                id: 1,
                releasable: true,
                bytes: input_bytes(262_145),
            },
            InputItem {
                id: 2,
                releasable: false,
                bytes: SECRET_MARKER.to_vec(),
            },
        ],
    };
    let scope = scope_inputs(&big_input, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&big_input, &scope, 1, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerInputLimit,
    )?;

    let big_output = Workload {
        job_id: 554,
        spec: WorkloadSpec {
            output_bytes: 65_537,
            ..base.spec.clone()
        },
        inputs: base.inputs.clone(),
    };
    let scope = scope_inputs(&big_output, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&big_output, &scope, 1, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerOutputLimit,
    )?;

    let too_much_work = Workload {
        job_id: 555,
        spec: WorkloadSpec {
            work_units: 501,
            ..base.spec.clone()
        },
        inputs: base.inputs.clone(),
    };
    let scope = scope_inputs(&too_much_work, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&too_much_work, &scope, 1, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerWorkLimit,
    )?;

    let too_high_quality = Workload {
        job_id: 556,
        spec: WorkloadSpec {
            quality_floor_bps: 9_961,
            ..base.spec.clone()
        },
        inputs: base.inputs.clone(),
    };
    let scope = scope_inputs(&too_high_quality, &[1])?;
    expect_err(
        fixture.pool.dispatch(
            &too_high_quality,
            &scope,
            1,
            &mut fixture.primary,
            29,
            1_000,
        ),
        PoolError::WorkerQualityUnsupported,
    )?;

    let mut untrusted_descriptor = fixture.primary.descriptor().clone();
    untrusted_descriptor.worker_id = 77;
    let mut untrusted = SimulatedWorker::new(untrusted_descriptor, AuthKey::fixture("untrusted"))?;
    expect_err(
        fixture
            .pool
            .dispatch(&base, &base_scope, 1, &mut untrusted, 29, 1_000),
        PoolError::UnknownWorker,
    )?;

    let invalid_descriptor = WorkerDescriptor {
        worker_id: 0,
        profile: WorkerProfile {
            compute_uj_per_unit: 1,
            ticks_per_unit: 1,
            setup_ticks: 0,
            standby_mw: 0,
            transfer_nj_per_byte: 0,
            quality_bps: 9_000,
        },
        permissions: WorkerPermissions {
            allowed_kinds: vec![WorkloadKind::Inference],
            max_data_class: DataClass::Public,
            max_input_bytes: 1,
            max_output_bytes: 1,
            max_work_units: 1,
        },
    };
    expect_err(
        fixture
            .pool
            .trust_worker(invalid_descriptor.clone(), AuthKey::fixture("x")),
        PoolError::InvalidWorkerDescriptor,
    )?;
    expect_err(
        SimulatedWorker::new(invalid_descriptor, AuthKey::fixture("x")),
        PoolError::InvalidWorkerDescriptor,
    )?;
    expect_err(
        fixture.pool.trust_worker(
            fixture.primary.descriptor().clone(),
            AuthKey::fixture("duplicate"),
        ),
        PoolError::WorkerAlreadyTrusted,
    )?;
    expect_err(
        fixture.pool.trust_worker(
            {
                let mut descriptor = fixture.primary.descriptor().clone();
                descriptor.worker_id = 88;
                descriptor
            },
            AuthKey::from_bytes([0u8; 32]),
        ),
        PoolError::InvalidKey,
    )?;
    assert_eq!(fixture.pool.ledger().dispatches, 0);
    assert_eq!(fixture.pool.lease(1), None);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn leases_are_bounded_with_heartbeats_and_expiry() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload = standard_workload(560, 1_000);
    let scope = scope_inputs(&workload, &[1])?;
    register_grant(
        &mut fixture.pool,
        960,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 960, &mut fixture.primary, 0, 1_000),
        PoolError::LeaseBoundExceeded,
    )?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 960, &mut fixture.primary, 501, 1_000),
        PoolError::LeaseBoundExceeded,
    )?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 960, &mut fixture.primary, 28, 1_000),
        PoolError::LeaseTooShort,
    )?;
    let Some(grant) = fixture.pool.grant(960) else {
        return Err("missing grant".into());
    };
    assert_eq!(grant.remaining_uses, 1);
    assert_eq!(fixture.pool.active_lease_count(), 0);

    let receipt = fixture
        .pool
        .dispatch(&workload, &scope, 960, &mut fixture.primary, 29, 1_000)?;
    let lease_id = receipt.lease.lease_id;
    assert_eq!(receipt.lease.expires_at_tick, 1_029);
    assert_eq!(receipt.lease.hard_expires_at_tick, 1_500);
    expect_err(
        fixture.pool.heartbeat(lease_id, 1_010, 0),
        PoolError::InvalidRenewal,
    )?;
    expect_err(
        fixture.pool.heartbeat(lease_id, 999, 10),
        PoolError::TimeRegression,
    )?;
    expect_err(
        fixture.pool.heartbeat(lease_id, 1_010, 501),
        PoolError::LeaseBoundExceeded,
    )?;
    let renewed = fixture.pool.heartbeat(lease_id, 1_010, 10)?;
    assert_eq!(renewed.expires_at_tick, 1_039);
    assert_eq!(renewed.last_heartbeat_tick, 1_010);
    assert_eq!(renewed.renew_count, 1);
    expect_err(
        fixture.pool.heartbeat(lease_id, 1_009, 10),
        PoolError::TimeRegression,
    )?;
    let capped = fixture.pool.heartbeat(lease_id, 1_011, 500)?;
    assert_eq!(capped.expires_at_tick, 1_500);
    assert_eq!(capped.renew_count, 2);
    expect_err(
        fixture.pool.heartbeat(lease_id, 1_012, 1),
        PoolError::LeaseBoundExceeded,
    )?;
    let Some(after_cap) = fixture.pool.lease(lease_id) else {
        return Err("missing lease".into());
    };
    assert_eq!(after_cap.renew_count, 2);
    assert_eq!(after_cap.expires_at_tick, 1_500);
    expect_err(
        fixture.pool.heartbeat(lease_id, 1_500, 1),
        PoolError::LeaseExpired,
    )?;
    let Some(expired) = fixture.pool.lease(lease_id) else {
        return Err("missing lease".into());
    };
    assert_eq!(expired.status, LeaseStatus::Expired);
    assert_eq!(expired.ended_at_tick, Some(1_500));
    assert_eq!(fixture.pool.ledger().expired_leases, 1);

    let (_, _, renew_limit_lease) = dispatch_primary(&mut fixture, 561, 961, 2_000, 29)?;
    for step in 0..4 {
        let renewed = fixture
            .pool
            .heartbeat(renew_limit_lease, 2_001 + step, 50)?;
        assert_eq!(renewed.renew_count, u16::try_from(step + 1).unwrap_or(0));
    }
    expect_err(
        fixture.pool.heartbeat(renew_limit_lease, 2_006, 50),
        PoolError::RenewalLimitExceeded,
    )?;

    let deadline_workload = Workload {
        job_id: 562,
        spec: WorkloadSpec {
            deadline_tick: 3_035,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    let deadline_scope = scope_inputs(&deadline_workload, &[1])?;
    register_grant(
        &mut fixture.pool,
        962,
        &deadline_workload,
        &deadline_scope,
        PRIMARY_WORKER_ID,
        3_000,
    )?;
    let deadline_receipt = fixture.pool.dispatch(
        &deadline_workload,
        &deadline_scope,
        962,
        &mut fixture.primary,
        29,
        3_000,
    )?;
    assert_eq!(deadline_receipt.lease.hard_expires_at_tick, 3_035);
    assert_eq!(deadline_receipt.lease.expires_at_tick, 3_029);
    let extended = fixture
        .pool
        .heartbeat(deadline_receipt.lease.lease_id, 3_010, 100)?;
    assert_eq!(extended.expires_at_tick, 3_035);
    expect_err(
        fixture
            .pool
            .heartbeat(deadline_receipt.lease.lease_id, 3_011, 100),
        PoolError::LeaseBoundExceeded,
    )?;

    let grant_capped_workload = Workload {
        job_id: 563,
        spec: WorkloadSpec {
            deadline_tick: 5_000,
            ..workload.spec.clone()
        },
        inputs: workload.inputs.clone(),
    };
    let grant_capped_scope = scope_inputs(&grant_capped_workload, &[1])?;
    let mut grant = make_grant(
        963,
        &grant_capped_workload,
        &grant_capped_scope,
        PRIMARY_WORKER_ID,
        4_000,
        1,
    );
    grant.expires_at_tick = 4_040;
    fixture.pool.register_data_release(grant, 4_000)?;
    let grant_receipt = fixture.pool.dispatch(
        &grant_capped_workload,
        &grant_capped_scope,
        963,
        &mut fixture.primary,
        29,
        4_000,
    )?;
    assert_eq!(grant_receipt.lease.hard_expires_at_tick, 4_040);
    assert_eq!(grant_receipt.lease.expires_at_tick, 4_029);
    let grant_extended = fixture
        .pool
        .heartbeat(grant_receipt.lease.lease_id, 4_010, 100)?;
    assert_eq!(grant_extended.expires_at_tick, 4_040);
    expect_err(
        fixture
            .pool
            .heartbeat(grant_receipt.lease.lease_id, 4_011, 10),
        PoolError::LeaseBoundExceeded,
    )?;

    const {
        assert!(MAX_PROTOCOL_LEASE_TICKS > 1_000);
    }
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn cancellation_records_failed_energy_and_stops_late_results() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, lease_id) = dispatch_primary(&mut fixture, 570, 970, 1_000, 29)?;
    let transition = fixture.pool.cancel_lease(
        lease_id,
        1_010,
        auxos_compute_pool::CancelReason::OwnerCancelled,
    )?;
    assert_eq!(transition.lease.status, LeaseStatus::Cancelled);
    assert_eq!(transition.lease.ended_at_tick, Some(1_010));
    assert_eq!(
        transition.energy,
        EnergyBreakdown {
            local_compute_uj: 0,
            local_overhead_uj: 200,
            local_transfer_uj: 37,
            remote_compute_uj: 1_680,
            remote_standby_uj: 600,
            remote_transfer_uj: 29,
            wan_transfer_uj: 195,
            upload_bytes: 2_048,
            download_bytes: 0,
            total_uj: 2_741,
        }
    );
    let Some(notice) = transition.cancel_notice else {
        return Err("missing cancel notice".into());
    };
    assert_eq!(cancel_mac(&fixture.primary_key, &notice.notice), notice.mac);
    assert_eq!(notice.notice.lease_id, lease_id);
    assert_eq!(notice.notice.issued_at_tick, 1_010);
    assert_eq!(
        notice.notice.reason,
        auxos_compute_pool::CancelReason::OwnerCancelled
    );
    fixture.primary.receive_cancel(&notice)?;
    assert_eq!(fixture.primary.active_job_count(), 0);
    expect_err(
        fixture.primary.finish(lease_id, 1_028),
        PoolError::WorkerJobCancelled,
    )?;
    let ledger = fixture.pool.ledger();
    assert_eq!(ledger.cancelled_leases, 1);
    assert_eq!(ledger.failed_attempts, 1);
    assert_eq!(ledger.failed_energy.total_uj, 2_741);
    assert_eq!(ledger.accepted_results, 0);
    expect_err(
        fixture.pool.cancel_lease(
            lease_id,
            1_011,
            auxos_compute_pool::CancelReason::OwnerCancelled,
        ),
        PoolError::LeaseCancelled,
    )?;
    expect_err(
        fixture
            .pool
            .cancel_lease(999, 1_011, auxos_compute_pool::CancelReason::OwnerCancelled),
        PoolError::LeaseNotFound,
    )?;

    let (_, _, second_lease) = dispatch_primary(&mut fixture, 571, 971, 1_000, 29)?;
    let _cancel_second = fixture.pool.cancel_lease(
        second_lease,
        1_010,
        auxos_compute_pool::CancelReason::OwnerCancelled,
    )?;
    let signed = fixture.primary.finish(second_lease, 1_028)?;
    expect_err(
        fixture.pool.complete_job(&signed, 1_028),
        PoolError::LeaseCancelled,
    )?;
    assert_eq!(fixture.pool.ledger().failed_attempts, 2);

    let (_, _, future_lease) = dispatch_primary(&mut fixture, 572, 972, 2_000, 29)?;
    expect_err(
        fixture.pool.cancel_lease(
            future_lease,
            1_999,
            auxos_compute_pool::CancelReason::OwnerCancelled,
        ),
        PoolError::TimeRegression,
    )?;
    assert_eq!(
        fixture.pool.lease(future_lease).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    expect_err(
        fixture.pool.cancel_lease(
            future_lease,
            2_029,
            auxos_compute_pool::CancelReason::OwnerCancelled,
        ),
        PoolError::LeaseExpired,
    )?;
    assert_eq!(
        fixture.pool.lease(future_lease).map(|lease| lease.status),
        Some(LeaseStatus::Expired)
    );
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn sweep_expires_only_due_leases_and_delivers_notices() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, first) = dispatch_primary(&mut fixture, 580, 980, 3_000, 29)?;
    let (_, _, second) = dispatch_primary(&mut fixture, 581, 981, 3_000, 40)?;
    let sweep_early = fixture.pool.sweep_expired(3_028)?;
    assert!(sweep_early.expired.is_empty());
    assert_eq!(sweep_early.failed_energy_uj, 0);
    let sweep_first = fixture.pool.sweep_expired(3_029)?;
    assert_eq!(sweep_first.expired.len(), 1);
    let Some(first_transition) = sweep_first.expired.first() else {
        return Err("missing transition".into());
    };
    assert_eq!(first_transition.lease.lease_id, first);
    assert_eq!(first_transition.lease.status, LeaseStatus::Expired);
    assert_eq!(first_transition.lease.ended_at_tick, Some(3_029));
    let Some(notice) = &first_transition.cancel_notice else {
        return Err("missing notice".into());
    };
    assert_eq!(
        notice.notice.reason,
        auxos_compute_pool::CancelReason::LeaseExpired
    );
    fixture.primary.receive_cancel(notice)?;
    assert_eq!(
        fixture.pool.lease(second).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    let sweep_second = fixture.pool.sweep_expired(3_040)?;
    assert!(sweep_second.expired.len() == 1);
    let Some(second_transition) = sweep_second.expired.first() else {
        return Err("missing transition".into());
    };
    assert_eq!(second_transition.lease.lease_id, second);
    assert_eq!(second_transition.lease.status, LeaseStatus::Expired);
    let Some(notice) = &second_transition.cancel_notice else {
        return Err("missing notice".into());
    };
    fixture.primary.receive_cancel(notice)?;
    assert_eq!(fixture.primary.active_job_count(), 0);
    assert_eq!(fixture.pool.active_lease_count(), 0);
    assert_eq!(fixture.pool.ledger().expired_leases, 2);
    assert_eq!(fixture.pool.ledger().failed_attempts, 2);
    assert!(fixture.pool.ledger().failed_energy.total_uj > 0);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn worker_revocation_cancels_only_that_workers_leases() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (job_a, scope_a, lease_a) = dispatch_primary(&mut fixture, 590, 990, 1_000, 29)?;
    let _ = (job_a, scope_a);
    let accelerated_workload = inference_workload(591, 1_000, 20);
    let accelerated_scope = scope_inputs(&accelerated_workload, &[1])?;
    register_grant(
        &mut fixture.pool,
        991,
        &accelerated_workload,
        &accelerated_scope,
        ACCELERATED_WORKER_ID,
        1_000,
    )?;
    let accelerated_receipt = fixture.pool.dispatch(
        &accelerated_workload,
        &accelerated_scope,
        991,
        &mut fixture.accelerated,
        33,
        1_000,
    )?;
    let lease_b = accelerated_receipt.lease.lease_id;
    assert_eq!(fixture.pool.active_lease_count(), 2);
    expect_err(
        fixture.pool.revoke_worker(ACCELERATED_WORKER_ID, 999),
        PoolError::TimeRegression,
    )?;
    assert_eq!(
        fixture.pool.is_worker_revoked(ACCELERATED_WORKER_ID),
        Some(false)
    );
    assert_eq!(
        fixture.pool.lease(lease_b).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );

    let report = fixture.pool.revoke_worker(PRIMARY_WORKER_ID, 1_005)?;
    assert!(!report.already_revoked);
    assert_eq!(report.transitions.len(), 1);
    let Some(transition) = report.transitions.first() else {
        return Err("missing transition".into());
    };
    assert_eq!(transition.lease.lease_id, lease_a);
    assert_eq!(transition.lease.status, LeaseStatus::Revoked);
    assert_eq!(
        transition.energy,
        EnergyBreakdown {
            local_compute_uj: 0,
            local_overhead_uj: 200,
            local_transfer_uj: 37,
            remote_compute_uj: 720,
            remote_standby_uj: 300,
            remote_transfer_uj: 29,
            wan_transfer_uj: 195,
            upload_bytes: 2_048,
            download_bytes: 0,
            total_uj: 1_481,
        }
    );
    let Some(notice) = &transition.cancel_notice else {
        return Err("missing notice".into());
    };
    assert_eq!(
        notice.notice.reason,
        auxos_compute_pool::CancelReason::WorkerRevoked
    );
    assert!(fixture.pool.is_worker_revoked(PRIMARY_WORKER_ID) == Some(true));
    assert_eq!(
        fixture.pool.lease(lease_b).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    let signed_a = fixture.primary.finish(lease_a, 1_028)?;
    expect_err(
        fixture.pool.complete_job(&signed_a, 1_028),
        PoolError::LeaseRevoked,
    )?;
    fixture.primary.receive_cancel(notice)?;
    let second = fixture.pool.revoke_worker(PRIMARY_WORKER_ID, 1_006)?;
    assert!(second.already_revoked);
    assert!(second.transitions.is_empty());
    expect_err(
        fixture.pool.revoke_worker(77, 1_006),
        PoolError::UnknownWorker,
    )?;

    let (late_workload, late_scope, _) = {
        let workload = standard_workload(592, 1_500);
        let scope = scope_inputs(&workload, &[1])?;
        register_grant(
            &mut fixture.pool,
            992,
            &workload,
            &scope,
            PRIMARY_WORKER_ID,
            1_500,
        )?;
        (workload, scope, 0u64)
    };
    expect_err(
        fixture.pool.dispatch(
            &late_workload,
            &late_scope,
            992,
            &mut fixture.primary,
            29,
            1_500,
        ),
        PoolError::WorkerRevoked,
    )?;

    let signed_b = fixture.accelerated.finish(lease_b, 1_032)?;
    let completion = fixture.pool.complete_job(&signed_b, 1_032)?;
    assert_eq!(completion.quality_bps, 9_970);
    assert_eq!(fixture.pool.ledger().revoked_leases, 1);
    assert_eq!(fixture.pool.ledger().accepted_results, 1);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn data_release_revocation_cancels_bound_leases_only() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, lease_a) = dispatch_primary(&mut fixture, 600, 1_000, 1_000, 29)?;
    let (_, _, lease_b) = dispatch_primary(&mut fixture, 601, 1_001, 1_000, 29)?;
    expect_err(
        fixture.pool.revoke_data_release(1_000, 999),
        PoolError::TimeRegression,
    )?;
    assert_eq!(
        fixture.pool.grant(1_000).map(|grant| grant.revoked),
        Some(false)
    );
    assert_eq!(
        fixture.pool.lease(lease_a).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    let report = fixture.pool.revoke_data_release(1_000, 1_005)?;
    assert!(!report.already_revoked);
    assert_eq!(report.transitions.len(), 1);
    let Some(transition) = report.transitions.first() else {
        return Err("missing transition".into());
    };
    assert_eq!(transition.lease.lease_id, lease_a);
    assert_eq!(transition.lease.status, LeaseStatus::Revoked);
    assert_eq!(
        transition
            .cancel_notice
            .as_ref()
            .map(|notice| notice.notice.reason),
        Some(auxos_compute_pool::CancelReason::DataReleaseRevoked)
    );
    let Some(grant) = fixture.pool.grant(1_000) else {
        return Err("missing grant".into());
    };
    assert!(grant.revoked);
    assert_eq!(
        fixture.pool.lease(lease_b).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    let second = fixture.pool.revoke_data_release(1_000, 1_006)?;
    assert!(second.already_revoked);
    assert!(second.transitions.is_empty());
    expect_err(
        fixture.pool.revoke_data_release(999, 1_006),
        PoolError::DataReleaseMissing,
    )?;
    let workload = standard_workload(600, 1_006);
    let scope = scope_inputs(&workload, &[1])?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 1_000, &mut fixture.primary, 29, 1_006),
        PoolError::DataReleaseRevoked,
    )?;
    let signed_a = fixture.primary.finish(lease_a, 1_028)?;
    expect_err(
        fixture.pool.complete_job(&signed_a, 1_028),
        PoolError::LeaseRevoked,
    )?;
    let signed_b = fixture.primary.finish(lease_b, 1_028)?;
    let completion = fixture.pool.complete_job(&signed_b, 1_028)?;
    assert_eq!(completion.energy.total_uj, 7_192);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn result_verification_accepts_exact_energy_and_rejects_bad_mac_without_mutation() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (workload, scope, lease_id) = dispatch_primary(&mut fixture, 610, 1_010, 1_000, 29)?;
    let signed = fixture.primary.finish(lease_id, 1_028)?;
    let expected_output = compute_output_digest(
        &compute_workload_digest(workload.job_id, &workload.spec),
        scope.digest(),
        workload.spec.output_bytes,
    );
    assert_eq!(signed.result.output_digest, expected_output);
    assert!(constant_time_eq(
        &result_mac(&fixture.primary_key, &signed.result),
        &signed.mac
    ));
    let completion = fixture.pool.complete_job(&signed, 1_028)?;
    let expected_energy = EnergyBreakdown {
        local_compute_uj: 0,
        local_overhead_uj: 320,
        local_transfer_uj: 56,
        remote_compute_uj: 4_800,
        remote_standby_uj: 1_680,
        remote_transfer_uj: 44,
        wan_transfer_uj: 292,
        upload_bytes: 2_048,
        download_bytes: 1_024,
        total_uj: 7_192,
    };
    assert_eq!(completion.energy, expected_energy);
    assert_eq!(completion.quality_bps, 9_960);
    assert_eq!(completion.output_digest, expected_output);
    assert_eq!(completion.accepted_at_tick, 1_028);
    let Some(lease) = fixture.pool.lease(lease_id) else {
        return Err("missing lease".into());
    };
    assert_eq!(lease.status, LeaseStatus::Completed);
    assert_eq!(lease.ended_at_tick, Some(1_028));
    assert_eq!(lease.energy, Some(expected_energy));
    let ledger = fixture.pool.ledger();
    assert_eq!(ledger.accepted_results, 1);
    assert_eq!(ledger.failed_attempts, 0);
    assert_eq!(ledger.accepted_energy.total_uj, 7_192);
    assert_eq!(ledger.total_energy.total_uj, 7_192);
    assert_eq!(ledger.accepted_energy.upload_bytes, 2_048);
    assert_eq!(ledger.accepted_energy.download_bytes, 1_024);
    expect_err(
        fixture.pool.complete_job(&signed, 1_029),
        PoolError::LeaseNotActive,
    )?;
    assert_eq!(fixture.pool.ledger().accepted_results, 1);
    fixture.pool.verify_invariants()?;

    let (_, _, second_lease) = dispatch_primary(&mut fixture, 611, 1_011, 2_000, 29)?;
    let valid_signed = fixture.primary.finish(second_lease, 2_028)?;
    let mut bad_mac = valid_signed.clone();
    bad_mac.mac[0] ^= 0x01;
    expect_err(
        fixture.pool.complete_job(&bad_mac, 2_028),
        PoolError::AuthenticationFailed,
    )?;
    assert_eq!(
        fixture.pool.lease(second_lease).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    assert_eq!(fixture.pool.ledger().rejected_results, 0);
    let accepted = fixture.pool.complete_job(&valid_signed, 2_028)?;
    assert_eq!(accepted.energy.total_uj, 7_192);
    assert_eq!(fixture.pool.ledger().accepted_results, 2);
    fixture.pool.verify_invariants()?;

    let (_, _, third_lease) = dispatch_primary(&mut fixture, 612, 1_012, 3_000, 29)?;
    let valid_third = fixture.primary.finish(third_lease, 3_028)?;
    let mut mismatch = valid_third.result.clone();
    mismatch.job_id += 1;
    let mismatch_signed = sign_result(&fixture.primary_key, &mismatch);
    expect_err(
        fixture.pool.complete_job(&mismatch_signed, 3_028),
        PoolError::ResultMismatch,
    )?;
    assert_eq!(
        fixture.pool.lease(third_lease).map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    let _third_completion = fixture.pool.complete_job(&valid_third, 3_028)?;
    assert_eq!(fixture.pool.ledger().accepted_results, 3);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn forged_quality_and_output_results_are_rejected_and_accounted() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, lease_id) = dispatch_primary(&mut fixture, 620, 1_020, 1_000, 29)?;
    let valid = fixture.primary.finish(lease_id, 1_028)?;
    let mut bad_digest = valid.result.clone();
    bad_digest.output_digest[0] ^= 0xff;
    let signed_bad_digest = sign_result(&fixture.primary_key, &bad_digest);
    expect_err(
        fixture.pool.complete_job(&signed_bad_digest, 1_028),
        PoolError::ResultVerificationFailed,
    )?;
    let Some(lease) = fixture.pool.lease(lease_id) else {
        return Err("missing lease".into());
    };
    assert_eq!(lease.status, LeaseStatus::Rejected);
    let Some(energy) = lease.energy else {
        return Err("missing energy".into());
    };
    assert_eq!(energy.total_uj, 7_192);
    assert_eq!(energy.download_bytes, 1_024);
    assert_eq!(fixture.pool.ledger().rejected_results, 1);
    assert_eq!(fixture.pool.ledger().failed_attempts, 1);
    assert_eq!(fixture.pool.ledger().failed_energy.total_uj, 7_192);
    assert_eq!(fixture.pool.ledger().accepted_results, 0);
    fixture.pool.verify_invariants()?;

    let mut low_fixture = Fixture::new()?;
    let (_, _, low_lease) = dispatch_primary(&mut low_fixture, 621, 1_021, 1_000, 29)?;
    let valid_low = low_fixture.primary.finish(low_lease, 1_028)?;
    let mut low_quality = valid_low.result.clone();
    low_quality.quality_bps = 9_849;
    let signed_low = sign_result(&low_fixture.primary_key, &low_quality);
    expect_err(
        low_fixture.pool.complete_job(&signed_low, 1_028),
        PoolError::QualityBelowFloor,
    )?;
    assert_eq!(
        low_fixture.pool.lease(low_lease).map(|lease| lease.status),
        Some(LeaseStatus::Rejected)
    );
    assert_eq!(low_fixture.pool.ledger().failed_energy.total_uj, 7_192);
    low_fixture.pool.verify_invariants()?;

    let mut high_fixture = Fixture::new()?;
    let (_, _, high_lease) = dispatch_primary(&mut high_fixture, 622, 1_022, 1_000, 29)?;
    let valid_high = high_fixture.primary.finish(high_lease, 1_028)?;
    let mut overstated = valid_high.result.clone();
    overstated.quality_bps = 9_961;
    let signed_high = sign_result(&high_fixture.primary_key, &overstated);
    expect_err(
        high_fixture.pool.complete_job(&signed_high, 1_028),
        PoolError::ResultVerificationFailed,
    )?;
    assert_eq!(
        high_fixture
            .pool
            .lease(high_lease)
            .map(|lease| lease.status),
        Some(LeaseStatus::Rejected)
    );
    high_fixture.pool.verify_invariants()?;

    let mut early_fixture = Fixture::new()?;
    let (_, _, early_lease) = dispatch_primary(&mut early_fixture, 623, 1_023, 1_000, 29)?;
    let valid_early = early_fixture.primary.finish(early_lease, 1_028)?;
    let mut early = valid_early.result.clone();
    early.finished_at_tick = 1_027;
    let signed_early = sign_result(&early_fixture.primary_key, &early);
    expect_err(
        early_fixture.pool.complete_job(&signed_early, 1_028),
        PoolError::ResultTooEarly,
    )?;
    assert_eq!(
        early_fixture
            .pool
            .lease(early_lease)
            .map(|lease| lease.status),
        Some(LeaseStatus::Rejected)
    );
    early_fixture.pool.verify_invariants()?;

    let mut unknown_fixture = Fixture::new()?;
    let (_, _, unknown_lease) = dispatch_primary(&mut unknown_fixture, 624, 1_024, 1_000, 29)?;
    let valid_unknown = unknown_fixture.primary.finish(unknown_lease, 1_028)?;
    let mut unknown = valid_unknown.result.clone();
    unknown.worker_id = 77;
    let signed_unknown = sign_result(&unknown_fixture.primary_key, &unknown);
    expect_err(
        unknown_fixture.pool.complete_job(&signed_unknown, 1_028),
        PoolError::UnknownWorker,
    )?;
    assert_eq!(
        unknown_fixture
            .pool
            .lease(unknown_lease)
            .map(|lease| lease.status),
        Some(LeaseStatus::Active)
    );
    unknown_fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn worker_finish_timing_and_late_result_expiry() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, lease_id) = dispatch_primary(&mut fixture, 630, 1_030, 1_000, 29)?;
    expect_err(
        fixture.primary.finish(lease_id, 1_027),
        PoolError::ResultTooEarly,
    )?;
    assert_eq!(fixture.primary.active_job_count(), 1);
    let signed = fixture.primary.finish(lease_id, 1_028)?;
    assert_eq!(signed.result.finished_at_tick, 1_028);
    expect_err(
        fixture.primary.finish(lease_id, 1_029),
        PoolError::WorkerResultAlreadyProduced,
    )?;
    expect_err(
        fixture.pool.complete_job(&signed, 1_029),
        PoolError::LeaseExpired,
    )?;
    let Some(lease) = fixture.pool.lease(lease_id) else {
        return Err("missing lease".into());
    };
    assert_eq!(lease.status, LeaseStatus::Expired);
    let Some(energy) = lease.energy else {
        return Err("missing energy".into());
    };
    assert_eq!(energy.total_uj, 7_001);
    assert_eq!(energy.download_bytes, 0);
    assert_eq!(energy.upload_bytes, 2_048);
    assert_eq!(fixture.pool.ledger().expired_leases, 1);
    assert_eq!(fixture.pool.ledger().failed_energy.total_uj, 7_001);
    assert_eq!(fixture.pool.ledger().accepted_results, 0);
    expect_err(
        fixture.pool.complete_job(&signed, 1_030),
        PoolError::LeaseExpired,
    )?;
    assert_eq!(fixture.pool.ledger().failed_attempts, 1);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn direct_worker_protocol_rejects_tamper_replay_and_forged_cancel() -> TestResult {
    let fixture = Fixture::new()?;
    let mut worker =
        SimulatedWorker::new(fixture.primary.descriptor().clone(), fixture.primary_key)?;
    let workload = standard_workload(640, 1_000);
    let scope = scope_inputs(&workload, &[1])?;
    let request = manual_request(&worker, &workload, &scope, 77, 88, 1_000)?;
    let signed = SignedRequest {
        request: request.clone(),
        mac: request_mac(&fixture.primary_key, &request),
    };
    let receipt = worker.receive(&signed, 1_000)?;
    assert!(constant_time_eq(
        &receipt_mac(&fixture.primary_key, &receipt.receipt),
        &receipt.mac
    ));
    assert_eq!(receipt.receipt.lease_id, 88);
    assert_eq!(receipt.receipt.request_id, 77);
    assert_eq!(receipt.receipt.accepted_at_tick, 1_000);
    assert_eq!(
        receipt.receipt.bound_request_mac,
        request_mac(&fixture.primary_key, &request)
    );
    assert_eq!(worker.active_job_count(), 1);
    expect_err(worker.receive(&signed, 1_000), PoolError::ReplayDetected)?;

    let mut tampered_after_sign = request.clone();
    tampered_after_sign.request_id = 78;
    tampered_after_sign.lease_id = 89;
    tampered_after_sign.work_units += 1;
    let tampered_signed = SignedRequest {
        request: tampered_after_sign,
        mac: signed.mac,
    };
    expect_err(
        worker.receive(&tampered_signed, 1_000),
        PoolError::AuthenticationFailed,
    )?;

    let mut wrong_scope_request = manual_request(&worker, &workload, &scope, 79, 90, 1_000)?;
    if let Some(item) = wrong_scope_request.scoped_items.first_mut() {
        item.bytes[0] ^= 0x01;
    }
    let wrong_scope_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &wrong_scope_request),
        request: wrong_scope_request,
    };
    expect_err(
        worker.receive(&wrong_scope_signed, 1_000),
        PoolError::RequestMismatch,
    )?;

    let wrong_key_request = manual_request(&worker, &workload, &scope, 80, 91, 1_000)?;
    let wrong_key = AuthKey::fixture("other-signer");
    let wrong_key_signed = SignedRequest {
        mac: request_mac(&wrong_key, &wrong_key_request),
        request: wrong_key_request,
    };
    expect_err(
        worker.receive(&wrong_key_signed, 1_000),
        PoolError::AuthenticationFailed,
    )?;

    let mut wrong_worker_request = manual_request(&worker, &workload, &scope, 81, 92, 1_000)?;
    wrong_worker_request.worker_id = ACCELERATED_WORKER_ID;
    let wrong_worker_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &wrong_worker_request),
        request: wrong_worker_request,
    };
    expect_err(
        worker.receive(&wrong_worker_signed, 1_000),
        PoolError::RequestMismatch,
    )?;

    let expired_request = manual_request(&worker, &workload, &scope, 82, 93, 1_000)?;
    let expired_at = expired_request.expires_at_tick;
    let expired_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &expired_request),
        request: expired_request,
    };
    expect_err(
        worker.receive(&expired_signed, expired_at),
        PoolError::LeaseExpired,
    )?;
    let early_request = manual_request(&worker, &workload, &scope, 83, 94, 1_000)?;
    let early_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &early_request),
        request: early_request,
    };
    expect_err(
        worker.receive(&early_signed, 999),
        PoolError::TimeRegression,
    )?;
    let mut short_deadline_request = manual_request(&worker, &workload, &scope, 84, 95, 1_000)?;
    short_deadline_request.deadline_tick = 1_005;
    let short_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &short_deadline_request),
        request: short_deadline_request,
    };
    expect_err(
        worker.receive(&short_signed, 1_005),
        PoolError::DeadlineMissed,
    )?;
    let mut tampered_digest_request = manual_request(&worker, &workload, &scope, 86, 97, 1_000)?;
    tampered_digest_request.workload_digest[0] ^= 0x01;
    let tampered_digest_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &tampered_digest_request),
        request: tampered_digest_request,
    };
    expect_err(
        worker.receive(&tampered_digest_signed, 1_000),
        PoolError::RequestMismatch,
    )?;
    let mut deadline_extended_request = manual_request(&worker, &workload, &scope, 87, 98, 1_000)?;
    deadline_extended_request.deadline_tick = 1_010;
    let deadline_extended_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &deadline_extended_request),
        request: deadline_extended_request,
    };
    expect_err(
        worker.receive(&deadline_extended_signed, 1_000),
        PoolError::RequestMismatch,
    )?;

    let valid_result = worker.finish(88, 1_028)?;
    assert!(constant_time_eq(
        &result_mac(&fixture.primary_key, &valid_result.result),
        &valid_result.mac
    ));

    let notice = CancelNotice {
        protocol_version: PROTOCOL_VERSION,
        request_id: 77,
        lease_id: 88,
        job_id: workload.job_id,
        worker_id: PRIMARY_WORKER_ID,
        issued_at_tick: 1_010,
        reason: auxos_compute_pool::CancelReason::OwnerCancelled,
    };
    let mut forged_notice = SignedCancelNotice {
        mac: cancel_mac(&fixture.primary_key, &notice),
        notice: notice.clone(),
    };
    forged_notice.mac[0] ^= 0x01;
    expect_err(
        worker.receive_cancel(&forged_notice),
        PoolError::AuthenticationFailed,
    )?;
    let valid_notice = SignedCancelNotice {
        mac: cancel_mac(&fixture.primary_key, &notice),
        notice,
    };
    worker.receive_cancel(&valid_notice)?;
    worker.receive_cancel(&valid_notice)?;
    expect_err(
        worker.finish(88, 1_029),
        PoolError::WorkerResultAlreadyProduced,
    )?;

    let active_request = manual_request(&worker, &workload, &scope, 85, 96, 1_000)?;
    let active_signed = SignedRequest {
        mac: request_mac(&fixture.primary_key, &active_request),
        request: active_request,
    };
    let active_receipt = worker.receive(&active_signed, 1_000)?;
    assert_eq!(active_receipt.receipt.lease_id, 96);
    let cancel_active = CancelNotice {
        protocol_version: PROTOCOL_VERSION,
        request_id: 85,
        lease_id: 96,
        job_id: workload.job_id,
        worker_id: PRIMARY_WORKER_ID,
        issued_at_tick: 1_010,
        reason: auxos_compute_pool::CancelReason::OwnerCancelled,
    };
    let cancel_active_signed = SignedCancelNotice {
        mac: cancel_mac(&fixture.primary_key, &cancel_active),
        notice: cancel_active,
    };
    worker.receive_cancel(&cancel_active_signed)?;
    expect_err(worker.finish(96, 1_028), PoolError::WorkerJobCancelled)?;
    expect_err(worker.finish(999, 1_028), PoolError::WorkerJobNotFound)?;
    let unknown_lease_notice = CancelNotice {
        protocol_version: PROTOCOL_VERSION,
        request_id: 777,
        lease_id: 999,
        job_id: workload.job_id,
        worker_id: PRIMARY_WORKER_ID,
        issued_at_tick: 1_010,
        reason: auxos_compute_pool::CancelReason::OwnerCancelled,
    };
    let unknown_lease_signed = SignedCancelNotice {
        mac: cancel_mac(&fixture.primary_key, &unknown_lease_notice),
        notice: unknown_lease_notice,
    };
    expect_err(
        worker.receive_cancel(&unknown_lease_signed),
        PoolError::WorkerJobNotFound,
    )?;
    Ok(())
}

#[test]
fn worker_connection_capacity_is_bounded() -> TestResult {
    let mut fixture = Fixture::new()?;
    let workload = standard_workload(650, 1_000);
    let scope = scope_inputs(&workload, &[1])?;
    for offset in 0..MAX_ACTIVE_WORKER_JOBS {
        let grant_id = 1_100 + u64::try_from(offset).unwrap_or(0);
        register_grant(
            &mut fixture.pool,
            grant_id,
            &workload,
            &scope,
            PRIMARY_WORKER_ID,
            1_000,
        )?;
        let _receipt =
            fixture
                .pool
                .dispatch(&workload, &scope, grant_id, &mut fixture.primary, 29, 1_000)?;
    }
    assert_eq!(fixture.primary.active_job_count(), MAX_ACTIVE_WORKER_JOBS);
    register_grant(
        &mut fixture.pool,
        1_200,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    expect_err(
        fixture
            .pool
            .dispatch(&workload, &scope, 1_200, &mut fixture.primary, 29, 1_000),
        PoolError::WorkerBusy,
    )?;
    let Some(grant) = fixture.pool.grant(1_200) else {
        return Err("missing grant".into());
    };
    assert_eq!(grant.remaining_uses, 1);
    assert_eq!(fixture.pool.ledger().dispatches, 8);
    fixture.pool.verify_invariants()?;
    Ok(())
}

#[test]
fn config_validation_and_capacity_limits() -> TestResult {
    let mut bad = PoolConfig::fixture_default();
    bad.local.compute_uj_per_unit = 0;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    let mut bad = PoolConfig::fixture_default();
    bad.max_workers = 0;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    let mut bad = PoolConfig::fixture_default();
    bad.max_lease_ticks = 0;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    let mut bad = PoolConfig::fixture_default();
    bad.heartbeat_interval_ticks = bad.max_lease_ticks + 1;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    let mut bad = PoolConfig::fixture_default();
    bad.max_active_leases = 10;
    bad.max_leases = 9;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    let mut bad = PoolConfig::fixture_default();
    bad.wan_nj_per_byte = auxos_compute_pool::MAX_ENERGY_COEFFICIENT + 1;
    expect_err(ComputePool::new(bad), PoolError::InvalidConfig)?;
    PoolConfig::fixture_default().validate()?;

    let mut small = PoolConfig::fixture_default();
    small.max_workers = 1;
    small.max_grants = 1;
    let mut pool = ComputePool::new(small)?;
    let workers = frozen_suite_workers();
    let Some((first_descriptor, first_key)) = workers.first().cloned() else {
        return Err("missing first worker".into());
    };
    let Some((second_descriptor, second_key)) = workers.get(1).cloned() else {
        return Err("missing second worker".into());
    };
    pool.trust_worker(first_descriptor, first_key)?;
    expect_err(
        pool.trust_worker(second_descriptor, second_key),
        PoolError::WorkerCapacity,
    )?;
    let workload = standard_workload(660, 1_000);
    let scope = scope_inputs(&workload, &[1])?;
    let grant = make_grant(1_300, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    pool.register_data_release(grant, 1_000)?;
    let duplicate = make_grant(1_300, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    expect_err(
        pool.register_data_release(duplicate, 1_000),
        PoolError::DataReleaseAlreadyExists,
    )?;
    let second_grant = make_grant(1_301, &workload, &scope, PRIMARY_WORKER_ID, 1_000, 1);
    expect_err(
        pool.register_data_release(second_grant, 1_000),
        PoolError::GrantCapacity,
    )?;
    pool.verify_invariants()?;
    assert_eq!(TICK_MS, 1);
    assert_eq!(sha256_digest(b"x").len(), 32);
    assert_eq!(compute_scope_digest(1, &[]).len(), 32);
    Ok(())
}

#[test]
fn planner_respects_pool_config_input_and_output_limits() -> TestResult {
    let workers = frozen_suite_workers();
    let Some((primary_descriptor, primary_key)) = workers.first().cloned() else {
        return Err("missing primary worker".into());
    };
    let workload = standard_workload(680, 1_000);
    let scope = scope_inputs(&workload, &[1])?;

    let mut input_limited_config = PoolConfig::fixture_default();
    input_limited_config.max_input_bytes = 1_024;
    let mut input_pool = ComputePool::new(input_limited_config)?;
    input_pool.trust_worker(primary_descriptor.clone(), primary_key)?;
    register_grant(
        &mut input_pool,
        1_400,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match input_pool.plan_delegation(&workload, &scope, 1_000)? {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::WorkTooLarge);
        }
        other => return Err(format!("expected local input limit, got {other:?}").into()),
    }
    input_pool.verify_invariants()?;

    let mut output_limited_config = PoolConfig::fixture_default();
    output_limited_config.max_output_bytes = 512;
    let mut output_pool = ComputePool::new(output_limited_config)?;
    output_pool.trust_worker(primary_descriptor, primary_key)?;
    register_grant(
        &mut output_pool,
        1_401,
        &workload,
        &scope,
        PRIMARY_WORKER_ID,
        1_000,
    )?;
    match output_pool.plan_delegation(&workload, &scope, 1_000)? {
        DelegationDecision::LocalOnly { reason, .. } => {
            assert_eq!(reason, LocalReason::WorkTooLarge);
        }
        other => return Err(format!("expected local output limit, got {other:?}").into()),
    }
    output_pool.verify_invariants()?;
    Ok(())
}

#[test]
fn energy_ledger_invariants_hold_across_mixed_outcomes() -> TestResult {
    let mut fixture = Fixture::new()?;
    let (_, _, completed_lease) = dispatch_primary(&mut fixture, 670, 1_040, 1_000, 29)?;
    let signed = fixture.primary.finish(completed_lease, 1_028)?;
    let _completion = fixture.pool.complete_job(&signed, 1_028)?;

    let (_, _, cancelled_lease) = dispatch_primary(&mut fixture, 671, 1_041, 1_000, 29)?;
    let _cancel = fixture.pool.cancel_lease(
        cancelled_lease,
        1_005,
        auxos_compute_pool::CancelReason::OwnerCancelled,
    )?;

    let (_, _, expired_lease) = dispatch_primary(&mut fixture, 672, 1_042, 2_000, 29)?;
    let sweep = fixture.pool.sweep_expired(2_029)?;
    assert!(sweep.expired.len() == 1);
    assert_eq!(
        fixture.pool.lease(expired_lease).map(|lease| lease.status),
        Some(LeaseStatus::Expired)
    );

    let (_, _, rejected_lease) = dispatch_primary(&mut fixture, 673, 1_043, 3_000, 29)?;
    let valid = fixture.primary.finish(rejected_lease, 3_028)?;
    let mut bad = valid.result.clone();
    bad.output_digest[0] ^= 1;
    let signed_bad = sign_result(&fixture.primary_key, &bad);
    expect_err(
        fixture.pool.complete_job(&signed_bad, 3_028),
        PoolError::ResultVerificationFailed,
    )?;

    let ledger = fixture.pool.ledger();
    assert_eq!(ledger.dispatches, 4);
    assert_eq!(ledger.accepted_results, 1);
    assert_eq!(ledger.failed_attempts, 3);
    assert_eq!(ledger.cancelled_leases, 1);
    assert_eq!(ledger.expired_leases, 1);
    assert_eq!(ledger.rejected_results, 1);
    assert_eq!(ledger.revoked_leases, 0);
    let mut expected = EnergyTotals::default();
    expected.add_totals(&ledger.accepted_energy)?;
    expected.add_totals(&ledger.failed_energy)?;
    assert_eq!(expected, ledger.total_energy);
    assert_eq!(
        ledger.total_energy.component_sum(),
        Some(ledger.total_energy.total_uj)
    );
    assert_eq!(
        ledger.accepted_energy.component_sum(),
        Some(ledger.accepted_energy.total_uj)
    );
    assert_eq!(
        ledger.failed_energy.component_sum(),
        Some(ledger.failed_energy.total_uj)
    );
    assert!(ledger.total_energy.total_uj > ledger.accepted_energy.total_uj);
    assert_eq!(fixture.pool.active_lease_count(), 0);
    fixture.pool.verify_invariants()?;
    Ok(())
}
