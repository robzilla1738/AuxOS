#![allow(clippy::expect_used)]

use auxos_gpu_driver::{
    BudgetLimits, CounterSource, CounterSources, DEVICE_MEMORY_BYTES, DeviceProfile, DeviceState,
    DriverError, ENGINE_ERROR_BOUND_CYCLES, Identity, MAX_JOB_BYTES, MAX_QUEUE_DEPTH,
    MAX_REPORT_BYTES, MAX_ROUNDS, ReferenceReport, ResetOutcome, SafetyClass, SimulatedGpu,
    TRANSFER_ERROR_BOUND_BYTES, Usage, reference_measure,
};

fn identity(bytes: &[u8]) -> Identity {
    Identity::new(bytes).expect("identity")
}

fn generous_limits() -> BudgetLimits {
    BudgetLimits::new(100_000, 100_000, 200_000, 10_000)
}

fn open_with_owner(profile: DeviceProfile, principal: Identity) -> SimulatedGpu {
    let mut gpu = SimulatedGpu::open(profile).expect("open simulated gpu");
    gpu.bind_owner(principal).expect("bind owner");
    gpu.register_principal(principal, generous_limits())
        .expect("register principal");
    gpu
}

fn check_bounded_queue_and_accounting() {
    let alice = identity(b"alice");
    let mut gpu = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    assert_eq!(gpu.safety_class(), SafetyClass::Exclusive);
    assert_eq!(gpu.state(), DeviceState::Ready);
    assert_eq!(gpu.generation(), 1);
    assert_eq!(gpu.queue_len(), 0);
    assert!(!gpu.physical_qualified());

    let inputs: [&[u8]; 4] = [b"alpha", b"beta-workload", b"gamma", b"delta-payload"];
    let rounds = [1u16, 2, 3, 1];
    let mut ids = Vec::new();
    for (input, round) in inputs.iter().zip(rounds) {
        ids.push(gpu.submit(alice, input, round).expect("submit bounded"));
    }
    assert_eq!(ids, vec![1, 2, 3, 4]);
    assert_eq!(gpu.queue_len(), MAX_QUEUE_DEPTH);
    assert_eq!(
        gpu.submit(alice, b"overflow", 1),
        Err(DriverError::QueueFull)
    );

    let queued_snapshot = gpu.account_snapshot(alice).expect("account snapshot");
    assert_eq!(queued_snapshot.charged, Usage::ZERO);
    let total_input_bytes = inputs.iter().map(|input| input.len() as u64).sum::<u64>();
    assert_eq!(
        queued_snapshot.reserved.transfer_bytes,
        total_input_bytes * 2
    );
    assert!(queued_snapshot.reserved.engine_cycles > 0);
    let queued_rec = gpu.reconcile().expect("reconcile queued");
    assert_eq!(queued_rec.queued_jobs, MAX_QUEUE_DEPTH);
    assert_eq!(queued_rec.total_reserved, queued_snapshot.reserved);
    assert_eq!(queued_rec.total_charged, Usage::ZERO);
    let total_reserved = queued_rec.total_reserved;

    let mut expected_queue_wait = 0u64;
    let mut receipts = Vec::new();
    for (input, round) in inputs.iter().zip(rounds) {
        let mut out = [0u8; MAX_JOB_BYTES];
        let receipt = gpu
            .execute_next(&mut out)
            .expect("execute")
            .expect("queued job");
        let mut reference_output = [0u8; MAX_JOB_BYTES];
        let measurement =
            reference_measure(input, round, &mut reference_output).expect("reference measurement");
        assert_eq!(&out[..input.len()], &reference_output[..input.len()]);
        assert_eq!(receipt.output_digest, measurement.output_digest);
        assert_eq!(receipt.output_len, input.len());
        assert_eq!(receipt.queue_wait_cycles, expected_queue_wait);
        assert_eq!(receipt.transfer_bytes_in, input.len() as u64);
        assert_eq!(receipt.transfer_bytes_out, input.len() as u64);
        assert!(
            receipt.engine_cycles.abs_diff(measurement.engine_cycles) <= ENGINE_ERROR_BOUND_CYCLES
        );
        assert_eq!(receipt.memory_cleared_bytes, input.len() as u64);
        assert_eq!(
            receipt.counters,
            CounterSources::uniform(CounterSource::Simulated)
        );
        assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));
        expected_queue_wait += receipt.residency_cycles;
        receipts.push(receipt);
    }
    assert_eq!(gpu.queue_len(), 0);
    let mut empty_out = [0u8; MAX_JOB_BYTES];
    assert_eq!(gpu.execute_next(&mut empty_out), Ok(None));

    let completed_rec = gpu.reconcile().expect("reconcile completed");
    assert_eq!(completed_rec.queued_jobs, 0);
    assert_eq!(completed_rec.queued_residency_cycles, 0);
    assert_eq!(completed_rec.total_reserved, Usage::ZERO);
    assert_eq!(completed_rec.total_charged, total_reserved);
    assert_eq!(
        completed_rec.total_charged.engine_cycles,
        receipts
            .iter()
            .map(|receipt| receipt.engine_cycles)
            .sum::<u64>()
    );
    assert_eq!(
        completed_rec.total_charged.queue_wait_cycles,
        receipts
            .iter()
            .map(|receipt| receipt.queue_wait_cycles)
            .sum::<u64>()
    );
    assert_eq!(
        completed_rec.total_charged.residency_cycles,
        receipts
            .iter()
            .map(|receipt| receipt.residency_cycles)
            .sum::<u64>()
    );
    let stats = gpu.stats();
    assert_eq!(stats.submitted_jobs, 4);
    assert_eq!(stats.completed_jobs, 4);
    assert_eq!(stats.canceled_jobs, 0);
    assert_eq!(stats.queued_jobs, 0);
    assert_eq!(stats.job_memory_cleared_bytes, total_input_bytes);

    check_admission_errors();
}

fn check_admission_errors() {
    let mut gpu =
        SimulatedGpu::open(DeviceProfile::simulated_shared_fixture()).expect("shared open");
    let low_engine = identity(b"low-engine");
    let low_transfer = identity(b"low-transfer");
    let unknown = identity(b"unknown");
    gpu.register_principal(low_engine, BudgetLimits::new(4, 10_000, 10_000, 10_000))
        .expect("register low engine");
    gpu.register_principal(low_transfer, BudgetLimits::new(10_000, 10_000, 10_000, 3))
        .expect("register low transfer");
    assert_eq!(
        gpu.register_principal(low_engine, generous_limits()),
        Err(DriverError::PrincipalAlreadyRegistered)
    );
    assert_eq!(
        gpu.submit(unknown, b"work", 1),
        Err(DriverError::UnknownPrincipal)
    );
    assert_eq!(
        gpu.submit(low_engine, b"work", 1),
        Err(DriverError::BudgetExceeded)
    );
    assert_eq!(
        gpu.submit(low_transfer, b"ab", 1),
        Err(DriverError::BudgetExceeded)
    );
    assert_eq!(
        gpu.submit(low_engine, b"", 1),
        Err(DriverError::InvalidJobPayload)
    );
    let oversized = [0u8; MAX_JOB_BYTES + 1];
    assert_eq!(
        gpu.submit(low_engine, &oversized, 1),
        Err(DriverError::InvalidJobPayload)
    );
    assert_eq!(
        gpu.submit(low_engine, b"work", 0),
        Err(DriverError::InvalidJobRounds)
    );
    assert_eq!(
        gpu.submit(low_engine, b"work", MAX_ROUNDS + 1),
        Err(DriverError::InvalidJobRounds)
    );
    let rec = gpu.reconcile().expect("reconcile after rejections");
    assert_eq!(rec.total_reserved, Usage::ZERO);
    assert_eq!(rec.total_charged, Usage::ZERO);
    assert_eq!(rec.queued_jobs, 0);
    assert_eq!(gpu.stats().submitted_jobs, 0);

    for name in [b"p3".as_slice(), b"p4"] {
        gpu.register_principal(identity(name), generous_limits())
            .expect("register filler");
    }
    assert_eq!(
        gpu.register_principal(identity(b"p5"), generous_limits()),
        Err(DriverError::PrincipalTableFull)
    );

    // Missing counters reject admission instead of recording zero cost.
    let mut unavailable_profile = DeviceProfile::simulated_exclusive_fixture();
    unavailable_profile.counters.engine = CounterSource::Unavailable;
    let mut unavailable = open_with_owner(unavailable_profile, low_engine);
    assert_eq!(
        unavailable.submit(low_engine, b"work", 1),
        Err(DriverError::CounterUnavailable)
    );
    assert_eq!(unavailable.queue_len(), 0);
    assert_eq!(unavailable.stats().submitted_jobs, 0);
    assert_eq!(
        unavailable
            .reconcile()
            .expect("reconcile unavailable")
            .total_reserved,
        Usage::ZERO
    );

    // Estimated counters are admitted and labelled estimated in receipts and reports.
    let mut estimated_profile = DeviceProfile::simulated_exclusive_fixture();
    estimated_profile.counters = CounterSources::uniform(CounterSource::Estimated);
    let mut estimated = open_with_owner(estimated_profile, low_engine);
    let input = b"estimated-workload";
    let _job = estimated
        .submit(low_engine, input, 2)
        .expect("estimated submit");
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = estimated
        .execute_next(&mut out)
        .expect("estimated execute")
        .expect("estimated receipt");
    assert_eq!(
        receipt.counters,
        CounterSources::uniform(CounterSource::Estimated)
    );
    let report = ReferenceReport::from_execution(
        &estimated.profile(),
        &receipt,
        input,
        2,
        &out[..input.len()],
    )
    .expect("estimated report");
    assert_eq!(report.status(), "pass_simulated");
    let mut rendered = [0u8; MAX_REPORT_BYTES];
    let rendered_len = report.render(&mut rendered).expect("render estimated");
    let rendered_text =
        core::str::from_utf8(&rendered[..rendered_len]).expect("utf8 estimated report");
    assert!(rendered_text.contains("engine_source=estimated"));
    assert!(rendered_text.contains("physical_qualification=blocked"));
}

fn check_reset_and_quarantine() {
    let alice = identity(b"alice");
    let mut gpu = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    let _ = gpu.submit(alice, b"one", 1).expect("submit one");
    let _ = gpu.submit(alice, b"two-two", 2).expect("submit two");
    let _ = gpu.submit(alice, b"three-three", 1).expect("submit three");
    let before = gpu.reconcile().expect("reconcile before reset");
    assert_eq!(before.queued_jobs, 3);
    assert!(!before.total_reserved.is_zero());

    let progress = gpu.begin_reset().expect("begin reset");
    assert_eq!(progress.generation, 1);
    assert_eq!(progress.canceled_jobs, 3);
    assert_eq!(progress.released_reservations, before.total_reserved);
    assert_eq!(gpu.state(), DeviceState::Resetting);
    assert_eq!(gpu.owner(), None);
    assert_eq!(gpu.queue_len(), 0);
    assert_eq!(
        gpu.submit(alice, b"blocked", 1),
        Err(DriverError::DeviceResetting)
    );
    assert_eq!(gpu.bind_owner(alice), Err(DriverError::DeviceResetting));
    assert_eq!(gpu.release_owner(alice), Err(DriverError::DeviceResetting));
    assert_eq!(gpu.begin_reset(), Err(DriverError::AlreadyResetting));
    let mut reset_out = [0u8; MAX_JOB_BYTES];
    assert_eq!(
        gpu.execute_next(&mut reset_out),
        Err(DriverError::DeviceResetting)
    );
    let snapshot = gpu.account_snapshot(alice).expect("account during reset");
    assert_eq!(snapshot.reserved, Usage::ZERO);
    assert_eq!(snapshot.charged, Usage::ZERO);
    let during = gpu.reconcile().expect("reconcile during reset");
    assert_eq!(during.total_reserved, Usage::ZERO);
    assert_eq!(during.queued_jobs, 0);
    assert_eq!(gpu.stats().canceled_jobs, 3);

    let reset = gpu
        .complete_reset(ResetOutcome::ConfirmedClean)
        .expect("complete clean reset");
    assert_eq!(reset.state, DeviceState::Ready);
    assert!(reset.confirmed);
    assert!(reset.memory_clear_confirmed);
    assert_eq!(reset.memory_cleared_bytes, DEVICE_MEMORY_BYTES as u64);
    assert_eq!(reset.generation, 2);
    assert_eq!(reset.canceled_jobs, 3);
    assert_eq!(reset.released_reservations, before.total_reserved);
    assert_eq!(gpu.generation(), 2);
    assert_eq!(gpu.state(), DeviceState::Ready);
    assert_eq!(
        gpu.complete_reset(ResetOutcome::ConfirmedClean),
        Err(DriverError::ResetNotInProgress)
    );
    assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));
    assert_eq!(gpu.stats().resets_confirmed, 1);
    assert_eq!(
        gpu.stats().reset_memory_cleared_bytes,
        DEVICE_MEMORY_BYTES as u64
    );

    assert_eq!(
        gpu.submit(alice, b"stale-owner", 1),
        Err(DriverError::DeviceUnclaimed)
    );
    gpu.bind_owner(alice).expect("rebind after reset");
    let post_reset_job = gpu
        .submit(alice, b"post-reset", 2)
        .expect("post-reset submit");
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute post-reset")
        .expect("post-reset receipt");
    assert_eq!(receipt.job_id, post_reset_job);
    assert_eq!(receipt.device_generation, 2);
    let charged_after_job = gpu
        .account_snapshot(alice)
        .expect("charged snapshot")
        .charged;
    assert!(!charged_after_job.is_zero());

    let _ = gpu.submit(alice, b"queued-a", 1).expect("submit queued a");
    let _ = gpu.submit(alice, b"queued-b", 1).expect("submit queued b");
    let progress2 = gpu.begin_reset().expect("begin second reset");
    assert_eq!(progress2.canceled_jobs, 2);
    let reset2 = gpu
        .complete_reset(ResetOutcome::UnconfirmedCompletion)
        .expect("complete unconfirmed reset");
    assert_eq!(reset2.state, DeviceState::Quarantined);
    assert!(!reset2.confirmed);
    assert!(!reset2.memory_clear_confirmed);
    assert_eq!(reset2.memory_cleared_bytes, 0);
    assert_eq!(reset2.generation, 3);
    assert_eq!(gpu.state(), DeviceState::Quarantined);
    assert_eq!(gpu.owner(), None);
    assert_eq!(gpu.stats().quarantines, 1);
    assert_eq!(
        gpu.submit(alice, b"nope", 1),
        Err(DriverError::DeviceQuarantined)
    );
    assert_eq!(gpu.bind_owner(alice), Err(DriverError::DeviceQuarantined));
    assert_eq!(gpu.begin_reset(), Err(DriverError::DeviceQuarantined));
    assert_eq!(
        gpu.complete_reset(ResetOutcome::ConfirmedClean),
        Err(DriverError::ResetNotInProgress)
    );
    let mut quarantined_out = [0u8; MAX_JOB_BYTES];
    assert_eq!(
        gpu.execute_next(&mut quarantined_out),
        Err(DriverError::DeviceQuarantined)
    );
    let after_quarantine = gpu.reconcile().expect("reconcile quarantine");
    assert_eq!(after_quarantine.total_reserved, Usage::ZERO);
    assert_eq!(after_quarantine.total_charged, charged_after_job);
    assert_eq!(after_quarantine.queued_jobs, 0);
    let snapshot = gpu.account_snapshot(alice).expect("quarantine account");
    assert_eq!(snapshot.charged, charged_after_job);
    assert_eq!(snapshot.reserved, Usage::ZERO);

    let mut clear_failed = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    let _ = clear_failed
        .begin_reset()
        .expect("begin clear-failed reset");
    let result = clear_failed
        .complete_reset(ResetOutcome::ClearFailed)
        .expect("complete clear-failed reset");
    assert_eq!(result.state, DeviceState::Quarantined);
    assert!(!result.confirmed);
    assert!(!result.memory_clear_confirmed);
    assert_eq!(result.memory_cleared_bytes, 0);
    assert_eq!(clear_failed.stats().quarantines, 1);
    assert_eq!(clear_failed.stats().resets_confirmed, 0);
    assert_eq!(
        clear_failed.submit(alice, b"never", 1),
        Err(DriverError::DeviceQuarantined)
    );
}

fn check_memory_clearing() {
    let alice = identity(b"alice");
    let mut gpu = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    assert_eq!(gpu.simulated_device_memory().len(), DEVICE_MEMORY_BYTES);

    let input = [0xffu8; 8];
    let job = gpu.submit(alice, &input, 1).expect("submit memory job");
    assert_eq!(job, 1);
    let mut tiny_out = [0u8; 4];
    assert_eq!(
        gpu.execute_next(&mut tiny_out),
        Err(DriverError::BufferTooSmall)
    );
    assert_eq!(gpu.queue_len(), 1);
    assert_eq!(gpu.stats().completed_jobs, 0);
    let reserved_before = gpu.account_snapshot(alice).expect("snapshot").reserved;
    assert!(!reserved_before.is_zero());
    assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));

    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute memory job")
        .expect("memory receipt");
    let mut reference_output = [0u8; MAX_JOB_BYTES];
    let measurement = reference_measure(&input, 1, &mut reference_output).expect("memory ref");
    assert_eq!(&out[..input.len()], &reference_output[..input.len()]);
    assert_ne!(&out[..input.len()], &input[..]);
    assert_eq!(receipt.output_digest, measurement.output_digest);
    assert_eq!(receipt.memory_cleared_bytes, input.len() as u64);
    assert_eq!(gpu.stats().job_memory_cleared_bytes, input.len() as u64);
    assert_eq!(gpu.stats().reuse_preclears, 0);
    assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));

    let second = [0x55u8; 16];
    let _ = gpu.submit(alice, &second, 2).expect("submit second");
    let receipt2 = gpu
        .execute_next(&mut out)
        .expect("execute second")
        .expect("second receipt");
    assert_eq!(receipt2.memory_cleared_bytes, second.len() as u64);
    assert_eq!(
        gpu.stats().job_memory_cleared_bytes,
        (input.len() + second.len()) as u64
    );
    assert_eq!(gpu.stats().reuse_preclears, 0);
    assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));

    let _progress = gpu.begin_reset().expect("begin reset");
    let reset = gpu
        .complete_reset(ResetOutcome::ConfirmedClean)
        .expect("complete reset");
    assert_eq!(reset.memory_cleared_bytes, DEVICE_MEMORY_BYTES as u64);
    assert_eq!(
        gpu.stats().reset_memory_cleared_bytes,
        DEVICE_MEMORY_BYTES as u64
    );
    assert!(gpu.simulated_device_memory().iter().all(|byte| *byte == 0));
}

fn check_exclusive_device() {
    let exclusive_profile = DeviceProfile::simulated_exclusive_fixture();
    assert!(exclusive_profile.unsafe_to_share);
    assert_eq!(exclusive_profile.safety_class(), SafetyClass::Exclusive);
    let alice = identity(b"alice");
    let bob = identity(b"bob");
    let mut gpu = open_with_owner(exclusive_profile, alice);
    gpu.register_principal(bob, generous_limits())
        .expect("register bob");
    assert_eq!(gpu.safety_class(), SafetyClass::Exclusive);
    assert_eq!(gpu.owner(), Some(alice));

    let _ = gpu.submit(alice, b"owned-work", 1).expect("alice submit");
    assert_eq!(gpu.bind_owner(bob), Err(DriverError::DeviceExclusive));
    assert_eq!(
        gpu.submit(bob, b"bob-work", 1),
        Err(DriverError::DeviceExclusive)
    );
    assert_eq!(gpu.release_owner(bob), Err(DriverError::DeviceExclusive));
    assert_eq!(gpu.release_owner(alice), Err(DriverError::QueueNotEmpty));
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute owned")
        .expect("owned receipt");
    assert_eq!(receipt.principal, alice);
    gpu.release_owner(alice).expect("release after drain");
    assert_eq!(gpu.owner(), None);
    assert_eq!(
        gpu.submit(alice, b"unowned", 1),
        Err(DriverError::DeviceUnclaimed)
    );
    gpu.bind_owner(bob).expect("bob binds after release");
    let _ = gpu.submit(bob, b"bob-work", 1).expect("bob submit");
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute bob")
        .expect("bob receipt");
    assert_eq!(receipt.principal, bob);
    assert_eq!(gpu.reconcile().expect("reconcile exclusive").queued_jobs, 0);

    let shared_profile = DeviceProfile::simulated_shared_fixture();
    assert!(!shared_profile.unsafe_to_share);
    assert_eq!(shared_profile.safety_class(), SafetyClass::Shared);
    let mut shared = SimulatedGpu::open(shared_profile).expect("shared open");
    shared
        .register_principal(alice, generous_limits())
        .expect("shared alice");
    shared
        .register_principal(bob, generous_limits())
        .expect("shared bob");
    assert_eq!(
        shared.bind_owner(alice),
        Err(DriverError::DeviceNotExclusive)
    );
    assert_eq!(
        shared.release_owner(alice),
        Err(DriverError::DeviceNotExclusive)
    );
    let _ = shared
        .submit(alice, b"alice-work", 1)
        .expect("shared alice submit");
    let _ = shared
        .submit(bob, b"bob-work", 2)
        .expect("shared bob submit");
    assert_eq!(shared.queue_len(), 2);
    let receipt = shared
        .execute_next(&mut out)
        .expect("shared exec 1")
        .expect("shared receipt 1");
    assert_eq!(receipt.principal, alice);
    let receipt = shared
        .execute_next(&mut out)
        .expect("shared exec 2")
        .expect("shared receipt 2");
    assert_eq!(receipt.principal, bob);
    assert_eq!(shared.owner(), None);
    let _ = shared.reconcile().expect("reconcile shared");

    let mut weak_isolation = DeviceProfile::simulated_shared_fixture();
    weak_isolation.dma_isolation = false;
    assert_eq!(weak_isolation.safety_class(), SafetyClass::Exclusive);
    let mut weak_preemption = DeviceProfile::simulated_shared_fixture();
    weak_preemption.preemption_supported = false;
    assert_eq!(weak_preemption.safety_class(), SafetyClass::Exclusive);
    let mut weak_reset = DeviceProfile::simulated_shared_fixture();
    weak_reset.reset_supported = false;
    assert_eq!(weak_reset.safety_class(), SafetyClass::Exclusive);
    assert_eq!(
        SimulatedGpu::open(weak_reset).expect_err("reset unsupported rejected"),
        DriverError::UnsupportedDeviceProfile
    );
    let mut weak_clear = DeviceProfile::simulated_shared_fixture();
    weak_clear.memory_clear_supported = false;
    assert_eq!(weak_clear.safety_class(), SafetyClass::Exclusive);
    assert_eq!(
        SimulatedGpu::open(weak_clear).expect_err("clear unsupported rejected"),
        DriverError::UnsupportedDeviceProfile
    );
    assert_eq!(
        Identity::new(b"").expect_err("empty identity"),
        DriverError::InvalidIdentity
    );
    assert_eq!(
        Identity::new(b"has space").expect_err("space identity"),
        DriverError::InvalidIdentity
    );
}

fn check_reference_and_error_bounds() {
    let alice = identity(b"alice");
    let mut gpu = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    let input = b"reference workload 123";
    let rounds = 3u16;
    let _job = gpu.submit(alice, input, rounds).expect("submit reference");
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute reference")
        .expect("reference receipt");
    let mut reference_output = [0u8; MAX_JOB_BYTES];
    let measurement =
        reference_measure(input, rounds, &mut reference_output).expect("reference measurement");
    assert_eq!(&out[..input.len()], &reference_output[..input.len()]);
    let expected_reference_engine = 8 + (input.len() as u64) * u64::from(rounds) * 3;
    assert_eq!(measurement.engine_cycles, expected_reference_engine);
    let expected_measured_engine = expected_reference_engine.div_ceil(4) * 4;
    assert_eq!(receipt.engine_cycles, expected_measured_engine);
    assert_eq!(
        receipt.transfer_bytes_in + receipt.transfer_bytes_out,
        2 * input.len() as u64
    );
    assert_eq!(
        receipt.residency_cycles,
        receipt.engine_cycles + 2 * input.len() as u64
    );

    let report = ReferenceReport::from_execution(
        &gpu.profile(),
        &receipt,
        input,
        rounds,
        &out[..input.len()],
    )
    .expect("reference report");
    assert!(report.result_match);
    assert_eq!(report.device_id, gpu.profile().device_id);
    assert!(report.exclusive);
    assert!(report.unsafe_to_share);
    assert_eq!(report.generation, 1);
    assert_eq!(report.job_id, receipt.job_id);
    assert_eq!(report.engine_measured_cycles, receipt.engine_cycles);
    assert_eq!(report.engine_reference_cycles, expected_reference_engine);
    assert_eq!(
        report.engine_abs_error_cycles,
        receipt.engine_cycles - expected_reference_engine
    );
    assert!(report.engine_abs_error_cycles <= ENGINE_ERROR_BOUND_CYCLES);
    assert_eq!(report.engine_error_bound_cycles, ENGINE_ERROR_BOUND_CYCLES);
    assert!(report.engine_bound_ok);
    assert_eq!(report.transfer_in_measured_bytes, input.len() as u64);
    assert_eq!(report.transfer_in_reference_bytes, input.len() as u64);
    assert_eq!(report.transfer_in_abs_error_bytes, 0);
    assert_eq!(
        report.transfer_in_error_bound_bytes,
        TRANSFER_ERROR_BOUND_BYTES
    );
    assert!(report.transfer_in_bound_ok);
    assert_eq!(report.transfer_out_measured_bytes, input.len() as u64);
    assert_eq!(report.transfer_out_reference_bytes, input.len() as u64);
    assert_eq!(report.transfer_out_abs_error_bytes, 0);
    assert!(report.transfer_out_bound_ok);
    assert_eq!(
        report.residency_reference_cycles,
        measurement.residency_cycles
    );
    assert_eq!(
        report.residency_abs_error_cycles,
        report.engine_abs_error_cycles
    );
    assert!(report.residency_bound_ok);
    assert_eq!(report.queue_wait_measured_cycles, 0);
    assert_eq!(
        report.counters,
        CounterSources::uniform(CounterSource::Simulated)
    );
    assert!(report.simulated_ok());
    assert_eq!(report.status(), "pass_simulated");
    assert!(!report.physical_qualified());

    let mut rendered = [0u8; MAX_REPORT_BYTES];
    let rendered_len = report
        .render(&mut rendered)
        .expect("render reference report");
    let text = core::str::from_utf8(&rendered[..rendered_len]).expect("utf8 report");
    assert!(text.starts_with("GPU_REFERENCE_REPORT version=1 "));
    assert!(text.contains("qualification=simulated_fixture"));
    assert!(text.contains("physical_qualification=blocked"));
    assert!(text.contains("reason=no_qualified_physical_gpu"));
    assert!(text.contains("device_id=sim-gpu-exclusive-v1"));
    assert!(text.contains("exclusive=1 unsafe_to_share=1"));
    assert!(text.contains("result_match=1"));
    assert!(text.contains("engine_error_bound_cycles=4 engine_bound_ok=1 engine_source=simulated"));
    assert!(text.contains("transfer_in_bound_ok=1 transfer_source=simulated"));
    assert!(text.contains("transfer_out_bound_ok=1 transfer_source=simulated"));
    assert!(text.contains("residency_bound_ok=1 residency_source=simulated"));
    assert!(text.contains("queue_wait_source=simulated"));
    assert!(text.contains("status=pass_simulated physical_qualification=blocked"));
    assert!(!text.contains("physical_qualification=qualified"));

    let mut small = [0u8; 32];
    assert_eq!(report.render(&mut small), Err(DriverError::BufferTooSmall));

    let mut tampered = out;
    tampered[0] ^= 0xff;
    let failed = ReferenceReport::from_execution(
        &gpu.profile(),
        &receipt,
        input,
        rounds,
        &tampered[..input.len()],
    )
    .expect("tampered report");
    assert!(!failed.result_match);
    assert!(!failed.simulated_ok());
    assert_eq!(failed.status(), "fail_simulated");
    assert!(!failed.physical_qualified());
    let mut failed_buf = [0u8; MAX_REPORT_BYTES];
    let failed_len = failed
        .render(&mut failed_buf)
        .expect("render failed report");
    let failed_text = core::str::from_utf8(&failed_buf[..failed_len]).expect("utf8 failed");
    assert!(failed_text.contains("result_match=0"));
    assert!(failed_text.contains("status=fail_simulated physical_qualification=blocked"));

    assert_eq!(
        ReferenceReport::from_execution(
            &gpu.profile(),
            &receipt,
            input,
            rounds,
            &out[..input.len() - 1],
        )
        .expect_err("length mismatch"),
        DriverError::ReportMismatch
    );
}

#[test]
fn cumulative_budgets_queue_wait_and_weak_profiles_are_enforced() {
    let alice = identity(b"alice");
    let bob = identity(b"bob");
    let mut gpu =
        SimulatedGpu::open(DeviceProfile::simulated_shared_fixture()).expect("shared open");
    gpu.register_principal(alice, BudgetLimits::new(39, 1_000, 1_000, 1_000))
        .expect("register budgeted");
    assert_eq!(
        gpu.submit(alice, b"abcd", 1).expect("first within budget"),
        1
    );
    let reserved_first = gpu.account_snapshot(alice).expect("snapshot").reserved;
    assert_eq!(
        gpu.submit(alice, b"abcd", 1),
        Err(DriverError::BudgetExceeded)
    );
    assert_eq!(gpu.queue_len(), 1);
    assert_eq!(
        gpu.account_snapshot(alice)
            .expect("snapshot after reject")
            .reserved,
        reserved_first
    );
    assert_eq!(
        gpu.reconcile()
            .expect("reconcile after reject")
            .total_reserved,
        reserved_first
    );
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute first")
        .expect("first receipt");
    assert_eq!(receipt.job_id, 1);
    let after_charge = gpu.account_snapshot(alice).expect("charged snapshot");
    assert_eq!(after_charge.reserved, Usage::ZERO);
    assert_eq!(after_charge.charged.engine_cycles, receipt.engine_cycles);
    assert_eq!(after_charge.charged.queue_wait_cycles, 0);
    // Charged usage counts against the cumulative limit, and rejected work did not consume an id.
    assert_eq!(
        gpu.submit(alice, b"a", 1)
            .expect("small job fits remaining budget"),
        2
    );
    let _ = gpu.begin_reset().expect("reset budgeted device");

    let mut wait_gpu =
        SimulatedGpu::open(DeviceProfile::simulated_shared_fixture()).expect("shared open");
    wait_gpu
        .register_principal(alice, BudgetLimits::new(1_000, 27, 1_000, 1_000))
        .expect("register queue-wait budget");
    let _ = wait_gpu
        .submit(alice, b"abcd", 1)
        .expect("first with zero wait");
    assert_eq!(
        wait_gpu.submit(alice, b"x", 1),
        Err(DriverError::BudgetExceeded)
    );
    assert_eq!(wait_gpu.queue_len(), 1);

    let mut weak_dma = DeviceProfile::simulated_shared_fixture();
    weak_dma.dma_isolation = false;
    let mut weak_preemption = DeviceProfile::simulated_shared_fixture();
    weak_preemption.preemption_supported = false;
    for profile in [weak_dma, weak_preemption] {
        let mut weak = open_with_owner(profile, alice);
        assert_eq!(weak.safety_class(), SafetyClass::Exclusive);
        weak.register_principal(bob, generous_limits())
            .expect("register bob on weak profile");
        assert_eq!(weak.bind_owner(bob), Err(DriverError::DeviceExclusive));
        assert_eq!(
            weak.submit(bob, b"bob-work", 1),
            Err(DriverError::DeviceExclusive)
        );
        assert_eq!(weak.release_owner(bob), Err(DriverError::DeviceExclusive));
    }

    let max_identity = identity(&[b'a'; 32]);
    assert_eq!(max_identity.as_bytes().len(), 32);
    assert_eq!(
        Identity::new(&[b'a'; 33]).expect_err("oversized identity"),
        DriverError::InvalidIdentity
    );
    assert_eq!(
        Identity::new(b"bad\x7f").expect_err("non-printable identity"),
        DriverError::InvalidIdentity
    );
    assert_eq!(
        Identity::new(&[0x80]).expect_err("non-ascii identity"),
        DriverError::InvalidIdentity
    );
}

#[test]
fn reference_report_rejects_tampered_measurements_and_counter_provenance() {
    let alice = identity(b"alice");
    let mut gpu = open_with_owner(DeviceProfile::simulated_exclusive_fixture(), alice);
    let input = b"negative report workload";
    assert_eq!(input.len(), 24);
    let rounds = 2u16;
    let _ = gpu.submit(alice, input, rounds).expect("submit report job");
    let mut out = [0u8; MAX_JOB_BYTES];
    let receipt = gpu
        .execute_next(&mut out)
        .expect("execute report job")
        .expect("report receipt");
    let output = &out[..input.len()];
    let profile = gpu.profile();
    let base = ReferenceReport::from_execution(&profile, &receipt, input, rounds, output)
        .expect("valid report");
    assert!(base.simulated_ok());
    assert_eq!(base.status(), "pass_simulated");

    let mut bad_engine = receipt;
    bad_engine.engine_cycles += 8;
    let engine_report =
        ReferenceReport::from_execution(&profile, &bad_engine, input, rounds, output)
            .expect("engine report");
    assert!(!engine_report.engine_bound_ok);
    assert!(!engine_report.simulated_ok());
    assert_eq!(engine_report.status(), "fail_simulated");
    assert!(!engine_report.physical_qualified());

    let mut bad_in = receipt;
    bad_in.transfer_bytes_in += 1;
    let in_report = ReferenceReport::from_execution(&profile, &bad_in, input, rounds, output)
        .expect("transfer-in report");
    assert!(!in_report.transfer_in_bound_ok);
    assert!(!in_report.simulated_ok());
    assert_eq!(in_report.status(), "fail_simulated");

    let mut bad_out = receipt;
    bad_out.transfer_bytes_out -= 1;
    let out_report = ReferenceReport::from_execution(&profile, &bad_out, input, rounds, output)
        .expect("transfer-out report");
    assert!(!out_report.transfer_out_bound_ok);
    assert!(!out_report.simulated_ok());
    assert_eq!(out_report.status(), "fail_simulated");

    let mut bad_residency = receipt;
    bad_residency.residency_cycles += 8;
    let residency_report =
        ReferenceReport::from_execution(&profile, &bad_residency, input, rounds, output)
            .expect("residency report");
    assert!(!residency_report.residency_bound_ok);
    assert!(!residency_report.simulated_ok());
    assert_eq!(residency_report.status(), "fail_simulated");

    let mut inconsistent = receipt;
    inconsistent.residency_cycles += 1;
    let inconsistent_report =
        ReferenceReport::from_execution(&profile, &inconsistent, input, rounds, output)
            .expect("inconsistent report");
    assert!(inconsistent_report.residency_bound_ok);
    assert!(!inconsistent_report.simulated_ok());
    assert_eq!(inconsistent_report.status(), "fail_simulated");

    let mut bad_clear = receipt;
    bad_clear.memory_cleared_bytes = 0;
    let clear_report = ReferenceReport::from_execution(&profile, &bad_clear, input, rounds, output)
        .expect("cleared-bytes report");
    assert!(clear_report.result_match);
    assert!(clear_report.engine_bound_ok);
    assert!(!clear_report.simulated_ok());
    assert_eq!(clear_report.status(), "fail_simulated");
    let mut rendered = [0u8; MAX_REPORT_BYTES];
    let rendered_len = clear_report
        .render(&mut rendered)
        .expect("render failed report");
    let rendered_text = core::str::from_utf8(&rendered[..rendered_len]).expect("utf8 report");
    assert!(rendered_text.contains("memory_cleared_bytes=0"));
    assert!(rendered_text.contains("status=fail_simulated physical_qualification=blocked"));

    let mut bad_digest = receipt;
    bad_digest.output_digest ^= 1;
    let digest_report =
        ReferenceReport::from_execution(&profile, &bad_digest, input, rounds, output)
            .expect("digest report");
    assert!(!digest_report.result_match);
    assert!(!digest_report.simulated_ok());
    assert_eq!(digest_report.status(), "fail_simulated");

    let mut unavailable_profile = profile;
    unavailable_profile.counters = CounterSources::uniform(CounterSource::Unavailable);
    let mut unavailable_receipt = receipt;
    unavailable_receipt.counters = unavailable_profile.counters;
    let unavailable_report = ReferenceReport::from_execution(
        &unavailable_profile,
        &unavailable_receipt,
        input,
        rounds,
        output,
    )
    .expect("unavailable report");
    assert!(!unavailable_report.simulated_ok());
    assert_eq!(unavailable_report.status(), "fail_simulated");

    let mut mismatched_counters = receipt;
    mismatched_counters.counters = CounterSources::uniform(CounterSource::Estimated);
    assert_eq!(
        ReferenceReport::from_execution(&profile, &mismatched_counters, input, rounds, output),
        Err(DriverError::ReportMismatch)
    );
    assert_eq!(
        ReferenceReport::from_execution(&profile, &receipt, input, rounds + 1, output),
        Err(DriverError::ReportMismatch)
    );
}

#[test]
fn bounded_queue_charging_and_transfer_accounting() {
    check_bounded_queue_and_accounting();
}

#[test]
fn reset_cancels_queue_and_quarantines_unconfirmed_device() {
    check_reset_and_quarantine();
}

#[test]
fn memory_is_cleared_on_release_reset_and_never_stale() {
    check_memory_clearing();
}

#[test]
fn unsafe_to_share_device_is_exclusive_and_enforced() {
    check_exclusive_device();
}

#[test]
fn reference_measurement_and_error_bounds_report() {
    check_reference_and_error_bounds();
}

#[test]
fn gpu_simulated_drill() {
    check_bounded_queue_and_accounting();
    check_reset_and_quarantine();
    check_memory_clearing();
    check_exclusive_device();
    check_reference_and_error_bounds();
    println!(
        "GPU_DRILL status=pass_simulated qualification=simulated_fixture physical_qualification=blocked queue_bound=1 reset_quarantine=1 charging_transfer_error_bounds=1 memory_clearing=1 exclusive_device=1 reference_report=1"
    );
}
