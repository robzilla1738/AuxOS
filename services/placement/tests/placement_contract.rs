//! PLACE contract tests: deterministic placement optimizer, frozen simulated suite,
//! pressure/thermal/power re-evaluation, cancellation energy, and explicit cloud grants.

#![allow(clippy::expect_used)]

use auxos_placement_service::{
    AdmissionDenial, CacheKey, CacheResidency, CacheRule, ChangeTrigger, Checkpoint, Control,
    DEFAULT_CONFIG, DataReleaseGrant, ENGINE_LOCAL_CPU, ENGINE_LOCAL_GPU, ENGINE_LOCAL_NPU,
    ENGINE_REMOTE_CLOUD, EngineId, ExecutionOutcome, ExecutionReport, FROZEN_SUITE_CASE_COUNT, Job,
    Placement, PlacementConfig, PlacementError, PlacementService, PlanOutcome, PowerSource,
    PowerState, Precision, PressureLevel, PrivacyClass, Rejection, RunStatus, Selection, Stage,
    SuiteCaseStatus, SuiteReport, SuiteStatus, ThermalBand, ThermalState, WorkloadClass,
    frozen_suite, frozen_suite_digest_hex, frozen_suite_sha256, run_frozen_suite,
};

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

fn default_service() -> PlacementService {
    PlacementService::new(DEFAULT_CONFIG).expect("default service")
}

fn tiny_service() -> PlacementService {
    PlacementService::new(PlacementConfig::new(64 * 1024, 4 * 1024)).expect("tiny service")
}

fn selected(outcome: PlanOutcome) -> Selection {
    match outcome {
        PlanOutcome::Selected(selection) => Some(selection),
        PlanOutcome::Wait(_) => None,
    }
    .expect("expected selected placement")
}

fn wait(outcome: PlanOutcome) -> AdmissionDenial {
    match outcome {
        PlanOutcome::Wait(denial) => Some(denial),
        PlanOutcome::Selected(_) => None,
    }
    .expect("expected queued admission denial")
}

fn completed(outcome: ExecutionOutcome) -> ExecutionReport {
    match outcome {
        ExecutionOutcome::Completed(report) => Some(report),
        _ => None,
    }
    .expect("expected completed execution")
}

fn cancelled(outcome: ExecutionOutcome) -> ExecutionReport {
    match outcome {
        ExecutionOutcome::Cancelled(report) => Some(report),
        _ => None,
    }
    .expect("expected cancelled execution")
}

fn denied(outcome: ExecutionOutcome) -> AdmissionDenial {
    match outcome {
        ExecutionOutcome::Denied(denial) => Some(denial),
        _ => None,
    }
    .expect("expected denied execution")
}

fn interactive_job(id: u32, domain: u16, privacy: PrivacyClass) -> Job {
    Job {
        id,
        workload: WorkloadClass::Interactive,
        items: 1,
        steps: 8,
        deadline_us: 25_000,
        quality_floor_bps: 9_850,
        privacy_domain: domain,
        privacy,
        cache_rule: CacheRule::DomainScoped,
    }
}

fn compute_job(id: u32, domain: u16) -> Job {
    Job {
        id,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 150_000,
        quality_floor_bps: 9_700,
        privacy_domain: domain,
        privacy: PrivacyClass::Public,
        cache_rule: CacheRule::DomainScoped,
    }
}

fn suite_case(report: &SuiteReport, case_id: u32) -> &auxos_placement_service::SuiteCaseReport {
    report
        .cases
        .iter()
        .find(|case| case.case_id == case_id)
        .expect("suite case present")
}

#[test]
fn frozen_suite_meets_simulated_targets_and_reports_limits() {
    let report = run_frozen_suite(&DEFAULT_CONFIG).expect("frozen suite");
    assert_eq!(report.suite_name, "PLACE frozen mixed suite v1");
    assert_eq!(report.status, SuiteStatus::PassSimulated);
    assert!(report.all_targets_met);
    assert!(report.simulated);
    assert!(!report.hardware_qualified);
    assert_eq!(report.hardware_qualification, "blocked");
    assert_eq!(report.metric_provenance, "simulated_fixture_model");
    assert_eq!(report.case_count, FROZEN_SUITE_CASE_COUNT);
    assert_eq!(frozen_suite().len(), FROZEN_SUITE_CASE_COUNT);
    assert_eq!(report.denied_cases, 1);
    assert!(report.admission_target_met);
    assert_eq!(report.interaction_target_us, 25_000);
    assert_eq!(report.interactive_completed, 5);
    assert_eq!(report.interactive_denied, 1);
    assert_eq!(report.interactive_p95_latency_us, 13_050);
    assert!(report.interaction_target_met);
    assert_eq!(report.compute_completed, 8);
    assert_eq!(report.adaptive_median_energy_per_result_uj, 5_405);
    assert_eq!(report.adaptive_mean_quality_bps, 9_890);
    assert_eq!(report.adaptive_accepted_items, 69);
    assert_eq!(report.adaptive_total_energy_uj, 345_780);
    assert_eq!(report.adaptive_cold_loads, 7);
    assert_eq!(report.adaptive_cold_load_energy_uj, 35_000);
    assert_eq!(report.adaptive_failed_attempts, 1);
    assert_eq!(report.adaptive_failed_attempt_energy_uj, 5_000);
    assert_eq!(report.adaptive_failed_cold_load_energy_uj, 5_000);
    assert_eq!(report.cloud_fallbacks, 0);
    assert_eq!(report.cloud_withheld_denials, 1);
    assert_eq!(report.compute_target_bps, 2_000);
    assert_eq!(report.compute_improvement_bps, 3_892);
    assert!(report.compute_target_met);
    assert_eq!(report.quality_delta_bps, 0);
    assert!(report.quality_target_met);

    let fixed = report.baseline.expect("fixed baseline feasible");
    assert_eq!(
        fixed.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Cold,
        }
    );
    assert_eq!(fixed.median_energy_per_result_uj, 8_850);
    assert_eq!(fixed.mean_quality_bps, 9_890);
    assert_eq!(fixed.completed_cases, 13);
    assert_eq!(fixed.cold_loads, 14);
    assert_eq!(fixed.failed_attempt_energy_uj, 5_000);
    assert!(fixed.simulated);
    assert!(!fixed.hardware_qualified);

    for case in &report.cases {
        assert!(case.simulated);
        assert!(!case.hardware_qualified);
    }

    let denied_case = suite_case(&report, 6);
    assert!(denied_case.expected_denied);
    assert_eq!(denied_case.status, SuiteCaseStatus::Denied);
    assert!(denied_case.cloud_withheld);
    assert!(denied_case.placement.is_none());
    assert_eq!(denied_case.energy_uj, 0);

    let cold_public = suite_case(&report, 1);
    assert_eq!(
        cold_public.placement,
        Some(Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Pinned,
        })
    );
    assert!(!cold_public.cache_hit);
    assert_eq!(cold_public.cold_loads, 1);
    assert_eq!(cold_public.energy_uj, 12_600);
    assert_eq!(cold_public.latency_us, 11_200);

    let warm_public = suite_case(&report, 2);
    assert!(warm_public.cache_hit);
    assert_eq!(warm_public.latency_us, 8_700);
    assert_eq!(warm_public.energy_uj, 7_600);

    let private_domain = suite_case(&report, 3);
    assert!(!private_domain.cache_hit);
    assert_eq!(private_domain.latency_us, 11_200);
    assert_eq!(private_domain.energy_uj, 12_600);

    let hot_interactive = suite_case(&report, 5);
    assert_eq!(hot_interactive.latency_us, 13_050);
    assert_eq!(hot_interactive.energy_uj, 8_740);

    let cold_compute = suite_case(&report, 7);
    assert_eq!(cold_compute.energy_per_result_uj, 3_875);
    let warm_compute = suite_case(&report, 8);
    assert!(warm_compute.cache_hit);
    assert_eq!(warm_compute.energy_per_result_uj, 3_250);
    let warm_compute_repeat = suite_case(&report, 9);
    assert!(warm_compute_repeat.cache_hit);
    assert_eq!(warm_compute_repeat.energy_per_result_uj, 3_250);

    let hot_compute = suite_case(&report, 10);
    assert_eq!(
        hot_compute.placement,
        Some(Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 2,
            residency: CacheResidency::Pinned,
        })
    );
    assert_eq!(hot_compute.latency_us, 53_100);
    assert_eq!(hot_compute.energy_per_result_uj, 5_405);

    let battery = suite_case(&report, 11);
    assert_eq!(
        battery.placement.map(|placement| placement.residency),
        Some(CacheResidency::Pinned)
    );
    assert_eq!(battery.energy_per_result_uj, 3_875);

    let high_pressure = suite_case(&report, 12);
    assert_eq!(
        high_pressure.placement,
        Some(Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 2,
            residency: CacheResidency::Warm,
        })
    );
    assert!(high_pressure.cache_hit);
    assert_eq!(high_pressure.evictions, 0);
    assert_eq!(high_pressure.energy_per_result_uj, 4_700);

    let critical_memory = suite_case(&report, 13);
    assert_eq!(
        critical_memory.placement,
        Some(Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Cold,
        })
    );
    assert_eq!(critical_memory.evictions, 4);
    assert_eq!(critical_memory.energy_per_result_uj, 8_225);

    let ephemeral = suite_case(&report, 14);
    assert_eq!(
        ephemeral.placement,
        Some(Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 4,
            residency: CacheResidency::Cold,
        })
    );
    assert_eq!(ephemeral.failed_attempts, 1);
    assert_eq!(ephemeral.failed_attempt_energy_uj, 5_000);
    assert_eq!(ephemeral.cold_loads, 2);
    assert_eq!(ephemeral.energy_uj, 36_000);
    assert_eq!(ephemeral.energy_per_result_uj, 4_500);

    let digest_hex = core::str::from_utf8(&report.suite_digest_hex).expect("digest hex");
    assert_eq!(digest_hex.len(), 64);
    assert!(
        digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    assert_eq!(report.suite_sha256, frozen_suite_sha256());
    assert_eq!(report.suite_digest_hex, frozen_suite_digest_hex());
    assert_eq!(
        digest_hex,
        "bde9d1cce4a4e642fddee5bfe658bbb568e4b89ed2ef2af0a9a7a99e9f00a2b3"
    );

    println!(
        "PLACE_DRILL status=pass_simulated interaction_p95_us={} interaction_target_us={} compute_improvement_bps={} quality_delta_bps={} cold_loads={} failed_attempts={} failed_attempt_energy_uj={} cloud_fallbacks={} cloud_withheld_denials={} hardware_qualification={}",
        report.interactive_p95_latency_us,
        report.interaction_target_us,
        report.compute_improvement_bps,
        report.quality_delta_bps,
        report.adaptive_cold_loads,
        report.adaptive_failed_attempts,
        report.adaptive_failed_attempt_energy_uj,
        report.cloud_fallbacks,
        report.cloud_withheld_denials,
        report.hardware_qualification,
    );
    println!("PLACE_SUITE_SHA256={digest_hex}");
}

#[test]
fn selects_engine_precision_batch_and_residency_with_explicit_reasons() {
    let mut service = default_service();
    let interactive = interactive_job(1, 1, PrivacyClass::Public);
    let planned = selected(service.plan(&interactive).expect("plan interactive"));
    assert_eq!(
        planned.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Pinned,
        }
    );
    assert_eq!(planned.latency_us, 11_200);
    assert_eq!(planned.energy_uj, 12_600);
    assert_eq!(planned.power_mw, 4_800);
    assert_eq!(planned.quality_bps, 9_890);
    assert_eq!(planned.peak_transient_bytes, 3_473_408);
    assert!(planned.cold_load);
    assert!(!planned.cache_hit);
    assert_eq!(planned.eviction_count, 0);
    assert!(planned.simulated);
    assert!(!planned.hardware_qualified);
    assert!(planned.feasible_candidates >= 1);

    let report = completed(service.execute(&interactive).expect("execute interactive"));
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.accepted_items, 1);
    assert_eq!(report.energy_uj, 12_600);
    assert_eq!(report.latency_us, 11_200);
    assert_eq!(report.cold_load_us, 2_500);
    assert_eq!(report.cold_load_energy_uj, 5_000);
    assert_eq!(report.compute_energy_uj, 7_600);
    assert!(report.cached_resident);
    assert_eq!(report.selection, planned);
    assert!(planned.feasible_candidates > 1);

    let key = CacheKey {
        engine: ENGINE_LOCAL_NPU,
        precision: Precision::Int8,
        privacy_domain: 1,
        privacy: PrivacyClass::Public,
    };
    assert_eq!(service.cache_count(), 1);
    assert!(service.is_cached(&key));
    let ledger = service.ledger();
    assert_eq!(ledger.completed_executions, 1);
    assert_eq!(ledger.accepted_items, 1);
    assert_eq!(ledger.cold_loads, 1);
    assert_eq!(ledger.cold_load_energy_uj, 5_000);
    assert_eq!(ledger.success_energy_uj, 12_600);
    assert_eq!(ledger.total_energy_uj, 12_600);

    let hit = selected(service.plan(&interactive).expect("plan hit"));
    assert_eq!(hit.placement, planned.placement);
    assert!(hit.cache_hit);
    assert!(!hit.cold_load);
    assert_eq!(hit.latency_us, 8_700);
    assert_eq!(hit.energy_uj, 7_600);
    let report = completed(service.execute(&interactive).expect("execute hit"));
    assert!(report.selection.cache_hit);
    assert_eq!(report.energy_uj, 7_600);
    assert_eq!(report.cold_load_energy_uj, 0);
    assert_eq!(service.ledger().cold_loads, 1);
    assert_eq!(service.ledger().completed_executions, 2);
    assert_eq!(service.ledger().total_energy_uj, 20_200);
    let invariants = service.verify_invariants().expect("invariants");
    assert_eq!(invariants.cache_entries, 1);
    assert_eq!(invariants.memory.transient_used_bytes, 0);

    let compute = compute_job(2, 5);

    let cpu_fp16 = service
        .evaluate(
            &interactive,
            Placement {
                engine: ENGINE_LOCAL_CPU,
                precision: Precision::Fp16,
                batch: 1,
                residency: CacheResidency::Cold,
            },
        )
        .expect("eval cpu fp16");
    assert!(
        cpu_fp16
            .rejections
            .contains(Rejection::PrecisionUnsupported)
    );
    assert!(!cpu_fp16.feasible);

    let gpu_int4 = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_GPU,
                precision: Precision::Int4,
                batch: 1,
                residency: CacheResidency::Cold,
            },
        )
        .expect("eval gpu int4");
    assert!(
        gpu_int4
            .rejections
            .contains(Rejection::QuantizationUnevaluated)
    );
    assert!(!gpu_int4.rejections.contains(Rejection::QualityBelowFloor));
    assert!(!gpu_int4.feasible);

    let npu_int4 = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int4,
                batch: 1,
                residency: CacheResidency::Cold,
            },
        )
        .expect("eval npu int4");
    assert!(
        npu_int4
            .rejections
            .contains(Rejection::QuantizationUnevaluated)
    );

    let cpu_int4 = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_CPU,
                precision: Precision::Int4,
                batch: 1,
                residency: CacheResidency::Cold,
            },
        )
        .expect("eval cpu int4");
    assert!(cpu_int4.feasible);
    assert!(cpu_int4.rejections.is_empty());

    let strict = Job {
        id: 3,
        workload: WorkloadClass::Interactive,
        items: 1,
        steps: 8,
        deadline_us: 25_000,
        quality_floor_bps: 9_900,
        privacy_domain: 3,
        privacy: PrivacyClass::Private,
        cache_rule: CacheRule::DomainScoped,
    };
    let strict_plan = selected(service.plan(&strict).expect("strict plan"));
    assert_eq!(
        strict_plan.placement,
        Placement {
            engine: ENGINE_LOCAL_GPU,
            precision: Precision::Fp16,
            batch: 1,
            residency: CacheResidency::Pinned,
        }
    );
    assert_eq!(strict_plan.latency_us, 13_620);
    assert_eq!(strict_plan.energy_uj, 33_660);
    assert!(strict_plan.cold_load);
    assert_eq!(strict_plan.feasible_candidates, 3);
}

#[test]
fn memory_pressure_limits_residency_and_batch_and_evicts_under_critical_pressure() {
    let mut service = default_service();
    let compute = compute_job(10, 5);
    let initial = selected(service.plan(&compute).expect("initial plan"));
    assert_eq!(
        initial.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 4,
            residency: CacheResidency::Pinned,
        }
    );
    assert_eq!(initial.energy_uj, 31_000);
    assert_eq!(initial.latency_us, 20_800);
    assert_eq!(
        completed(service.execute(&compute).expect("execute")).energy_uj,
        31_000
    );

    service
        .set_external_memory_used(48 * MIB)
        .expect("elevated external memory");
    assert_eq!(service.pressure(), PressureLevel::High);
    let pinned_b4 = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 4,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval pinned b4");
    assert!(pinned_b4.rejections.contains(Rejection::PressureLimited));
    assert!(pinned_b4.rejections.contains(Rejection::BatchLimited));
    let pinned_b2 = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 2,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval pinned b2");
    assert!(pinned_b2.rejections.contains(Rejection::PressureLimited));

    let high_plan = selected(service.plan(&compute).expect("high plan"));
    assert_eq!(
        high_plan.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 2,
            residency: CacheResidency::Warm,
        }
    );
    assert!(high_plan.cache_hit);
    assert_eq!(high_plan.energy_uj, 37_600);
    assert_eq!(high_plan.latency_us, 35_400);
    assert_eq!(high_plan.eviction_count, 0);
    let report = completed(service.execute(&compute).expect("execute high"));
    assert_eq!(report.energy_uj, 37_600);
    assert_eq!(report.evictions_applied, 0);
    assert_eq!(service.ledger().cold_loads, 1);

    service
        .set_external_memory_used(56 * MIB)
        .expect("critical external memory");
    assert_eq!(service.pressure(), PressureLevel::Critical);
    let warm = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 1,
                residency: CacheResidency::Warm,
            },
        )
        .expect("eval warm critical");
    assert!(warm.rejections.contains(Rejection::PressureLimited));

    let critical_plan = selected(service.plan(&compute).expect("critical plan"));
    assert_eq!(
        critical_plan.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Cold,
        }
    );
    assert!(!critical_plan.cache_hit);
    assert!(critical_plan.cold_load);
    assert_eq!(critical_plan.eviction_count, 1);
    assert_eq!(
        critical_plan.evictions[0],
        Some(CacheKey {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            privacy_domain: 5,
            privacy: PrivacyClass::Public,
        })
    );
    assert_eq!(critical_plan.energy_uj, 65_800);
    assert_eq!(critical_plan.latency_us, 72_100);
    let report = completed(service.execute(&compute).expect("execute critical"));
    assert_eq!(report.evictions_applied, 1);
    assert_eq!(report.energy_uj, 65_800);
    assert_eq!(service.cache_count(), 0);
    assert_eq!(service.ledger().cold_loads, 2);
    assert_eq!(service.ledger().failed_attempts, 0);
    let invariants = service.verify_invariants().expect("invariants");
    assert_eq!(invariants.memory.external_used_bytes, 56 * MIB);
    assert_eq!(invariants.memory.cache_used_bytes, 0);
    assert_eq!(invariants.memory.transient_used_bytes, 0);
}

#[test]
fn evicts_warm_before_pinned_and_enforces_cache_capacity() {
    let mut service = default_service();
    let job1 = interactive_job(21, 1, PrivacyClass::Public);
    let report1 = completed(service.execute(&job1).expect("job1"));
    assert!(report1.cached_resident);
    assert_eq!(service.cache_count(), 1);

    service
        .set_external_memory_used(48 * MIB)
        .expect("high external memory");
    assert_eq!(service.pressure(), PressureLevel::High);
    let job2 = interactive_job(22, 2, PrivacyClass::Public);
    let plan2 = selected(service.plan(&job2).expect("plan2"));
    assert_eq!(
        plan2.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Warm,
        }
    );
    assert!(plan2.cold_load);
    assert!(!plan2.cache_hit);
    let _job2_report = completed(service.execute(&job2).expect("job2"));
    assert_eq!(service.cache_count(), 2);
    let key1 = CacheKey {
        engine: ENGINE_LOCAL_NPU,
        precision: Precision::Int8,
        privacy_domain: 1,
        privacy: PrivacyClass::Public,
    };
    let key2 = CacheKey {
        engine: ENGINE_LOCAL_NPU,
        precision: Precision::Int8,
        privacy_domain: 2,
        privacy: PrivacyClass::Public,
    };
    assert!(service.is_cached(&key1));
    assert!(service.is_cached(&key2));

    service
        .set_external_memory_used(52_960_960)
        .expect("critical external memory");
    assert_eq!(service.pressure(), PressureLevel::Critical);
    let job3 = interactive_job(23, 3, PrivacyClass::Public);
    let plan3 = selected(service.plan(&job3).expect("plan3"));
    assert_eq!(
        plan3.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 1,
            residency: CacheResidency::Cold,
        }
    );
    assert_eq!(plan3.eviction_count, 1);
    assert_eq!(plan3.evictions[0], Some(key2));
    let report3 = completed(service.execute(&job3).expect("job3"));
    assert_eq!(report3.evictions_applied, 1);
    assert_eq!(service.cache_count(), 1);
    assert!(service.is_cached(&key1));
    assert!(!service.is_cached(&key2));
    let invariants = service.verify_invariants().expect("invariants");
    assert_eq!(invariants.cache_entries, 1);

    let mut capacity_service = default_service();
    for domain in 1u16..=8 {
        let job = interactive_job(100 + domain as u32, domain, PrivacyClass::Public);
        let plan = selected(capacity_service.plan(&job).expect("capacity plan"));
        assert_eq!(
            plan.placement,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 1,
                residency: CacheResidency::Pinned,
            }
        );
        assert_eq!(plan.eviction_count, 0);
        let _report = completed(capacity_service.execute(&job).expect("capacity execute"));
    }
    assert_eq!(capacity_service.cache_count(), 8);
    let job9 = interactive_job(109, 9, PrivacyClass::Public);
    let plan9 = selected(capacity_service.plan(&job9).expect("plan9"));
    assert_eq!(plan9.eviction_count, 1);
    assert_eq!(
        plan9.evictions[0],
        Some(CacheKey {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            privacy_domain: 1,
            privacy: PrivacyClass::Public,
        })
    );
    let _report9 = completed(capacity_service.execute(&job9).expect("execute9"));
    assert_eq!(capacity_service.cache_count(), 8);
    assert!(!capacity_service.is_cached(&CacheKey {
        engine: ENGINE_LOCAL_NPU,
        precision: Precision::Int8,
        privacy_domain: 1,
        privacy: PrivacyClass::Public,
    }));
    for domain in 2u16..=9 {
        assert!(capacity_service.is_cached(&CacheKey {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            privacy_domain: domain,
            privacy: PrivacyClass::Public,
        }));
    }
    let _summary = capacity_service
        .verify_invariants()
        .expect("capacity invariants");
}

#[test]
fn reevaluates_on_thermal_and_power_change_without_unsafe_fallback() {
    let mut service = default_service();
    let compute = compute_job(30, 5);
    let initial = selected(service.plan(&compute).expect("initial compute"));
    assert_eq!(
        initial.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 4,
            residency: CacheResidency::Pinned,
        }
    );
    let _initial_report = completed(service.execute(&compute).expect("execute initial"));

    service
        .set_thermal(ThermalState::new(86_000))
        .expect("hot thermal");
    assert_eq!(service.thermal_band(), ThermalBand::Hot);
    let re_eval = service
        .reevaluate(&compute, initial.placement, ChangeTrigger::Thermal)
        .expect("thermal reevaluation");
    assert_eq!(re_eval.trigger, ChangeTrigger::Thermal);
    assert!(re_eval.changed);
    assert_eq!(re_eval.previous, initial.placement);
    let hot = selected(re_eval.outcome);
    assert_eq!(
        hot.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 2,
            residency: CacheResidency::Pinned,
        }
    );
    assert!(hot.cache_hit);
    assert_eq!(hot.latency_us, 53_100);
    assert_eq!(hot.energy_uj, 43_240);
    let batch4_hot = service
        .evaluate(
            &compute,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 4,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval hot b4");
    assert!(batch4_hot.rejections.contains(Rejection::BatchLimited));
    let hot_report = completed(service.execute(&compute).expect("execute hot"));
    assert_eq!(hot_report.energy_uj, 43_240);
    assert_eq!(hot_report.latency_us, 53_100);

    service
        .set_thermal(ThermalState::new(97_000))
        .expect("critical thermal");
    assert_eq!(service.thermal_band(), ThermalBand::Critical);
    assert_eq!(service.power_budget_mw(), 9_000);
    let interactive = interactive_job(31, 1, PrivacyClass::Public);
    let denial = wait(service.plan(&interactive).expect("critical plan"));
    assert!(denial.cloud_withheld);
    assert!(denial.counts.thermal_limit > 0);
    assert!(denial.counts.deadline_missed > 0);
    assert!(denial.counts.cloud_grant_required > 0);
    assert!(denial.simulated);
    assert!(!denial.hardware_qualified);
    let cpu = service
        .evaluate(
            &interactive,
            Placement {
                engine: ENGINE_LOCAL_CPU,
                precision: Precision::Int8,
                batch: 1,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval cpu critical");
    assert!(cpu.rejections.contains(Rejection::DeadlineMissed));
    assert!(!cpu.rejections.contains(Rejection::ThermalLimit));
    assert!(!cpu.feasible);
    let gpu = service
        .evaluate(
            &interactive,
            Placement {
                engine: ENGINE_LOCAL_GPU,
                precision: Precision::Int8,
                batch: 1,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval gpu critical");
    assert!(gpu.rejections.contains(Rejection::ThermalLimit));
    let cloud = service
        .evaluate(
            &interactive,
            Placement {
                engine: ENGINE_REMOTE_CLOUD,
                precision: Precision::Fp16,
                batch: 4,
                residency: CacheResidency::Cold,
            },
        )
        .expect("eval cloud critical");
    assert!(cloud.rejections.contains(Rejection::CloudGrantRequired));
    assert!(!cloud.cold_load);
    let critical_denied = denied(service.execute(&interactive).expect("critical execute"));
    assert!(critical_denied.cloud_withheld);
    assert_eq!(service.ledger().denied_admissions, 1);

    service
        .set_thermal(ThermalState::new(45_000))
        .expect("nominal thermal");
    let strict = Job {
        id: 32,
        workload: WorkloadClass::Interactive,
        items: 1,
        steps: 8,
        deadline_us: 25_000,
        quality_floor_bps: 9_900,
        privacy_domain: 3,
        privacy: PrivacyClass::Private,
        cache_rule: CacheRule::DomainScoped,
    };
    let gpu_plan = selected(service.plan(&strict).expect("strict gpu plan"));
    assert_eq!(
        gpu_plan.placement,
        Placement {
            engine: ENGINE_LOCAL_GPU,
            precision: Precision::Fp16,
            batch: 1,
            residency: CacheResidency::Pinned,
        }
    );
    assert_eq!(gpu_plan.latency_us, 13_620);
    assert_eq!(gpu_plan.energy_uj, 33_660);
    let _strict_report = completed(service.execute(&strict).expect("strict execute"));

    service
        .set_power(PowerState::battery(15, true))
        .expect("battery saver");
    assert_eq!(service.power_budget_mw(), 12_000);
    let power_re_eval = service
        .reevaluate(&strict, gpu_plan.placement, ChangeTrigger::Power)
        .expect("power reevaluation");
    assert_eq!(power_re_eval.trigger, ChangeTrigger::Power);
    assert!(power_re_eval.changed);
    let power_denial = wait(power_re_eval.outcome);
    assert!(power_denial.cloud_withheld);
    assert!(power_denial.counts.power_limit > 0);
    assert!(power_denial.counts.cloud_grant_required > 0);
    let gpu_power = service
        .evaluate(
            &strict,
            Placement {
                engine: ENGINE_LOCAL_GPU,
                precision: Precision::Fp16,
                batch: 1,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval gpu power");
    assert!(gpu_power.rejections.contains(Rejection::PowerLimit));
    let power_denied = denied(service.execute(&strict).expect("power execute"));
    assert!(power_denied.cloud_withheld);
    assert_eq!(service.ledger().denied_admissions, 2);
    assert_eq!(service.ledger().cloud_executions, 0);
    assert_eq!(
        service.power(),
        PowerState {
            source: PowerSource::Battery,
            battery_percent: 15,
            power_saver: true,
        }
    );
    let _summary = service.verify_invariants().expect("invariants");
}

#[test]
fn cloud_requires_explicit_grant_and_never_falls_back_without_one() {
    let mut service = tiny_service();
    let job = Job {
        id: 77,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 200_000,
        quality_floor_bps: 9_700,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        cache_rule: CacheRule::DomainScoped,
    };
    let cloud_placement = Placement {
        engine: ENGINE_REMOTE_CLOUD,
        precision: Precision::Fp16,
        batch: 4,
        residency: CacheResidency::Cold,
    };
    let cloud_eval = service.evaluate(&job, cloud_placement).expect("eval cloud");
    assert!(
        cloud_eval
            .rejections
            .contains(Rejection::CloudGrantRequired)
    );
    assert!(!cloud_eval.feasible);
    assert!(!cloud_eval.cold_load);
    assert_eq!(cloud_eval.latency_us, 44_480);
    assert_eq!(cloud_eval.energy_uj, 18_160);
    assert_eq!(cloud_eval.peak_transient_bytes, 32 * KIB);
    assert_eq!(cloud_eval.power_mw, 1_900);

    let plan_denial = wait(service.plan(&job).expect("plan without grant"));
    assert!(plan_denial.cloud_withheld);
    assert!(plan_denial.counts.cloud_grant_required > 0);
    assert!(plan_denial.counts.memory_capacity > 0);
    let denied_denial = denied(service.execute(&job).expect("execute without grant"));
    assert!(denied_denial.cloud_withheld);
    let ledger = service.ledger();
    assert_eq!(ledger.denied_admissions, 1);
    assert_eq!(ledger.completed_executions, 0);
    assert_eq!(ledger.accepted_items, 0);
    assert_eq!(ledger.total_energy_uj, 0);
    assert_eq!(ledger.cloud_executions, 0);

    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 0,
            job_id: 77,
            privacy_domain: 9,
            privacy: PrivacyClass::Public,
            max_uses: 1,
        }),
        Err(PlacementError::InvalidGrant)
    );
    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 1,
            job_id: 77,
            privacy_domain: 9,
            privacy: PrivacyClass::Public,
            max_uses: 0,
        }),
        Err(PlacementError::InvalidGrant)
    );
    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 1,
            job_id: 77,
            privacy_domain: 0,
            privacy: PrivacyClass::Public,
            max_uses: 1,
        }),
        Err(PlacementError::InvalidGrant)
    );

    let mismatched = DataReleaseGrant {
        grant_id: 3,
        job_id: 78,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        max_uses: 1,
    };
    assert!(service.register_grant(mismatched).is_ok());
    assert_eq!(service.grant_remaining(3), Some(1));
    assert!(wait(service.plan(&job).expect("mismatched grant")).cloud_withheld);

    let valid = DataReleaseGrant {
        grant_id: 4,
        job_id: 77,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        max_uses: 1,
    };
    assert!(service.register_grant(valid).is_ok());
    assert_eq!(service.grant_remaining(4), Some(1));
    let granted = selected(service.plan(&job).expect("granted plan"));
    assert_eq!(granted.placement, cloud_placement);
    assert_eq!(granted.cloud_grant_id, Some(4));
    assert_eq!(granted.latency_us, 44_480);
    assert_eq!(granted.energy_uj, 18_160);
    assert!(granted.simulated);
    assert!(!granted.hardware_qualified);
    let report = completed(service.execute(&job).expect("granted execute"));
    assert_eq!(report.energy_uj, 18_160);
    assert_eq!(report.accepted_items, 8);
    assert_eq!(report.cloud_grant_id, Some(4));
    assert_eq!(service.grant_remaining(4), None);
    assert_eq!(service.ledger().cloud_executions, 1);

    let exhausted = wait(service.plan(&job).expect("exhausted grant"));
    assert!(exhausted.cloud_withheld);
    assert!(exhausted.counts.cloud_grant_required > 0);
    let re_denied = denied(service.execute(&job).expect("execute exhausted"));
    assert!(re_denied.cloud_withheld);
    assert_eq!(service.ledger().cloud_executions, 1);
    assert_eq!(service.ledger().completed_executions, 1);
    assert_eq!(service.ledger().denied_admissions, 2);

    let revocable = DataReleaseGrant {
        grant_id: 5,
        job_id: 77,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        max_uses: 2,
    };
    assert!(service.register_grant(revocable).is_ok());
    assert_eq!(service.grant_remaining(5), Some(2));
    let planned_revocable = selected(service.plan(&job).expect("revocable plan"));
    assert_eq!(planned_revocable.cloud_grant_id, Some(5));
    assert!(service.revoke_grant(5).is_ok());
    assert_eq!(service.grant_remaining(5), None);
    assert!(wait(service.plan(&job).expect("revoked plan")).cloud_withheld);
    assert_eq!(service.revoke_grant(99), Err(PlacementError::GrantNotFound));

    let sixth = DataReleaseGrant {
        grant_id: 6,
        job_id: 80,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        max_uses: 1,
    };
    assert!(service.register_grant(sixth).is_ok());
    assert_eq!(
        service.register_grant(sixth),
        Err(PlacementError::InvalidGrant)
    );
    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 7,
            job_id: 81,
            privacy_domain: 9,
            privacy: PrivacyClass::Public,
            max_uses: 1,
        }),
        Err(PlacementError::GrantTableFull)
    );
    let _summary = service.verify_invariants().expect("invariants");
}

#[test]
fn cancellation_charges_cold_load_and_failed_attempt_energy() {
    let mut service = default_service();
    let ephemeral = Job {
        id: 301,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 150_000,
        quality_floor_bps: 9_700,
        privacy_domain: 7,
        privacy: PrivacyClass::Private,
        cache_rule: CacheRule::Ephemeral,
    };
    let planned = selected(service.plan(&ephemeral).expect("ephemeral plan"));
    assert_eq!(
        planned.placement,
        Placement {
            engine: ENGINE_LOCAL_NPU,
            precision: Precision::Int8,
            batch: 4,
            residency: CacheResidency::Cold,
        }
    );
    assert!(planned.cold_load);
    assert!(!planned.cache_hit);
    let pinned = service
        .evaluate(
            &ephemeral,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 4,
                residency: CacheResidency::Pinned,
            },
        )
        .expect("eval ephemeral pinned");
    assert!(pinned.rejections.contains(Rejection::PrivacyDenied));
    let warm = service
        .evaluate(
            &ephemeral,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 4,
                residency: CacheResidency::Warm,
            },
        )
        .expect("eval ephemeral warm");
    assert!(warm.rejections.contains(Rejection::PrivacyDenied));

    let mut checkpoints_seen = 0u32;
    let mut cancel_after_load = |checkpoint: Checkpoint| {
        checkpoints_seen += 1;
        match checkpoint.stage {
            auxos_placement_service::Stage::AfterLoad => Control::Cancel,
            _ => Control::Continue,
        }
    };
    let outcome = service
        .execute_with_checkpoints(&ephemeral, &mut cancel_after_load)
        .expect("cancel after load");
    let report = cancelled(outcome);
    assert_eq!(report.status, RunStatus::Cancelled);
    assert_eq!(report.energy_uj, 5_000);
    assert_eq!(report.latency_us, 2_500);
    assert_eq!(report.accepted_items, 0);
    assert!(report.cold_load_performed);
    assert_eq!(report.cold_load_energy_uj, 5_000);
    assert_eq!(report.compute_energy_uj, 0);
    assert_eq!(report.transfer_energy_uj, 0);
    assert!(!report.cached_resident);
    assert_eq!(checkpoints_seen, 2);
    let ledger = service.ledger();
    assert_eq!(ledger.cancelled_executions, 1);
    assert_eq!(ledger.failed_attempts, 1);
    assert_eq!(ledger.failed_attempt_energy_uj, 5_000);
    assert_eq!(ledger.failed_cold_load_energy_uj, 5_000);
    assert_eq!(ledger.failed_compute_energy_uj, 0);
    assert_eq!(ledger.cold_loads, 1);
    assert_eq!(ledger.cold_load_energy_uj, 5_000);
    assert_eq!(ledger.success_energy_uj, 0);
    assert_eq!(ledger.total_energy_uj, 5_000);
    assert_eq!(ledger.completed_executions, 0);
    assert_eq!(ledger.accepted_items, 0);
    assert_eq!(service.cache_count(), 0);
    let invariants = service.verify_invariants().expect("cancel invariants");
    assert_eq!(invariants.memory.transient_used_bytes, 0);

    let retry = completed(service.execute(&ephemeral).expect("retry ephemeral"));
    assert_eq!(retry.energy_uj, 31_000);
    assert_eq!(retry.latency_us, 20_800);
    assert_eq!(retry.accepted_items, 8);
    assert!(!retry.cached_resident);
    assert_eq!(service.cache_count(), 0);
    let ledger = service.ledger();
    assert_eq!(ledger.completed_executions, 1);
    assert_eq!(ledger.cancelled_executions, 1);
    assert_eq!(ledger.accepted_items, 8);
    assert_eq!(ledger.success_energy_uj, 31_000);
    assert_eq!(ledger.failed_attempt_energy_uj, 5_000);
    assert_eq!(ledger.total_energy_uj, 36_000);
    assert_eq!(ledger.cold_loads, 2);
    assert_eq!(ledger.cold_load_energy_uj, 10_000);
    let invariants = service.verify_invariants().expect("retry invariants");
    assert_eq!(invariants.ledger.total_energy_uj, 36_000);

    let mut early_service = default_service();
    let interactive = interactive_job(40, 1, PrivacyClass::Public);
    let mut cancel_before_load = |checkpoint: Checkpoint| match checkpoint.stage {
        auxos_placement_service::Stage::BeforeLoad => Control::Cancel,
        _ => Control::Continue,
    };
    let early = cancelled(
        early_service
            .execute_with_checkpoints(&interactive, &mut cancel_before_load)
            .expect("early cancel"),
    );
    assert_eq!(early.status, RunStatus::Cancelled);
    assert_eq!(early.energy_uj, 0);
    assert_eq!(early.latency_us, 0);
    assert_eq!(early.accepted_items, 0);
    assert!(!early.cold_load_performed);
    assert_eq!(early.evictions_applied, 0);
    let ledger = early_service.ledger();
    assert_eq!(ledger.failed_attempts, 1);
    assert_eq!(ledger.failed_attempt_energy_uj, 0);
    assert_eq!(ledger.cold_loads, 0);
    assert_eq!(ledger.total_energy_uj, 0);
    assert_eq!(early_service.cache_count(), 0);
    let _early_invariants = early_service.verify_invariants().expect("early invariants");

    let mut mid_service = default_service();
    let compute = compute_job(41, 5);
    let mut cancel_after_batch = |checkpoint: Checkpoint| match checkpoint.stage {
        auxos_placement_service::Stage::AfterBatch {
            completed: 1,
            total: 2,
        } => Control::Cancel,
        _ => Control::Continue,
    };
    let partial = cancelled(
        mid_service
            .execute_with_checkpoints(&compute, &mut cancel_after_batch)
            .expect("mid compute cancel"),
    );
    assert_eq!(partial.energy_uj, 18_000);
    assert_eq!(partial.latency_us, 11_650);
    assert_eq!(partial.compute_energy_uj, 13_000);
    assert_eq!(partial.cold_load_energy_uj, 5_000);
    assert_eq!(partial.accepted_items, 0);
    assert!(!partial.cached_resident);
    assert_eq!(mid_service.cache_count(), 0);
    let ledger = mid_service.ledger();
    assert_eq!(ledger.failed_compute_energy_uj, 13_000);
    assert_eq!(ledger.failed_cold_load_energy_uj, 5_000);
    assert_eq!(ledger.failed_attempt_energy_uj, 18_000);
    assert_eq!(ledger.total_energy_uj, 18_000);
    assert_eq!(ledger.cold_loads, 1);
    let _mid_invariants = mid_service.verify_invariants().expect("mid invariants");

    let mut commit_service = default_service();
    let mut cancel_before_commit = |checkpoint: Checkpoint| match checkpoint.stage {
        auxos_placement_service::Stage::BeforeCommit => Control::Cancel,
        _ => Control::Continue,
    };
    let before_commit = cancelled(
        commit_service
            .execute_with_checkpoints(&compute, &mut cancel_before_commit)
            .expect("before commit cancel"),
    );
    assert_eq!(before_commit.energy_uj, 31_000);
    assert_eq!(before_commit.latency_us, 20_800);
    assert_eq!(before_commit.compute_energy_uj, 26_000);
    assert_eq!(before_commit.cold_load_energy_uj, 5_000);
    assert_eq!(before_commit.accepted_items, 0);
    assert_eq!(commit_service.cache_count(), 0);
    let ledger = commit_service.ledger();
    assert_eq!(ledger.failed_compute_energy_uj, 26_000);
    assert_eq!(ledger.failed_attempt_energy_uj, 31_000);
    assert_eq!(ledger.total_energy_uj, 31_000);
    let _commit_invariants = commit_service
        .verify_invariants()
        .expect("commit invariants");
}

#[test]
fn validates_inputs_and_enforces_bounded_state_invariants() {
    assert!(matches!(
        PlacementService::new(PlacementConfig::new(0, 0)),
        Err(PlacementError::InvalidConfig)
    ));
    assert!(matches!(
        PlacementService::new(PlacementConfig::new(1024, 1024)),
        Err(PlacementError::InvalidConfig)
    ));
    assert!(matches!(
        PlacementService::new(PlacementConfig::new(1024, 2048)),
        Err(PlacementError::InvalidConfig)
    ));
    let mut service = default_service();
    let base_job = interactive_job(50, 1, PrivacyClass::Public);
    let invalid_jobs = [
        Job {
            items: 0,
            ..base_job
        },
        Job {
            items: 65,
            ..base_job
        },
        Job {
            steps: 0,
            ..base_job
        },
        Job {
            steps: 65,
            ..base_job
        },
        Job {
            deadline_us: 0,
            ..base_job
        },
        Job {
            quality_floor_bps: 10_001,
            ..base_job
        },
        Job {
            privacy_domain: 0,
            ..base_job
        },
    ];
    for job in invalid_jobs {
        assert_eq!(service.plan(&job), Err(PlacementError::InvalidJob));
        assert_eq!(service.execute(&job), Err(PlacementError::InvalidJob));
    }
    assert_eq!(
        service.set_thermal(ThermalState::new(200_000)),
        Err(PlacementError::InvalidThermal)
    );
    assert_eq!(
        service.set_power(PowerState {
            source: PowerSource::Battery,
            battery_percent: 101,
            power_saver: false,
        }),
        Err(PlacementError::InvalidPower)
    );
    assert_eq!(
        service.set_external_memory_used(DEFAULT_CONFIG.memory_total_bytes),
        Err(PlacementError::MemoryLimitExceeded)
    );
    let committed_limit = DEFAULT_CONFIG.memory_total_bytes - DEFAULT_CONFIG.memory_reserve_bytes;
    assert!(service.set_external_memory_used(committed_limit).is_ok());
    assert!(service.set_external_memory_used(0).is_ok());
    assert_eq!(
        service.evaluate(
            &base_job,
            Placement {
                engine: EngineId(99),
                precision: Precision::Int8,
                batch: 1,
                residency: CacheResidency::Cold,
            },
        ),
        Err(PlacementError::UnknownEngine)
    );
    let zero_batch = service
        .evaluate(
            &base_job,
            Placement {
                engine: ENGINE_LOCAL_NPU,
                precision: Precision::Int8,
                batch: 0,
                residency: CacheResidency::Cold,
            },
        )
        .expect("zero batch eval");
    assert!(zero_batch.rejections.contains(Rejection::BatchUnsupported));
    assert!(!zero_batch.feasible);

    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 1,
            job_id: 50,
            privacy_domain: 1,
            privacy: PrivacyClass::Public,
            max_uses: 0,
        }),
        Err(PlacementError::InvalidGrant)
    );
    assert_eq!(service.revoke_grant(42), Err(PlacementError::GrantNotFound));
    let grant = DataReleaseGrant {
        grant_id: 1,
        job_id: 50,
        privacy_domain: 1,
        privacy: PrivacyClass::Public,
        max_uses: 1,
    };
    assert!(service.register_grant(grant).is_ok());
    assert_eq!(
        service.register_grant(grant),
        Err(PlacementError::InvalidGrant)
    );
    for grant_id in 2u16..=4 {
        assert!(
            service
                .register_grant(DataReleaseGrant {
                    grant_id,
                    job_id: 50 + grant_id as u32,
                    privacy_domain: 1,
                    privacy: PrivacyClass::Public,
                    max_uses: 1,
                })
                .is_ok()
        );
    }
    assert_eq!(
        service.register_grant(DataReleaseGrant {
            grant_id: 5,
            job_id: 60,
            privacy_domain: 1,
            privacy: PrivacyClass::Public,
            max_uses: 1,
        }),
        Err(PlacementError::GrantTableFull)
    );
    let summary = service.verify_invariants().expect("fresh invariants");
    assert_eq!(summary.cache_entries, 0);
    assert_eq!(summary.memory.transient_used_bytes, 0);
    assert_eq!(summary.ledger.admitted_executions, 0);

    let digest_a = frozen_suite_digest_hex();
    let digest_b = frozen_suite_digest_hex();
    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a, frozen_suite_digest_hex());
    assert_eq!(frozen_suite_sha256().len(), 32);
    let hex = core::str::from_utf8(&digest_a).expect("digest hex");
    assert!(
        hex.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn pressure_thresholds_compare_exact_ratios_at_boundaries() {
    let mut service = default_service();
    let usable = DEFAULT_CONFIG.memory_total_bytes - DEFAULT_CONFIG.memory_reserve_bytes;
    let threshold = |permille: u128| -> u64 { ((usable as u128 * permille) / 1_000) as u64 };

    let normal = threshold(600);
    service
        .set_external_memory_used(normal)
        .expect("60 percent boundary");
    assert_eq!(service.pressure(), PressureLevel::Normal);
    service
        .set_external_memory_used(normal + 1)
        .expect("just above normal");
    assert_eq!(service.pressure(), PressureLevel::Elevated);

    let elevated = threshold(800);
    service
        .set_external_memory_used(elevated)
        .expect("80 percent boundary");
    assert_eq!(service.pressure(), PressureLevel::Elevated);
    service
        .set_external_memory_used(elevated + 1)
        .expect("just above elevated");
    assert_eq!(service.pressure(), PressureLevel::High);

    let high = threshold(920);
    service
        .set_external_memory_used(high)
        .expect("92 percent boundary");
    assert_eq!(service.pressure(), PressureLevel::High);
    service
        .set_external_memory_used(high + 1)
        .expect("just above high");
    assert_eq!(service.pressure(), PressureLevel::Critical);
    service
        .set_external_memory_used(usable)
        .expect("full usable memory");
    assert_eq!(service.pressure(), PressureLevel::Critical);
    let _summary = service.verify_invariants().expect("boundary invariants");
}

#[test]
fn cancellation_consumes_cloud_grant_and_charges_transfer_energy() {
    let job = Job {
        id: 91,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 200_000,
        quality_floor_bps: 9_700,
        privacy_domain: 9,
        privacy: PrivacyClass::Public,
        cache_rule: CacheRule::DomainScoped,
    };
    let mut service = tiny_service();
    assert!(
        service
            .register_grant(DataReleaseGrant {
                grant_id: 11,
                job_id: 91,
                privacy_domain: 9,
                privacy: PrivacyClass::Public,
                max_uses: 1,
            })
            .is_ok()
    );
    let planned = selected(service.plan(&job).expect("cloud plan"));
    assert_eq!(planned.placement.engine, ENGINE_REMOTE_CLOUD);
    assert_eq!(planned.cloud_grant_id, Some(11));

    let mut cancel_after_load = |checkpoint: Checkpoint| match checkpoint.stage {
        Stage::AfterLoad => Control::Cancel,
        _ => Control::Continue,
    };
    let report = cancelled(
        service
            .execute_with_checkpoints(&job, &mut cancel_after_load)
            .expect("cancel cloud after load"),
    );
    assert_eq!(report.selection.placement.engine, ENGINE_REMOTE_CLOUD);
    assert_eq!(report.energy_uj, 6_000);
    assert_eq!(report.transfer_energy_uj, 6_000);
    assert_eq!(report.cold_load_energy_uj, 0);
    assert!(!report.cold_load_performed);
    assert_eq!(report.latency_us, 35_000);
    assert_eq!(report.accepted_items, 0);
    assert_eq!(report.cloud_grant_id, Some(11));
    assert_eq!(service.grant_remaining(11), None);
    let ledger = service.ledger();
    assert_eq!(ledger.cloud_executions, 1);
    assert_eq!(ledger.failed_attempts, 1);
    assert_eq!(ledger.failed_transfer_energy_uj, 6_000);
    assert_eq!(ledger.failed_attempt_energy_uj, 6_000);
    assert_eq!(ledger.total_energy_uj, 6_000);
    assert!(wait(service.plan(&job).expect("exhausted plan")).cloud_withheld);
    assert!(denied(service.execute(&job).expect("exhausted execute")).cloud_withheld);
    let _summary = service.verify_invariants().expect("cancel invariants");

    let early_job = Job { id: 92, ..job };
    let mut early = tiny_service();
    assert!(
        early
            .register_grant(DataReleaseGrant {
                grant_id: 12,
                job_id: 92,
                privacy_domain: 9,
                privacy: PrivacyClass::Public,
                max_uses: 1,
            })
            .is_ok()
    );
    let mut cancel_before_load = |checkpoint: Checkpoint| match checkpoint.stage {
        Stage::BeforeLoad => Control::Cancel,
        _ => Control::Continue,
    };
    let early_report = cancelled(
        early
            .execute_with_checkpoints(&early_job, &mut cancel_before_load)
            .expect("cancel cloud before load"),
    );
    assert_eq!(early_report.energy_uj, 0);
    assert_eq!(early_report.transfer_energy_uj, 0);
    assert_eq!(early_report.latency_us, 0);
    assert!(!early_report.cold_load_performed);
    assert_eq!(early_report.cloud_grant_id, Some(12));
    assert_eq!(early.grant_remaining(12), None);
    let early_ledger = early.ledger();
    assert_eq!(early_ledger.cloud_executions, 1);
    assert_eq!(early_ledger.failed_attempts, 1);
    assert_eq!(early_ledger.failed_attempt_energy_uj, 0);
    assert_eq!(early_ledger.total_energy_uj, 0);
    let _early_summary = early.verify_invariants().expect("early cancel invariants");
}

#[test]
fn cloud_grants_bind_to_privacy_domain_and_class_and_ephemeral_skips_cache() {
    let mut cloud = tiny_service();
    let job = Job {
        id: 97,
        workload: WorkloadClass::BatchCompute,
        items: 8,
        steps: 8,
        deadline_us: 200_000,
        quality_floor_bps: 9_700,
        privacy_domain: 9,
        privacy: PrivacyClass::Private,
        cache_rule: CacheRule::DomainScoped,
    };
    let grants = [
        DataReleaseGrant {
            grant_id: 21,
            job_id: 97,
            privacy_domain: 10,
            privacy: PrivacyClass::Private,
            max_uses: 1,
        },
        DataReleaseGrant {
            grant_id: 22,
            job_id: 97,
            privacy_domain: 9,
            privacy: PrivacyClass::Public,
            max_uses: 1,
        },
        DataReleaseGrant {
            grant_id: 23,
            job_id: 97,
            privacy_domain: 9,
            privacy: PrivacyClass::Private,
            max_uses: 1,
        },
    ];
    for grant in grants {
        assert!(cloud.register_grant(grant).is_ok());
    }
    let planned = selected(cloud.plan(&job).expect("bound cloud plan"));
    assert_eq!(planned.placement.engine, ENGINE_REMOTE_CLOUD);
    assert_eq!(planned.cloud_grant_id, Some(23));
    let report = completed(cloud.execute(&job).expect("bound cloud execute"));
    assert_eq!(report.cloud_grant_id, Some(23));
    assert_eq!(cloud.grant_remaining(23), None);
    assert_eq!(cloud.grant_remaining(21), Some(1));
    assert_eq!(cloud.grant_remaining(22), Some(1));
    let cloud_invariants = cloud.verify_invariants().expect("cloud invariants");
    assert_eq!(cloud_invariants.ledger.cloud_executions, 1);

    let mut service = default_service();
    let normal = interactive_job(95, 5, PrivacyClass::Public);
    let normal_report = completed(service.execute(&normal).expect("seed domain cache"));
    assert!(normal_report.cached_resident);
    assert_eq!(service.cache_count(), 1);

    let ephemeral = Job {
        id: 96,
        cache_rule: CacheRule::Ephemeral,
        ..normal
    };
    let ephemeral_plan = selected(service.plan(&ephemeral).expect("ephemeral plan"));
    assert_eq!(ephemeral_plan.placement.residency, CacheResidency::Cold);
    assert!(!ephemeral_plan.cache_hit);
    assert!(ephemeral_plan.cold_load);
    let ephemeral_report = completed(service.execute(&ephemeral).expect("ephemeral execute"));
    assert!(!ephemeral_report.selection.cache_hit);
    assert!(!ephemeral_report.cached_resident);
    assert_eq!(ephemeral_report.energy_uj, 12_600);
    assert_eq!(service.cache_count(), 1);
    assert!(service.is_cached(&CacheKey {
        engine: ENGINE_LOCAL_NPU,
        precision: Precision::Int8,
        privacy_domain: 5,
        privacy: PrivacyClass::Public,
    }));
    assert_eq!(service.ledger().cold_loads, 2);
    let cache_invariants = service.verify_invariants().expect("cache invariants");
    assert_eq!(cache_invariants.cache_entries, 1);
}
