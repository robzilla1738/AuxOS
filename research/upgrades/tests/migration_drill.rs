//! Deterministic MIGRATE drill tests for the software model.

use auxos_migrate_research::{
    GAP_IDS, MODEL_PHASE_COUNT, drill_report_json, probe_implementation_gaps, run_all_scenarios,
};

#[test]
fn native_transitions_match_model_and_retain_acknowledged_objects()
-> Result<(), Box<dyn std::error::Error>> {
    let report = run_all_scenarios()?;
    assert!(report.status_pass);
    assert_eq!(report.trace_mismatches, 0);
    assert_eq!(report.acknowledged_objects_lost, 0);
    assert_eq!(report.scenarios_total, 36);
    assert_eq!(report.clean_cases, 4);
    assert_eq!(report.crash_cases, 32);
    assert_eq!(report.boundaries_exercised, 8);
    assert_eq!(report.object_configs, vec![0, 1, 2, 4]);
    assert_eq!(report.phases_visited.len(), MODEL_PHASE_COUNT);
    assert_eq!(report.actions_visited.len(), 4);
    assert_eq!(report.faults_visited.len(), 5);
    assert_eq!(report.crash_faults_visited.len(), 4);
    assert_eq!(report.model_valid_transitions, 22);
    assert_eq!(report.model_invariant_violations, 0);
    assert!(report.recovery_paths_ok);
    assert_eq!(report.transitions_visited.len(), 14);
    assert_eq!(report.transitions_uncovered.len(), 8);
    assert_eq!(report.gap_ids.as_slice(), &GAP_IDS);
    for scenario in &report.scenarios {
        assert!(scenario.model_match, "{}", scenario.name);
        assert_eq!(scenario.acknowledged_objects_lost, 0);
        assert!(scenario.final_target_restored);
        assert_eq!(scenario.final_checkpoint, 2);
        assert!(scenario.final_rollback_denied);
        assert!(scenario.steps.iter().all(|step| step.model_match));
        assert!(scenario.steps.iter().last().is_some());
    }
    let json = drill_report_json(&report);
    assert!(json.contains("\"status\":\"pass_model\""));
    assert!(json.contains("\"acknowledged_objects_lost\":0"));
    assert!(json.contains("\"trace_mismatches\":0"));
    Ok(())
}

#[test]
fn deterministic_native_report_is_stable() -> Result<(), Box<dyn std::error::Error>> {
    let first = drill_report_json(&run_all_scenarios()?);
    let second = drill_report_json(&run_all_scenarios()?);
    assert_eq!(first, second);
    Ok(())
}

#[test]
fn gap_probe_confirms_restore_retry_and_checkpoint_behaviors()
-> Result<(), Box<dyn std::error::Error>> {
    let probe = probe_implementation_gaps()?;
    assert!(probe.restore_nonempty_rejected);
    assert_eq!(probe.restore_rejection_error, "target_not_empty");
    assert!(probe.checkpoint_commit_idempotent);
    Ok(())
}
