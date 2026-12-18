//! Deterministic MIGRATE drill tests for the software model.

use auxos_migrate_research::{
    Action, GAP_IDS, MODEL_PHASE_COUNT, ModelState, ObservedState, Phase, TargetObservation,
    drill_report_json, probe_implementation_gaps, recovery_action_for_observation,
    run_all_scenarios,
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
    assert!(probe.restore_retry_preserved_target);
    assert_eq!(probe.restore_rejection_error, "target_not_empty");
    assert!(probe.checkpoint_commit_idempotent);
    assert!(probe.checkpoint_commit_persisted);
    Ok(())
}

fn observed_state(
    target_presence: TargetObservation,
    target_exact: bool,
    source_ack_intact: bool,
    checkpoint_schema: u32,
) -> ObservedState {
    ObservedState {
        target_presence,
        target_object_count: 0,
        target_exact,
        source_ack_intact,
        source_object_count: 0,
        checkpoint_schema,
        active_version: 2,
        boot_active_v2: true,
        rollback_to_v1_allowed: checkpoint_schema == 1,
        acknowledged_objects_lost: 0,
    }
}

#[test]
fn durable_observation_recovery_planner_skips_and_rejects_invalid_states()
-> Result<(), Box<dyn std::error::Error>> {
    let clean = observed_state(TargetObservation::Clean, true, true, 1);
    assert_eq!(recovery_action_for_observation(&clean)?, Action::Restore);
    let restored = observed_state(TargetObservation::Restored, true, true, 1);
    assert_eq!(
        recovery_action_for_observation(&restored)?,
        Action::CommitCheckpoint
    );
    let migrated = observed_state(TargetObservation::Restored, true, true, 2);
    assert_eq!(
        recovery_action_for_observation(&migrated)?,
        Action::ConfirmComplete
    );
    let partial = observed_state(TargetObservation::Partial, false, true, 1);
    assert!(recovery_action_for_observation(&partial).is_err());
    let source_damaged = observed_state(TargetObservation::Restored, true, false, 2);
    assert!(recovery_action_for_observation(&source_damaged).is_err());
    let bad_clean_checkpoint = observed_state(TargetObservation::Clean, true, true, 2);
    assert!(recovery_action_for_observation(&bad_clean_checkpoint).is_err());
    let bad_restored_checkpoint = observed_state(TargetObservation::Restored, true, true, 3);
    assert!(recovery_action_for_observation(&bad_restored_checkpoint).is_err());
    Ok(())
}

#[test]
fn model_rejects_invalid_transitions_and_preserves_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(
        ModelState::new(Phase::SourceReady)
            .apply(Action::Restore, auxos_migrate_research::Fault::None)
            .is_err()
    );
    assert!(
        ModelState::new(Phase::SourceReady)
            .apply(Action::Export, auxos_migrate_research::Fault::BeforeFlush1)
            .is_err()
    );
    assert!(
        ModelState::new(Phase::Exported)
            .apply(
                Action::CommitCheckpoint,
                auxos_migrate_research::Fault::None
            )
            .is_err()
    );
    assert!(
        ModelState::new(Phase::Migrated)
            .apply(
                Action::CommitCheckpoint,
                auxos_migrate_research::Fault::None
            )
            .is_err()
    );
    assert!(
        ModelState::new(Phase::Migrated)
            .apply(
                Action::ConfirmComplete,
                auxos_migrate_research::Fault::AfterFlush1
            )
            .is_err()
    );
    let transition = match ModelState::new(Phase::Exported)
        .apply(Action::Restore, auxos_migrate_research::Fault::AfterFlush2)
    {
        Ok(transition) => transition,
        Err(_) => return Err("durable restore commit must be modeled".into()),
    };
    assert_eq!(transition.next, Phase::Restored);
    assert_eq!(
        transition.result,
        auxos_migrate_research::StepResult::ErrDeviceIo
    );
    assert!(ModelState::new(transition.next).invariant_holds());
    Ok(())
}
