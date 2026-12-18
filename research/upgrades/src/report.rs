//! Deterministic JSON serialization for the native migration drill report.

use crate::model::{MODEL_ACTION_COUNT, MODEL_FAULT_COUNT, MODEL_PHASE_COUNT};
use crate::native::{DrillReport, ScenarioReport, TraceStep};

fn escape_json(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", escape_json(value))
}

fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn string_array(values: &[String]) -> String {
    let inner: Vec<String> = values.iter().map(|value| json_string(value)).collect();
    format!("[{}]", inner.join(","))
}

fn static_string_array(values: &[&str]) -> String {
    let inner: Vec<String> = values.iter().map(|value| json_string(value)).collect();
    format!("[{}]", inner.join(","))
}

fn usize_array(values: &[usize]) -> String {
    let inner: Vec<String> = values.iter().map(|value| value.to_string()).collect();
    format!("[{}]", inner.join(","))
}

fn step_json(step: &TraceStep) -> String {
    let observed = &step.observed;
    let predicted = &step.predicted;
    format!(
        concat!(
            "{{",
            "\"action\":{},",
            "\"fault\":{},",
            "\"phase_before\":{},",
            "\"phase_after\":{},",
            "\"predicted_result\":{},",
            "\"observed_result\":{},",
            "\"predicted\":{{",
            "\"target_presence\":{},\"target_exact\":{},\"source_ack_intact\":{},",
            "\"checkpoint_schema\":{},\"active_version\":{},\"boot_active_v2\":{},",
            "\"rollback_to_v1_allowed\":{},\"acknowledged_objects_lost\":{}",
            "}},",
            "\"observed\":{{",
            "\"target_presence\":{},\"target_object_count\":{},\"target_exact\":{},",
            "\"source_ack_intact\":{},\"source_object_count\":{},",
            "\"checkpoint_schema\":{},\"active_version\":{},\"boot_active_v2\":{},",
            "\"rollback_to_v1_allowed\":{},\"acknowledged_objects_lost\":{}",
            "}},",
            "\"model_match\":{}",
            "}}"
        ),
        json_string(step.action.as_str()),
        json_string(step.fault.as_str()),
        json_string(step.phase_before.as_str()),
        json_string(step.phase_after.as_str()),
        json_string(step.predicted_result.as_str()),
        json_string(step.observed_result.as_str()),
        json_string(predicted.target_presence.as_str()),
        bool_str(predicted.target_exact),
        bool_str(predicted.source_ack_intact),
        predicted.checkpoint_schema,
        predicted.active_version,
        bool_str(predicted.boot_active_v2),
        bool_str(predicted.rollback_to_v1_allowed),
        predicted.acknowledged_objects_lost,
        json_string(observed.target_presence.as_str()),
        observed.target_object_count,
        bool_str(observed.target_exact),
        bool_str(observed.source_ack_intact),
        observed.source_object_count,
        observed.checkpoint_schema,
        observed.active_version,
        bool_str(observed.boot_active_v2),
        bool_str(observed.rollback_to_v1_allowed),
        observed.acknowledged_objects_lost,
        bool_str(step.model_match),
    )
}

fn scenario_json(scenario: &ScenarioReport) -> String {
    let steps: Vec<String> = scenario.steps.iter().map(step_json).collect();
    format!(
        concat!(
            "{{",
            "\"name\":{},",
            "\"object_count\":{},",
            "\"crash_action\":{},",
            "\"crash_fault\":{},",
            "\"model_match\":{},",
            "\"final_phase\":{},",
            "\"final_target_restored\":{},",
            "\"final_checkpoint\":{},",
            "\"final_rollback_denied\":{},",
            "\"acknowledged_objects_lost\":{},",
            "\"trace_steps\":{},",
            "\"steps\":[{}],",
            "\"mismatches\":{}",
            "}}"
        ),
        json_string(&scenario.name),
        scenario.object_count,
        json_string(scenario.crash_action),
        match scenario.crash_fault {
            Some(fault) => json_string(fault),
            None => "null".to_string(),
        },
        bool_str(scenario.model_match),
        json_string(scenario.final_phase.as_str()),
        bool_str(scenario.final_target_restored),
        scenario.final_checkpoint,
        bool_str(scenario.final_rollback_denied),
        scenario.acknowledged_objects_lost,
        scenario.steps.len(),
        steps.join(","),
        string_array(&scenario.mismatches),
    )
}

pub fn drill_report_json(report: &DrillReport) -> String {
    let scenarios: Vec<String> = report.scenarios.iter().map(scenario_json).collect();
    format!(
        concat!(
            "{{",
            "\"schema_version\":1,",
            "\"task\":\"MIGRATE\",",
            "\"scope\":\"software_model\",",
            "\"hardware\":\"not_tested\",",
            "\"status\":{},",
            "\"acknowledged_objects_lost\":{},",
            "\"trace_mismatches\":{},",
            "\"scenarios_total\":{},",
            "\"clean_cases\":{},",
            "\"crash_cases\":{},",
            "\"boundaries_exercised\":{},",
            "\"object_configs\":{},",
            "\"trace_steps\":{},",
            "\"model\":{{",
            "\"phases_total\":{},\"phases_covered\":{},",
            "\"actions_total\":{},\"actions_covered\":{},",
            "\"faults_total\":{},\"faults_covered\":{},",
            "\"crash_faults_covered\":{},",
            "\"boundaries_total\":8,",
            "\"boundaries_exercised\":{},",
            "\"mechanized_valid_transitions_checked\":{},",
            "\"invariant_violations\":{},",
            "\"recovery_paths_ok\":{},",
            "\"native_unique_transitions_covered\":{},",
            "\"native_unique_transitions_total\":{},",
            "\"phases_visited\":{},",
            "\"actions_visited\":{},",
            "\"faults_visited\":{},",
            "\"crash_faults_visited\":{},",
            "\"transitions_visited\":{},",
            "\"transitions_uncovered\":{}",
            "}},",
            "\"gap_ids\":{},",
            "\"scenarios\":[{}]",
            "}}"
        ),
        json_string(if report.status_pass {
            "pass_model"
        } else {
            "fail_model"
        }),
        report.acknowledged_objects_lost,
        report.trace_mismatches,
        report.scenarios_total,
        report.clean_cases,
        report.crash_cases,
        report.boundaries_exercised,
        usize_array(&report.object_configs),
        report.trace_steps,
        MODEL_PHASE_COUNT,
        report.phases_visited.len(),
        MODEL_ACTION_COUNT,
        report.actions_visited.len(),
        MODEL_FAULT_COUNT,
        report.faults_visited.len(),
        report.crash_faults_visited.len(),
        report.boundaries_exercised,
        report.model_valid_transitions,
        report.model_invariant_violations,
        bool_str(report.recovery_paths_ok),
        report.transitions_visited.len(),
        report.model_valid_transitions,
        string_array(&report.phases_visited),
        string_array(&report.actions_visited),
        string_array(&report.faults_visited),
        string_array(&report.crash_faults_visited),
        string_array(&report.transitions_visited),
        string_array(&report.transitions_uncovered),
        static_string_array(&report.gap_ids),
        scenarios.join(","),
    )
}
