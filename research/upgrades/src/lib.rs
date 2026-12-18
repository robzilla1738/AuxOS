//! MIGRATE Release 5 research harness: abstract storage-migration model and
//! deterministic native host drill over `services/storage`, `services/update`,
//! and `services/block`.
//!
//! Scope is a software model only. Physical hardware, real power cuts, flash
//! controller caches, torn sectors, and production release signing are not
//! evaluated here.

#![forbid(unsafe_code)]

pub mod model;
pub mod native;
pub mod report;

pub use model::{
    Action, Fault, MIGRATION_SCHEMA_V1, MIGRATION_SCHEMA_V2, MODEL_ACTION_COUNT, MODEL_FAULT_COUNT,
    MODEL_PHASE_COUNT, ModelObservation, ModelState, Phase, StepResult, TargetPresence,
};
pub use native::{
    DrillReport, GAP_IDS, GapProbe, ObservedState, ScenarioReport, TargetObservation, TraceStep,
    build_fixture, probe_implementation_gaps, recovery_action_for_observation, run_all_scenarios,
};
pub use report::drill_report_json;
