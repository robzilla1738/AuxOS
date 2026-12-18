//! AuxOS Release 5 continuity protocol (`MOVE`): typed workspace handoff across
//! x86-64 and AArch64 endpoints with fresh attenuated grants, component compatibility,
//! deterministic conflict reconciliation, and idempotent external-effect reconciliation.
//!
//! **Simulation scope**: all endpoints, architectures, transport disconnects, and external
//! effect services in this crate are deterministic in-memory models. Physical devices and
//! real cross-architecture hardware are unavailable and remain explicitly blocked; reports
//! are always labelled `pass_simulated` with `physical_devices=blocked
//! cross_arch_hardware=blocked`.
//!
//! The library is `#![no_std]` (using only `alloc`), forbids unsafe code, has zero external
//! dependencies, and bounds every workspace, edit log, effect list, component list, grant
//! table, and staged handoff table.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod drill;
pub mod effects;
pub mod error;
pub mod grants;
pub mod handoff;
pub mod reconcile;
pub mod sha256;
pub mod types;
pub mod workspace;

pub use drill::{DrillReport, run_drill};
pub use effects::{
    DispatchOutcome, EffectDispatch, EffectDispatchResult, EffectLedger, EffectReceipt,
    EffectReconciliationReport, EffectState, ExternalEffect,
};
pub use error::ContinuityError;
pub use grants::{Grant, GrantRequest, GrantToken, Rights};
pub use handoff::{
    AcceptedHandoff, Endpoint, EndpointCapabilities, HandoffPackage, LinkState, ReconcileReceipt,
    ResumeReceipt, RetireReceipt, WorkspaceEnvelope, WorkspaceSnapshot,
};
pub use reconcile::{
    ConflictChoice, ConflictChoiceSide, ConflictReport, FieldConflict, Reconciliation,
    three_way_reconcile,
};
pub use types::{
    Architecture, ComponentRequirement, ComponentVersion, EffectId, GrantId, MachineId,
    PrincipalId, ReplicaId, TypedField, TypedValue, Version, WorkspaceId, WorkspaceKind,
};
pub use workspace::{EditOpId, EditRecord, Workspace};

/// Maximum typed fields stored in one workspace.
pub const MAX_WORKSPACE_FIELDS: usize = 12;
/// Maximum bytes in a field key.
pub const MAX_FIELD_KEY_BYTES: usize = 24;
/// Maximum UTF-8 bytes in a text value.
pub const MAX_TEXT_BYTES: usize = 128;
/// Maximum bytes in a binary value.
pub const MAX_BYTES_VALUE: usize = 64;
/// Maximum edit records retained in a workspace edit log.
pub const MAX_EDIT_LOG: usize = 64;
/// Maximum external effects declared by one workspace.
pub const MAX_EFFECTS: usize = 8;
/// Maximum external effect payload bytes.
pub const MAX_EFFECT_PAYLOAD_BYTES: usize = 64;
/// Maximum components advertised by one endpoint.
pub const MAX_COMPONENTS: usize = 8;
/// Maximum bytes in a component or service name.
pub const MAX_NAME_BYTES: usize = 32;
/// Maximum grant records retained by one endpoint.
pub const MAX_GRANTS: usize = 16;
/// Maximum derivation depth for attenuated grants.
pub const MAX_GRANT_DEPTH: u8 = 4;
/// Maximum staged handoffs retained by one endpoint.
pub const MAX_STAGED_HANDOFFS: usize = 4;
/// Snapshot format version accepted by this crate.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
/// Honest qualification status for physical-device acceptance.
pub const PHYSICAL_DEVICES_STATUS: &str = "blocked";
/// Honest qualification status for real cross-architecture hardware acceptance.
pub const CROSS_ARCH_HARDWARE_STATUS: &str = "blocked";
/// Mode label carried by the deterministic drill report.
pub const SIMULATION_MODE: &str = "simulated_dual_architecture";
/// Stable blocker token explaining why physical acceptance is unavailable.
pub const PHYSICAL_BLOCKER_REASON: &str = "no_physical_devices_or_cross_arch_transport";
