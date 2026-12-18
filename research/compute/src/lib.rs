//! AuxOS Release 5 compute pool research prototype (`POOL`, `research/compute`).
//!
//! Deterministic software delegation protocol and state model for authenticated, permitted
//! remote machines with scoped inputs, explicit data-release grants, bounded leases, heartbeats,
//! cancellation/revocation, result verification/quality checks, and integer energy accounting
//! including both endpoints, standby and transfer bytes.
//!
//! **Simulation scope:** remote machines are [`SimulatedWorker`] fixtures, authentication is a
//! pairwise HMAC-SHA256 fixture (not TLS/mTLS), and every energy number is a deterministic
//! modeled estimate in microjoules. Physical multi-machine and energy measurement is blocked;
//! the frozen suite reports `physical_measurement = blocked` and `qualification = simulated`
//! and never claims a physical 25% energy reduction.

#![forbid(unsafe_code)]

mod auth;
mod error;
mod model;
mod pool;
mod protocol;
mod sha256;
mod suite;

pub use auth::{AuthKey, constant_time_eq, hmac_sha256};
pub use error::PoolError;
pub use model::{
    CancelReason, DataClass, EnergyBreakdown, EnergyTotals, GrantId, InputItem, JobId, LeaseId,
    LeaseStatus, LocalProfile, LocalReason, MAX_CONFIG_INPUT_BYTES, MAX_CONFIG_OUTPUT_BYTES,
    MAX_ENERGY_COEFFICIENT, MAX_INPUT_ITEMS, MAX_PROTOCOL_LEASE_TICKS, MAX_WORK_UNITS,
    PHYSICAL_MEASUREMENT_LABEL, PoolConfig, Purpose, QUALIFICATION_LABEL,
    REQUIRED_ENERGY_REDUCTION_BPS, ScopedInput, ScopedInputItem, TICK_MS, WorkerDescriptor,
    WorkerId, WorkerPermissions, WorkerProfile, Workload, WorkloadKind, WorkloadSpec,
    compute_output_digest, compute_scope_digest, compute_workload_digest, digest_hex,
    fixture_auth_key, scope_inputs, sha256_digest, validate_workload,
};
pub use pool::{
    CompletionReceipt, ComputePool, DataReleaseGrant, DelegationDecision, DispatchReceipt,
    GrantRevocationReport, GrantSnapshot, LeaseSnapshot, LeaseTransition, LocalExecution,
    PoolLedger, RevocationReport, SweepReport,
};
pub use protocol::{
    CancelNotice, DelegationRequest, DelegationResult, MAX_ACTIVE_WORKER_JOBS, PROTOCOL_VERSION,
    SignedCancelNotice, SignedReceipt, SignedRequest, SignedResult, SimulatedWorker, WorkerReceipt,
    cancel_mac, receipt_mac, request_mac, result_mac, sign_result,
};
pub use sha256::{hex_encode, sha256};
pub use suite::{
    ACCELERATED_WORKER_ID, CaseMode, PRIMARY_WORKER_ID, PhysicalMeasurement, Qualification,
    SUITE_NAME, SUITE_VERSION, SuiteArmReport, SuiteCase, SuiteCaseReport, SuiteDefinition,
    SuiteReport, frozen_scope_digest, frozen_suite, frozen_suite_sha256, frozen_suite_workers,
    run_frozen_suite, verify_scope_digest,
};
