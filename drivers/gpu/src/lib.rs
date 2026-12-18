//! AuxOS Release 2 GPU driver protocol (`GPU`) — simulated development fixture only.
//!
//! This crate implements the safe, deterministic software portion of the `drivers/gpu` task:
//! a bounded submission queue, reset/quarantine state machine, per-principal charging
//! counters, transfer accounting, device-memory clearing, exclusive marking for
//! unsafe-to-share devices, and a reference-measurement/error-bound report format.
//!
//! **Physical qualification is blocked.** There is no qualified physical GPU attached to
//! the development environment. Every device represented here is a software simulation
//! (`SimulatedGpu` and the `simulated_*_fixture` profiles). Passing the simulated drill
//! proves driver-side protocol and accounting invariants only; it never establishes
//! physical hardware qualification, real DMA isolation, real reset behavior, real memory
//! clearing, real counter accuracy, or real-workload performance. Reports always render
//! `physical_qualification=blocked`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod device;
mod reference;
mod types;

pub use device::{DriverStats, Reconciliation, ResetProgress, ResetResult, SimulatedGpu};
pub use reference::{ReferenceMeasurement, ReferenceReport, reference_measure};
pub use types::{
    AccountSnapshot, BudgetLimits, CounterSource, CounterSources, DeviceProfile, DeviceState,
    DriverError, Identity, JobReceipt, ResetOutcome, SafetyClass, Usage,
};

/// Maximum number of queued submissions accepted by one device.
pub const MAX_QUEUE_DEPTH: usize = 4;
/// Maximum input/output payload bytes for one job.
pub const MAX_JOB_BYTES: usize = 64;
/// Maximum transform rounds for one job.
pub const MAX_ROUNDS: u16 = 8;
/// Size of the simulated device-memory arena in bytes.
pub const DEVICE_MEMORY_BYTES: usize = 512;
/// Maximum number of registered principals per device.
pub const MAX_PRINCIPALS: usize = 4;
/// Maximum bytes in an identity string (device id or principal).
pub const MAX_IDENTITY_BYTES: usize = 32;
/// Published upper bound on absolute engine-counter error against the independent reference.
pub const ENGINE_ERROR_BOUND_CYCLES: u64 = 4;
/// Published upper bound on absolute transfer-byte accounting error.
pub const TRANSFER_ERROR_BOUND_BYTES: u64 = 0;
/// Recommended caller buffer size for rendering a reference report.
pub const MAX_REPORT_BYTES: usize = 2048;
/// Version of the rendered reference-measurement report schema.
pub const REPORT_FORMAT_VERSION: u32 = 1;
/// Qualification label rendered by every report: this is only a simulation fixture.
pub const QUALIFICATION_STATUS: &str = "simulated_fixture";
/// Physical qualification label rendered by every report.
pub const PHYSICAL_QUALIFICATION_STATUS: &str = "blocked";
/// Stable reason recorded alongside the blocked physical qualification status.
pub const PHYSICAL_BLOCKER_REASON: &str = "no_qualified_physical_gpu";

/// Deterministic FNV-1a 64-bit digest used for report output identity.
pub fn digest_bytes(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
