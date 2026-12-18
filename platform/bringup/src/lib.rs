//! AuxOS METAL bring-up evidence verifier and software bring-up model.
//!
//! Roadmap task `METAL` requires capturing native physical serial output, reconciling
//! the recorded memory map with firmware, and recording firmware version and board
//! revision on the selected physical board. Physical x86-64 hardware/firmware is not
//! attached in this environment, so this crate implements a deterministic verifier for
//! serial/memory/firmware evidence bundles and always exposes the missing physical
//! evidence blocker for fixtures. It never claims physical qualification or METAL
//! completion.

#![forbid(unsafe_code)]

mod bundle;
mod report;
mod sha256;

pub use bundle::{BoardProfile, board_profiles, verify_bundle};
pub use report::{
    BundleKind, INDEPENDENT_REVIEW_BLOCKER, MetalReport, PHYSICAL_EVIDENCE_MISSING_BLOCKER,
    PhysicalEvidence, PhysicalQualification, REPORT_SCHEMA_VERSION, ReportStatus, ValidationError,
};
pub use sha256::sha256_hex;
