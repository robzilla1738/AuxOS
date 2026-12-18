//! AuxOS intent resolution, effectful plan validation, approvals, standing policies, and
//! versioned reusable views (`PLAN`, Release 3).
//!
//! Pure `no_std`, fixed-capacity deterministic software over typed provider descriptors,
//! effect rights, approval binding digests, bounded standing policies, and versioned views
//! with separately stored manual edits. No external crates, allocation, network, or model
//! dependencies are linked.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod approval;
pub mod plan;
pub mod policy;
pub mod provider;
pub mod types;
pub mod view;

pub use approval::*;
pub use plan::*;
pub use policy::*;
pub use provider::*;
pub use types::*;
pub use view::*;
