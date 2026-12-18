//! AuxOS Release 3 accessibility model (`ACCESS`).
//!
//! Deterministic semantic navigation, native screen-reader speech and projection, live
//! announcements, magnification, adjustable contrast, input methods and alternative controls,
//! exercised by a keyboard-and-spoken-only reference workflow with protected confirmation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod alternatives;
pub mod contrast;
pub mod error;
pub mod geometry;
pub mod input_method;
pub mod magnifier;
pub mod reader;
pub mod session;
pub mod tree;
pub mod workflow;

pub use error::AccessError;
pub use session::{AccessibilitySession, InputEvent, InputSource, Key, Preferences, SessionEvent};
pub use workflow::{ReferenceWorkflow, WorkflowOutcome, WorkflowPhase};
