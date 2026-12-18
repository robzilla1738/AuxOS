//! AuxOS display/input surface platform (`SURFACE`, Release 0).
//!
//! Provides the double-buffered display handoff model with explicit acquire/present completion
//! fences, an owned keyboard/supervisor input endpoint service, and the native Rune grant
//! inspector state/semantic model matching the pinned `ui/host` fixture contract.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod display;
pub mod fixture;
pub mod input;
pub mod inspector;
pub mod semantic;
