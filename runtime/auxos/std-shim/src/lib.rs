//! Minimal `std` compatibility layer for the AuxOS Release 0 user-space port.
//!
//! Rune's lower CPU/text crates are written against a small subset of `std`. On AuxOS those
//! calls are backed by real kernel syscalls (VM anon map, monotonic clock, bounded log, exit)
//! and single-threaded synchronization primitives, never by host libc, threads or drawing
//! services.

#![no_std]
#![feature(
    coerce_unsized,
    dispatch_from_dyn,
    unsize,
    ptr_metadata,
    arbitrary_self_types,
    legacy_receiver_trait
)]
#![allow(clippy::module_inception, clippy::missing_safety_doc)]
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

extern crate alloc as alloc_crate;

pub mod alloc;
pub mod arch;
pub mod auxos_sys;
pub mod collections;
pub mod env;
pub mod error;
pub mod ffi;
pub mod float_ext;
pub mod fs;
pub mod heap;
pub mod io;
pub mod net;
pub mod os;
pub mod panic;
pub mod path;
pub mod process;
pub mod sync;
pub mod thread;
pub mod time;

pub use core::{
    any, array, ascii, cell, char, clone, cmp, convert, default, future, hint, iter, marker, mem,
    num, ops, option, pin, primitive, ptr, result, slice, str,
};

/// Formatting traits/types plus allocation-backed `format`.
pub mod fmt {
    pub use core::fmt::*;
    pub fn format(args: Arguments<'_>) -> alloc_crate::string::String {
        alloc_crate::fmt::format(args)
    }
}

/// Hash traits plus the deterministic AuxOS default hasher.
pub mod hash {
    pub use crate::collections::{DefaultHasher, RandomState};
    pub use core::hash::*;
}
pub mod task;
pub use alloc_crate::borrow;
pub use alloc_crate::boxed;
pub use alloc_crate::rc;
pub use alloc_crate::string;
pub use alloc_crate::vec;
pub use core::{f32, f64};

pub use alloc_crate::format;

/// Compatibility prelude mirroring the `std` crate's allocations and macros.
pub mod prelude {
    pub mod v1 {
        pub use alloc_crate::borrow::ToOwned;
        pub use alloc_crate::boxed::Box;
        pub use alloc_crate::string::{String, ToString};
        pub use alloc_crate::vec::Vec;
        pub use alloc_crate::{format, vec};
        pub use core::prelude::v1::*;
    }
}

/// Bounded kernel-log printing macro replacing host stderr in Rune crates.
#[macro_export]
macro_rules! eprintln {
    () => { $crate::io::_log_eprint(core::format_args!("")) };
    ($($arg:tt)*) => { $crate::io::_log_eprint(core::format_args!($($arg)*)) };
}

/// Bounded kernel-log printing macro replacing host stdout in Rune crates.
#[macro_export]
macro_rules! println {
    () => { $crate::io::_log_print(core::format_args!("")) };
    ($($arg:tt)*) => { $crate::io::_log_print(core::format_args!($($arg)*)) };
}

/// Bounded kernel-log printing macro replacing host stderr in Rune crates.
#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => { $crate::io::_log_eprint(core::format_args!($($arg)*)) };
}

/// Bounded kernel-log printing macro replacing host stdout in Rune crates.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::io::_log_print(core::format_args!($($arg)*)) };
}
