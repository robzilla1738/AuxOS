//! `std::alloc` re-exports and the AuxOS VM-backed global allocator type.

pub use crate::heap::{AuxOsAllocator, System};
pub use alloc_crate::alloc::{
    GlobalAlloc, Layout, alloc, alloc_zeroed, dealloc, handle_alloc_error, realloc,
};
