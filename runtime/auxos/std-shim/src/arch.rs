//! `std::arch` compatibility: re-export core intrinsics and report baseline-only x86 features.

pub use core::arch::*;
pub mod x86_64 {
    pub use core::arch::x86_64::*;
}
pub use crate::is_x86_feature_detected;

/// Runtime CPU feature detection returns false for optional features: the Release 0 target
/// enables baseline SSE2 only and the scalar paths are exact for every Rune operation.
#[macro_export]
macro_rules! is_x86_feature_detected {
    ($feature:literal) => {{
        let _ = $feature;
        false
    }};
}
