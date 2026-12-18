//! `std::panic` compatibility under `panic = "abort"`.

use alloc_crate::boxed::Box;
use core::fmt;
pub use core::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe};
pub type PanicInfo<'a> = core::panic::PanicInfo<'a>;
pub type PanicHookInfo<'a> = core::panic::PanicInfo<'a>;

pub fn catch_unwind<F: FnOnce() -> R + UnwindSafe, R>(
    f: F,
) -> Result<R, Box<dyn core::any::Any + Send>> {
    Ok(f())
}

pub fn resume_unwind(_payload: Box<dyn core::any::Any + Send>) -> ! {
    crate::process::abort()
}

pub fn panic_any<T: core::any::Any + Send>(_value: T) -> ! {
    crate::process::abort()
}

pub fn set_hook<F: Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>(_hook: F) {}

pub fn take_hook() -> Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static> {
    Box::new(|_info| {})
}

pub fn update_hook<F>(_hook: F)
where
    F: Fn(&PanicHookInfo<'_>, &PanicHookInfo<'_>) + Sync + Send + 'static,
{
}

pub struct Backtrace;
impl fmt::Debug for Backtrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Backtrace(disabled)")
    }
}
