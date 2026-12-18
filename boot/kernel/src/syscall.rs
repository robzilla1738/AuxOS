//! Ring-3 syscall dispatch for `int 0x80` (vector 128).

use crate::arch::ExceptionFrame;
use crate::process::{
    MAX_USER_MESSAGE, SYS_CLOCK, SYS_CLOCK_NS, SYS_EXIT, SYS_LOG, SYS_MAP_ANON, SYS_SPAWN,
    SYS_WAIT, SysError,
};
use crate::sched;
use crate::uaccess;

fn log_message(ptr: u64, len: u64) -> Result<u64, SysError> {
    let Some((pid, pml4)) = sched::current_identity() else {
        return Err(SysError::NotFound);
    };
    if len == 0 || len > MAX_USER_MESSAGE as u64 {
        return Err(SysError::InvalidArgument);
    }
    let mut buffer = [0u8; MAX_USER_MESSAGE];
    let slice = &mut buffer[..len as usize];
    uaccess::copy_from_user(pml4, slice, ptr)?;
    if core::str::from_utf8(slice).is_err() {
        return Err(SysError::InvalidArgument);
    }
    if !sched::record_user_log(pid, slice) {
        return Err(SysError::InvalidArgument);
    }
    Ok(len)
}

fn syscall_result(number: u64, arg0: u64, arg1: u64) -> Result<u64, SysError> {
    match number {
        SYS_LOG => log_message(arg0, arg1),
        SYS_SPAWN => sched::spawn_from_current(arg0),
        SYS_WAIT => sched::wait_child(arg0, arg1),
        SYS_EXIT => sched::exit_current(arg0),
        SYS_CLOCK => Ok(sched::tick_count()),
        SYS_CLOCK_NS => Ok(sched::monotonic_ns()),
        SYS_MAP_ANON => sched::map_anon_current(arg0),
        _ => Err(SysError::InvalidArgument),
    }
}

/// Dispatch one Ring-3 syscall stored in the saved interrupt frame.
pub(crate) fn dispatch(frame: &mut ExceptionFrame) {
    let number = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    frame.rax = match syscall_result(number, arg0, arg1) {
        Ok(value) => value,
        Err(err) => err.code(),
    };
}
