//! Ring-3 syscall dispatch for `int 0x80` (vector 128).

use crate::arch::ExceptionFrame;
#[cfg(feature = "vm-preview")]
use crate::cap_table::CapKind;
use crate::process::{
    MAX_USER_MESSAGE, SYS_CLOCK, SYS_CLOCK_NS, SYS_EXIT, SYS_LOG, SYS_MAP_ANON, SYS_SPAWN,
    SYS_WAIT, SysError,
};
#[cfg(feature = "vm-preview")]
use crate::process::{
    SYS_BLK_INFO, SYS_BLK_READ, SYS_BLK_WRITE, SYS_KEY_READ, SYS_MOUSE_READ, SYS_NET_INFO,
    SYS_PRESENT, SYS_RANDOM, SYS_SLEEP_MS,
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
    let Ok(text) = core::str::from_utf8(slice) else {
        return Err(SysError::InvalidArgument);
    };
    if text
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(SysError::InvalidArgument);
    }
    if !sched::record_user_log(pid, slice) {
        return Err(SysError::InvalidArgument);
    }
    Ok(len)
}

#[cfg(feature = "vm-preview")]
fn require_cap(kind: CapKind) -> Result<u64, SysError> {
    let (_, pml4) = sched::current_identity().ok_or(SysError::NotFound)?;
    if !sched::current_has_cap(kind) {
        return Err(SysError::NotPermitted);
    }
    Ok(pml4)
}

#[cfg(feature = "vm-preview")]
fn present_frame(ptr: u64, width: u64, height: u64, flags: u64) -> Result<u64, SysError> {
    if flags != 0 {
        return Err(SysError::InvalidArgument);
    }
    let pml4 = require_cap(CapKind::DisplayPresent)?;
    if width > u32::MAX as u64 || height > u32::MAX as u64 {
        return Err(SysError::InvalidArgument);
    }
    crate::fb::present_bgra(pml4, ptr, width as u32, height as u32)?;
    Ok(0)
}

#[cfg(feature = "vm-preview")]
fn read_key() -> Result<u64, SysError> {
    let _ = require_cap(CapKind::InputRead)?;
    Ok(crate::input::poll_key().map_or(0, u64::from))
}

#[cfg(feature = "vm-preview")]
fn sleep_ms(ms: u64) -> Result<u64, SysError> {
    let _ = require_cap(CapKind::Clock)?;
    if ms > 1000 {
        return Err(SysError::InvalidArgument);
    }
    sched::sleep_ms(ms);
    Ok(sched::tick_count())
}

#[cfg(feature = "vm-preview")]
fn block_info() -> Result<u64, SysError> {
    let _ = require_cap(CapKind::BlockRead)?;
    Ok(crate::block::sector_count())
}

#[cfg(feature = "vm-preview")]
fn block_read(lba: u64, user_ptr: u64) -> Result<u64, SysError> {
    let pml4 = require_cap(CapKind::BlockRead)?;
    let mut sector = [0u8; 512];
    crate::block::read_sector(lba, &mut sector).map_err(|_| SysError::NotFound)?;
    uaccess::copy_to_user(pml4, user_ptr, &sector)?;
    Ok(512)
}

#[cfg(feature = "vm-preview")]
fn block_write(lba: u64, user_ptr: u64) -> Result<u64, SysError> {
    let pml4 = require_cap(CapKind::BlockWrite)?;
    let mut sector = [0u8; 512];
    uaccess::copy_from_user(pml4, &mut sector, user_ptr)?;
    crate::block::write_sector(lba, &sector).map_err(|_| SysError::InvalidArgument)?;
    Ok(512)
}

#[cfg(feature = "vm-preview")]
fn mouse_read() -> Result<u64, SysError> {
    let _ = require_cap(CapKind::InputRead)?;
    let Some(event) = crate::mouse::poll() else {
        return Ok(0);
    };
    // Success events carry a fixed 24-bit marker in the top byte (`0x4D`) so they
    // never collide with negative syscall error codes (top byte `0xFF`).
    let packed = (0x4D_4F_55u64 << 40)
        | ((u64::from(event.buttons) & 0x7) << 32)
        | (u64::from(event.dx as u16) << 16)
        | u64::from(event.dy as u16);
    Ok(packed)
}

#[cfg(feature = "vm-preview")]
fn random_bytes(ptr: u64, len: u64) -> Result<u64, SysError> {
    let pml4 = require_cap(CapKind::Random)?;
    if len == 0 || len > 256 {
        return Err(SysError::InvalidArgument);
    }
    let mut buffer = [0u8; 256];
    let slice = &mut buffer[..len as usize];
    crate::rng::fill(slice).map_err(|_| SysError::WouldBlock)?;
    uaccess::copy_to_user(pml4, ptr, slice)?;
    Ok(len)
}

#[cfg(feature = "vm-preview")]
fn net_info() -> Result<u64, SysError> {
    let _ = require_cap(CapKind::Net)?;
    if !crate::net::present() {
        return Ok(0);
    }
    let info = crate::net::info();
    let mut packed = 1u64 | if info.link_up { 2u64 } else { 0 };
    for (index, byte) in info.mac.iter().enumerate() {
        packed |= u64::from(*byte) << (8 + 8 * index);
    }
    Ok(packed)
}

fn syscall_result(
    number: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> Result<u64, SysError> {
    let _ = (arg2, arg3);
    match number {
        SYS_LOG => log_message(arg0, arg1),
        SYS_SPAWN => sched::spawn_from_current(arg0),
        SYS_WAIT => sched::wait_child(arg0, arg1),
        SYS_EXIT => sched::exit_current(arg0),
        SYS_CLOCK => Ok(sched::tick_count()),
        SYS_CLOCK_NS => Ok(sched::monotonic_ns()),
        SYS_MAP_ANON => sched::map_anon_current(arg0),
        #[cfg(feature = "vm-preview")]
        SYS_PRESENT => present_frame(arg0, arg1, arg2, arg3),
        #[cfg(feature = "vm-preview")]
        SYS_KEY_READ => read_key(),
        #[cfg(feature = "vm-preview")]
        SYS_SLEEP_MS => sleep_ms(arg0),
        #[cfg(feature = "vm-preview")]
        SYS_BLK_INFO => block_info(),
        #[cfg(feature = "vm-preview")]
        SYS_BLK_READ => block_read(arg0, arg1),
        #[cfg(feature = "vm-preview")]
        SYS_BLK_WRITE => block_write(arg0, arg1),
        #[cfg(feature = "vm-preview")]
        SYS_MOUSE_READ => mouse_read(),
        #[cfg(feature = "vm-preview")]
        SYS_RANDOM => random_bytes(arg0, arg1),
        #[cfg(feature = "vm-preview")]
        SYS_NET_INFO => net_info(),
        _ => Err(SysError::InvalidArgument),
    }
}

/// Dispatch one Ring-3 syscall stored in the saved interrupt frame.
pub(crate) fn dispatch(frame: &mut ExceptionFrame) {
    let number = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;
    frame.rax = match syscall_result(number, arg0, arg1, arg2, arg3) {
        Ok(value) => value,
        Err(err) => err.code(),
    };
}
