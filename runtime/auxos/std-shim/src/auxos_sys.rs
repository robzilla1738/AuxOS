//! Raw AuxOS userspace syscall ABI used by the PORT runtime and this compatibility layer.

/// Syscall: bounded UTF-8 log message.
pub const SYS_LOG: u64 = 1;
/// Syscall: wait for a child and reap its status.
pub const SYS_WAIT: u64 = 3;
/// Syscall: terminate the calling process with an exit code.
pub const SYS_EXIT: u64 = 4;
/// Syscall: return the monotonic timer tick count.
pub const SYS_CLOCK: u64 = 5;
/// Syscall: return monotonic nanoseconds (ticks × 1 ms nominal).
pub const SYS_CLOCK_NS: u64 = 6;
/// Syscall: map zeroed anonymous RW user pages; returns base address or negative error.
pub const SYS_MAP_ANON: u64 = 7;

/// One raw `int 0x80` syscall with up to four arguments.
#[inline]
pub fn syscall(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> u64 {
    let result: u64;
    // SAFETY: `int 0x80` is the AuxOS Ring-3 syscall gate installed by the kernel
    // (vector 128, DPL=3). The kernel preserves all GPRs except the returned RAX value.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            in("rax") number,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            lateout("rax") result,
            options(nostack),
        );
    }
    result
}

/// Emit a bounded UTF-8 message through the kernel log event buffer.
#[inline]
pub fn log(message: &[u8]) -> i64 {
    let ret = syscall(SYS_LOG, message.as_ptr() as u64, message.len() as u64, 0, 0);
    ret as i64
}

/// Terminate the calling process with `code`.
pub fn exit(code: u64) -> ! {
    let _ = syscall(SYS_EXIT, code, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

/// Monotonic timer ticks elapsed since boot.
#[inline]
pub fn clock_ticks() -> u64 {
    syscall(SYS_CLOCK, 0, 0, 0, 0)
}

/// Monotonic nanoseconds elapsed since boot.
#[inline]
pub fn clock_ns() -> u64 {
    syscall(SYS_CLOCK_NS, 0, 0, 0, 0)
}

/// Map `pages` zeroed anonymous writable pages in this process.
pub fn map_anon(pages: u64) -> Result<u64, i64> {
    let ret = syscall(SYS_MAP_ANON, pages, 0, 0, 0);
    if ret >= 0xFFFF_FFFF_FFFF_F000 {
        Err(ret as i64)
    } else if ret == 0 {
        Err(-5)
    } else {
        Ok(ret)
    }
}
