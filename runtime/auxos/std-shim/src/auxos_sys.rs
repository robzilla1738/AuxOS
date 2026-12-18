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
/// Syscall: present a BGRA8 frame `(ptr, width, height, flags)` to the VM framebuffer.
pub const SYS_PRESENT: u64 = 8;
/// Syscall: non-blocking poll for one translated keyboard key (0 when empty).
pub const SYS_KEY_READ: u64 = 9;
/// Syscall: idle until the timer advances by `arg0` milliseconds.
pub const SYS_SLEEP_MS: u64 = 10;
/// Syscall: return the block device sector count, or 0 when no disk is attached.
pub const SYS_BLK_INFO: u64 = 11;
/// Syscall: read one 512-byte sector `(lba, user_ptr)` from the VM block device.
pub const SYS_BLK_READ: u64 = 12;
/// Syscall: write one 512-byte sector `(lba, user_ptr)` to the VM block device.
pub const SYS_BLK_WRITE: u64 = 13;
/// Syscall: poll one packed PS/2 mouse event (bit 63 set when an event is present).
pub const SYS_MOUSE_READ: u64 = 14;
/// Syscall: fill 1..=256 bytes of user memory with kernel entropy.
pub const SYS_RANDOM: u64 = 15;
/// Syscall: packed virtio-net status (flags bit0=present, bit1=link_up;
/// bits 8..56 = 6-byte MAC; 0 when absent).
pub const SYS_NET_INFO: u64 = 16;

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

fn result_i64(ret: u64) -> Result<u64, i64> {
    if ret >= 0xFFFF_FFFF_FFFF_F000 {
        Err(ret as i64)
    } else {
        Ok(ret)
    }
}

/// Scale and present a contiguous BGRA8 frame to the VM preview framebuffer.
pub fn present_bgra(ptr: *const u8, width: u32, height: u32) -> Result<u64, i64> {
    result_i64(syscall(
        SYS_PRESENT,
        ptr as u64,
        width as u64,
        height as u64,
        0,
    ))
}

/// Poll one translated keyboard key, returning 0 when none is queued.
pub fn read_key() -> u32 {
    let ret = syscall(SYS_KEY_READ, 0, 0, 0, 0);
    if (ret as i64) < 0 { 0 } else { ret as u32 }
}

/// Idle in the kernel sleep/halt loop for `ms` timer milliseconds.
pub fn sleep_ms(ms: u64) -> u64 {
    syscall(SYS_SLEEP_MS, ms, 0, 0, 0)
}

/// Number of 512-byte sectors on the attached VM block device, if any.
pub fn blk_info() -> Option<u64> {
    let ret = syscall(SYS_BLK_INFO, 0, 0, 0, 0);
    if ret == 0 || ret >= 0xFFFF_FFFF_FFFF_F000 {
        None
    } else {
        Some(ret)
    }
}

/// Read one 512-byte sector from the VM block device.
pub fn blk_read(lba: u64, buf: &mut [u8; 512]) -> Result<(), i64> {
    let ret = syscall(SYS_BLK_READ, lba, buf.as_mut_ptr() as u64, 0, 0);
    if ret >= 0xFFFF_FFFF_FFFF_F000 {
        Err(ret as i64)
    } else {
        Ok(())
    }
}

/// Write one 512-byte sector to the VM block device.
pub fn blk_write(lba: u64, buf: &[u8; 512]) -> Result<(), i64> {
    let ret = syscall(SYS_BLK_WRITE, lba, buf.as_ptr() as u64, 0, 0);
    if ret >= 0xFFFF_FFFF_FFFF_F000 {
        Err(ret as i64)
    } else {
        Ok(())
    }
}

/// Poll one packed pointer event: `(dx, dy, buttons)` with positive `dy` moving down.
pub fn mouse_read() -> Option<(i16, i16, u8)> {
    let packed = syscall(SYS_MOUSE_READ, 0, 0, 0, 0);
    if (packed >> 40) != 0x4D_4F_55 {
        return None;
    }
    let buttons = ((packed >> 32) & 0x7) as u8;
    let dx = ((packed >> 16) & 0xFFFF) as u16 as i16;
    let dy = (packed & 0xFFFF) as u16 as i16;
    Some((dx, dy, buttons))
}

/// Fill `buf` (`1..=256` bytes) with kernel entropy.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), i64> {
    if buf.is_empty() || buf.len() > 256 {
        return Err(-2);
    }
    let len = buf.len() as u64;
    let ret = syscall(SYS_RANDOM, buf.as_mut_ptr() as u64, len, 0, 0);
    result_i64(ret).and_then(|written| if written == len { Ok(()) } else { Err(-2) })
}

/// Return `(present, link_up, mac)` for the VM virtio-net device.
pub fn net_info() -> Result<(bool, bool, [u8; 6]), i64> {
    let ret = syscall(SYS_NET_INFO, 0, 0, 0, 0);
    if ret >= 0xFFFF_FFFF_FFFF_F000 {
        return Err(ret as i64);
    }
    let flags = ret & 0xFF;
    let present = flags & 1 != 0;
    let link_up = flags & 2 != 0;
    let mut mac = [0u8; 6];
    for (index, byte) in mac.iter_mut().enumerate() {
        *byte = ((ret >> (8 + 8 * index)) & 0xFF) as u8;
    }
    Ok((present, link_up, mac))
}

/// Return 8 bytes of kernel entropy as a little-endian `u64`.
pub fn random_u64() -> Result<u64, i64> {
    let mut bytes = [0u8; 8];
    random_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}
