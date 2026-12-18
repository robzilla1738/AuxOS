//! Bounded copy helpers for kernel access to user memory with SMAP-safe STAC/CLAC windows.

use auxos_kernel_memory::PAGE_SIZE;

use crate::paging;
use crate::process::SysError;

fn smap_enabled() -> bool {
    let cr4: u64;
    // SAFETY: Reading CR4 in Ring 0 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    (cr4 & (1 << 21)) != 0
}

fn enable_user_access() {
    if smap_enabled() {
        // SAFETY: Setting EFLAGS.AC opens a bounded supervisor access window for user pages;
        // interrupts remain disabled in the kernel syscall handler.
        unsafe {
            core::arch::asm!("stac", options(nostack));
        }
    }
}

fn disable_user_access() {
    if smap_enabled() {
        // SAFETY: Clearing EFLAGS.AC closes the supervisor user-access window opened above.
        unsafe {
            core::arch::asm!("clac", options(nostack));
        }
    }
}

/// Validate that `[addr, addr + len)` lies in mapped user pages with required permissions.
pub(crate) fn validate_user_range(
    pml4_phys: u64,
    addr: u64,
    len: usize,
    require_writable: bool,
) -> Result<(), SysError> {
    if len == 0 {
        return Err(SysError::BadPointer);
    }
    let end = addr.checked_add(len as u64).ok_or(SysError::BadPointer)?;
    if addr >= 0x0000_8000_0000_0000 || end > 0x0000_8000_0000_0000 {
        return Err(SysError::BadPointer);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if paging::lookup_user_leaf(pml4_phys, page, require_writable).is_none() {
            return Err(SysError::BadPointer);
        }
        page = page.checked_add(PAGE_SIZE).ok_or(SysError::BadPointer)?;
    }
    Ok(())
}

/// Copy `dst.len()` bytes from validated user memory into `dst`.
pub(crate) fn copy_from_user(pml4_phys: u64, dst: &mut [u8], src: u64) -> Result<(), SysError> {
    validate_user_range(pml4_phys, src, dst.len(), false)?;
    enable_user_access();
    // SAFETY: `validate_user_range` proved all `dst.len()` bytes at `src` are user-mapped
    // full pages; `dst` is a distinct kernel buffer of the same length.
    unsafe {
        core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len());
    }
    disable_user_access();
    Ok(())
}

/// Copy validated kernel bytes into user memory.
pub(crate) fn copy_to_user(pml4_phys: u64, dst: u64, src: &[u8]) -> Result<(), SysError> {
    validate_user_range(pml4_phys, dst, src.len(), true)?;
    enable_user_access();
    // SAFETY: `validate_user_range` proved all `src.len()` destination bytes are mapped
    // writable user pages; the source slice is a distinct kernel buffer of the same length.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
    }
    disable_user_access();
    Ok(())
}

/// Write a 64-bit status word to validated user memory.
pub(crate) fn write_user_u64(pml4_phys: u64, dst: u64, value: u64) -> Result<(), SysError> {
    validate_user_range(pml4_phys, dst, core::mem::size_of::<u64>(), true)?;
    enable_user_access();
    // SAFETY: `validate_user_range` proved the 8-byte destination lies in writable user pages;
    // `dst` is unaligned-safe because we use write_unaligned.
    unsafe {
        core::ptr::write_unaligned(dst as *mut u64, value);
    }
    disable_user_access();
    Ok(())
}
