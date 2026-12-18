//! Physical-frame allocation and kernel physical-map access for AuxOS VM.
//!
//! The bitmap and frame primitives live in `auxos-kernel-memory`; this module owns the
//! kernel's single global instance, zeroing every frame on free and allocation, and switches
//! physical accesses from the UEFI identity map to the kernel's higher-half direct map.

use core::sync::atomic::{AtomicBool, Ordering};

use auxos_boot_handoff::{MemoryRegion, MemoryRegionKind};
use auxos_kernel_memory::{FrameBitmap, FrameError, MAX_PHYS_WORDS, PAGE_SIZE_USIZE};

/// Base virtual address of the 4 GiB supervisor-only direct physical map.
pub(crate) const PHYS_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Size in bytes of the physical window covered by the direct map and frame allocator.
pub(crate) const MAX_PHYS_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Legacy low memory below 1 MiB (IVT/BDA/BIOS/option ROMs) is never allocated.
const LOW_MEMORY_RESERVED: u64 = 0x0010_0000;

static mut FRAME_BITMAP: FrameBitmap<MAX_PHYS_WORDS> = FrameBitmap::new();
static DIRECT_MAP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Errors returned while initializing the physical-frame pool from the boot memory map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitError {
    Frame(FrameError),
    InvalidRegion,
}

impl From<FrameError> for InitError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// Snapshot of frame-pool accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FrameStats {
    pub(crate) usable: usize,
    pub(crate) free: usize,
    pub(crate) allocated: usize,
}

// SAFETY: Single-core kernel. Every call site runs with interrupts disabled (early boot,
// syscall/fault handlers, or the timer interrupt), so no concurrent mutable access exists.
#[allow(clippy::mut_from_ref)]
unsafe fn bitmap_mut<'a>() -> &'a mut FrameBitmap<MAX_PHYS_WORDS> {
    // SAFETY: Caller guarantees single-core exclusive access with interrupts disabled; the
    // static lives for the entire program lifetime and is never aliased across calls.
    unsafe { &mut *core::ptr::addr_of_mut!(FRAME_BITMAP) }
}

/// Translate a physical address inside the 4 GiB window to a kernel-accessible virtual address.
pub(crate) fn phys_to_virt(phys: u64) -> u64 {
    if DIRECT_MAP_ACTIVE.load(Ordering::Acquire) {
        PHYS_MAP_BASE + phys
    } else {
        phys
    }
}

/// Mark the higher-half direct map active after the kernel page tables are loaded.
pub(crate) fn activate_direct_map() {
    DIRECT_MAP_ACTIVE.store(true, Ordering::Release);
}

/// Whether the kernel direct map is currently active.
pub(crate) fn direct_map_active() -> bool {
    DIRECT_MAP_ACTIVE.load(Ordering::Acquire)
}

/// Initialize the frame pool from the validated handoff memory map.
pub(crate) fn init(regions: &[MemoryRegion]) -> Result<(), InitError> {
    // SAFETY: Early single-core boot with interrupts disabled; no other frame operations run.
    let bitmap = unsafe { bitmap_mut() };
    for region in regions {
        let kind = region.kind().map_err(|_| InitError::InvalidRegion)?;
        if kind != MemoryRegionKind::Usable {
            continue;
        }
        let mut base = region.base;
        let mut length = region.length;
        if base < LOW_MEMORY_RESERVED {
            let skip = LOW_MEMORY_RESERVED - base;
            if length <= skip {
                continue;
            }
            base = LOW_MEMORY_RESERVED;
            length -= skip;
        }
        if base >= MAX_PHYS_BYTES {
            continue;
        }
        length = length.min(MAX_PHYS_BYTES - base);
        if length == 0 {
            continue;
        }
        bitmap.mark_usable_range(base, length)?;
    }
    Ok(())
}

/// Allocate one frame, zeroing all 4 KiB before handing it to the caller.
pub(crate) fn alloc_frame() -> Result<u64, FrameError> {
    // SAFETY: Single-core kernel with interrupts disabled or no concurrent allocator callers.
    let bitmap = unsafe { bitmap_mut() };
    let phys = bitmap.alloc()?;
    zero_frame(phys);
    Ok(phys)
}

/// Zero a frame, then return it to the frame pool.
pub(crate) fn free_frame(phys: u64) -> Result<(), FrameError> {
    // SAFETY: Single-core kernel with interrupts disabled; freeing validates that `phys` is
    // a managed allocated frame before any memory access occurs.
    let bitmap = unsafe { bitmap_mut() };
    bitmap.free(phys)?;
    zero_frame(phys);
    Ok(())
}

/// Check that a frame currently contains only zero bytes.
pub(crate) fn frame_is_zero(phys: u64) -> bool {
    let virt = phys_to_virt(phys) as *const u8;
    for offset in 0..PAGE_SIZE_USIZE {
        // SAFETY: `phys` is a valid managed frame; DIRECT MAP or UEFI identity map covers it
        // and `offset < PAGE_SIZE` stays inside the frame.
        let byte = unsafe { core::ptr::read_volatile(virt.add(offset)) };
        if byte != 0 {
            return false;
        }
    }
    true
}

/// Fill a frame with a test pattern.
pub(crate) fn fill_frame(phys: u64, pattern: u8) {
    let virt = phys_to_virt(phys) as *mut u8;
    // SAFETY: `phys` is a valid managed frame and `offset < PAGE_SIZE` stays in bounds.
    unsafe {
        core::ptr::write_bytes(virt, pattern, PAGE_SIZE_USIZE);
    }
}

fn zero_frame(phys: u64) {
    let virt = phys_to_virt(phys) as *mut u8;
    // SAFETY: `phys` is a page-aligned managed frame (or freshly allocated frame) covered by
    // the active UEFI identity map or kernel direct map; all 4 KiB belong to this frame.
    unsafe {
        core::ptr::write_bytes(virt, 0, PAGE_SIZE_USIZE);
    }
}

/// Current frame-pool accounting.
pub(crate) fn stats() -> FrameStats {
    // SAFETY: Single-core kernel with exclusive access to the frame bitmap.
    let bitmap = unsafe { bitmap_mut() };
    FrameStats {
        usable: bitmap.usable_frames(),
        free: bitmap.free_frames(),
        allocated: bitmap.allocated_frames(),
    }
}

/// Structured failure reasons for the frame allocator self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelftestError {
    Frame(FrameError),
    NewFrameNotZero,
    ReallocatedFrameNotZero,
    DoubleFreeAccepted,
    UnusableFreeAccepted,
    AccountingLeak,
}

impl From<FrameError> for SelftestError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// Run allocator positive, negative, and recovery checks; returns the baseline allocated count.
pub(crate) fn selftest() -> Result<usize, SelftestError> {
    let baseline = stats();

    let first = alloc_frame()?;
    if !frame_is_zero(first) {
        let _ = free_frame(first);
        return Err(SelftestError::NewFrameNotZero);
    }
    fill_frame(first, 0xA5);
    free_frame(first)?;

    // Double free and never-usable frees must fail without changing accounting.
    if free_frame(first) != Err(FrameError::AlreadyFree) {
        return Err(SelftestError::DoubleFreeAccepted);
    }
    if free_frame(0x0) != Err(FrameError::NotUsable) {
        return Err(SelftestError::UnusableFreeAccepted);
    }

    let second = alloc_frame()?;
    let zeroed_reuse = frame_is_zero(second);
    free_frame(second)?;
    if !zeroed_reuse {
        return Err(SelftestError::ReallocatedFrameNotZero);
    }

    let after = stats();
    if after != baseline {
        return Err(SelftestError::AccountingLeak);
    }
    Ok(baseline.allocated)
}
