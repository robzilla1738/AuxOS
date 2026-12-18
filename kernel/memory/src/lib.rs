//! Pure `#![no_std]` x86-64 paging and physical-frame bookkeeping core for AuxOS VM.
//!
//! This crate contains no hardware access or `unsafe` code: it encodes x86-64 four-level
//! page-table entries and manages a bounded physical-frame bitmap. The freestanding kernel
//! supplies frame memory, zeroing, and page-table installation around these invariants.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Architectural 4 KiB page size.
pub const PAGE_SIZE: u64 = 4096;

/// Page size as a `usize`.
pub const PAGE_SIZE_USIZE: usize = 4096;

/// log2(PAGE_SIZE) used for page-table index extraction.
pub const PAGE_SHIFT: u32 = 12;

/// Maximum physical frames tracked by the bitmap (4 GiB direct-map window).
pub const MAX_PHYS_FRAMES: usize = 1 << 20;

/// Number of `u64` bitmap words needed for [`MAX_PHYS_FRAMES`].
pub const MAX_PHYS_WORDS: usize = MAX_PHYS_FRAMES / 64;

/// Physical address usable by an x86-64 non-leaf page-table entry.
const PT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
const PTE_HUGE: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;

/// Errors returned by the frame bitmap allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Physical address or length is not 4 KiB aligned.
    Unaligned,
    /// Range is empty, overflows, or exceeds the allocator capacity.
    InvalidRange,
    /// A frame marked usable was already marked usable.
    AlreadyUsable,
    /// `free` was called for a frame that was never marked usable.
    NotUsable,
    /// `free` was called for a frame that is not currently allocated.
    AlreadyFree,
    /// No free usable frame remains.
    OutOfMemory,
}

/// Mapping attributes for a user or kernel leaf page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePermissions {
    pub writable: bool,
    pub user: bool,
    pub executable: bool,
    pub uncached: bool,
}

impl PagePermissions {
    /// Kernel read-only non-executable mapping.
    pub const KERNEL_READ: Self = Self {
        writable: false,
        user: false,
        executable: false,
        uncached: false,
    };

    /// Kernel read-execute mapping.
    pub const KERNEL_EXECUTE: Self = Self {
        writable: false,
        user: false,
        executable: true,
        uncached: false,
    };

    /// Kernel read-write non-executable mapping.
    pub const KERNEL_DATA: Self = Self {
        writable: true,
        user: false,
        executable: false,
        uncached: false,
    };

    /// User read-only non-executable mapping.
    pub const USER_READ: Self = Self {
        writable: false,
        user: true,
        executable: false,
        uncached: false,
    };

    /// User read-execute mapping.
    pub const USER_EXECUTE: Self = Self {
        writable: false,
        user: true,
        executable: true,
        uncached: false,
    };

    /// User read-write non-executable mapping.
    pub const USER_DATA: Self = Self {
        writable: true,
        user: true,
        executable: false,
        uncached: false,
    };
}

/// A decoded x86-64 4 KiB page-table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTableEntry(pub u64);

impl PageTableEntry {
    /// Build a present 4 KiB leaf PTE for `phys_addr`.
    #[must_use]
    pub fn leaf(phys_addr: u64, permissions: PagePermissions) -> Self {
        let mut raw = (phys_addr & PT_ADDR_MASK) | PTE_PRESENT;
        if permissions.writable {
            raw |= PTE_WRITABLE;
        }
        if permissions.user {
            raw |= PTE_USER;
        }
        if !permissions.executable {
            raw |= PTE_NX;
        }
        if permissions.uncached {
            raw |= PTE_PWT | PTE_PCD;
        }
        Self(raw)
    }

    /// Build a present non-leaf table pointer entry. `user` propagates user reachability.
    #[must_use]
    pub const fn table(phys_addr: u64, user: bool) -> Self {
        let mut raw = (phys_addr & PT_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
        if user {
            raw |= PTE_USER;
        }
        Self(raw)
    }

    /// Build a present 2 MiB huge leaf entry (used for the kernel direct physical map).
    #[must_use]
    pub fn huge(phys_addr: u64, permissions: PagePermissions) -> Self {
        let mut raw = (phys_addr & PT_ADDR_MASK) | PTE_PRESENT | PTE_HUGE;
        if permissions.writable {
            raw |= PTE_WRITABLE;
        }
        if permissions.user {
            raw |= PTE_USER;
        }
        if !permissions.executable {
            raw |= PTE_NX;
        }
        if permissions.uncached {
            raw |= PTE_PWT | PTE_PCD;
        }
        Self(raw)
    }

    /// Raw hardware bits.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether the present bit is set.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.0 & PTE_PRESENT) != 0
    }

    /// Whether the writable bit is set.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        (self.0 & PTE_WRITABLE) != 0
    }

    /// Whether the user-accessible bit is set.
    #[must_use]
    pub const fn is_user(self) -> bool {
        (self.0 & PTE_USER) != 0
    }

    /// Whether execute-disable (NX) is set.
    #[must_use]
    pub const fn is_nx(self) -> bool {
        (self.0 & PTE_NX) != 0
    }

    /// Whether this entry maps a 2 MiB huge page.
    #[must_use]
    pub const fn is_huge(self) -> bool {
        (self.0 & PTE_HUGE) != 0
    }

    /// Whether uncached (PWT|PCD) attributes are set.
    #[must_use]
    pub const fn is_uncached(self) -> bool {
        (self.0 & (PTE_PWT | PTE_PCD)) == (PTE_PWT | PTE_PCD)
    }

    /// Physical frame address stored in the entry.
    #[must_use]
    pub const fn physical_address(self) -> u64 {
        self.0 & PT_ADDR_MASK
    }
}

/// Index into the PML4 table (bits 47..39).
#[must_use]
pub const fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & 0x1FF) as usize
}

/// Index into a PDPT table (bits 38..30).
#[must_use]
pub const fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & 0x1FF) as usize
}

/// Index into a page directory (bits 29..21).
#[must_use]
pub const fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & 0x1FF) as usize
}

/// Index into a page table (bits 20..12).
#[must_use]
pub const fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & 0x1FF) as usize
}

/// Bounded physical-frame bitmap allocator.
///
/// `usable` marks frames that belong to the managed memory pool; `used` marks frames
/// currently handed out. Memory-map initialization marks usable ranges. Allocation sets a
/// `used` bit and zeroing is performed by the kernel before data is exposed or reused. The
/// two bitmaps let `free` distinguish never-usable memory from an already-freed frame.
#[derive(Debug)]
pub struct FrameBitmap<const WORDS: usize> {
    used: [u64; WORDS],
    usable: [u64; WORDS],
    free_frames: usize,
    usable_frames: usize,
}

impl<const WORDS: usize> Default for FrameBitmap<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> FrameBitmap<WORDS> {
    /// Create an allocator in which every tracked frame is unavailable.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            used: [0; WORDS],
            usable: [0; WORDS],
            free_frames: 0,
            usable_frames: 0,
        }
    }

    /// Number of frames this bitmap can track.
    #[must_use]
    pub const fn capacity(&self) -> u64 {
        (WORDS as u64) * 64
    }

    /// Total frames successfully marked usable.
    #[must_use]
    pub const fn usable_frames(&self) -> usize {
        self.usable_frames
    }

    /// Frames currently free for allocation.
    #[must_use]
    pub const fn free_frames(&self) -> usize {
        self.free_frames
    }

    /// Frames currently allocated from the usable pool.
    #[must_use]
    pub const fn allocated_frames(&self) -> usize {
        self.usable_frames - self.free_frames
    }

    /// Validate a page-aligned physical range against capacity.
    fn validate_range(&self, base: u64, length: u64) -> Result<(usize, usize), FrameError> {
        if base & (PAGE_SIZE - 1) != 0 || length & (PAGE_SIZE - 1) != 0 {
            return Err(FrameError::Unaligned);
        }
        if length == 0 {
            return Err(FrameError::InvalidRange);
        }
        let end = base.checked_add(length).ok_or(FrameError::InvalidRange)?;
        let capacity_bytes = self
            .capacity()
            .checked_mul(PAGE_SIZE)
            .ok_or(FrameError::InvalidRange)?;
        if end > capacity_bytes {
            return Err(FrameError::InvalidRange);
        }
        let start_frame = (base / PAGE_SIZE) as usize;
        let frame_count = (length / PAGE_SIZE) as usize;
        Ok((start_frame, frame_count))
    }

    /// Mark a page-aligned physical range as usable/free.
    pub fn mark_usable_range(&mut self, base: u64, length: u64) -> Result<(), FrameError> {
        let (start_frame, frame_count) = self.validate_range(base, length)?;
        for frame in start_frame..start_frame + frame_count {
            let word = frame / 64;
            let bit = 1u64 << (frame % 64);
            if self.usable[word] & bit != 0 {
                return Err(FrameError::AlreadyUsable);
            }
        }
        for frame in start_frame..start_frame + frame_count {
            let word = frame / 64;
            let bit = 1u64 << (frame % 64);
            self.usable[word] |= bit;
            self.used[word] &= !bit;
            self.usable_frames += 1;
            self.free_frames += 1;
        }
        Ok(())
    }

    /// Allocate the lowest-numbered free usable frame, returning its physical address.
    pub fn alloc(&mut self) -> Result<u64, FrameError> {
        for word_index in 0..WORDS {
            let free_mask = self.usable[word_index] & !self.used[word_index];
            if free_mask == 0 {
                continue;
            }
            let bit_index = free_mask.trailing_zeros() as usize;
            let bit = 1u64 << bit_index;
            self.used[word_index] |= bit;
            self.free_frames -= 1;
            return Ok(((word_index * 64 + bit_index) as u64) * PAGE_SIZE);
        }
        Err(FrameError::OutOfMemory)
    }

    /// Free a previously allocated usable frame.
    pub fn free(&mut self, phys_addr: u64) -> Result<(), FrameError> {
        if phys_addr & (PAGE_SIZE - 1) != 0 {
            return Err(FrameError::Unaligned);
        }
        let frame = (phys_addr / PAGE_SIZE) as usize;
        if frame >= WORDS * 64 {
            return Err(FrameError::InvalidRange);
        }
        let word = frame / 64;
        let bit = 1u64 << (frame % 64);
        if self.usable[word] & bit == 0 {
            return Err(FrameError::NotUsable);
        }
        if self.used[word] & bit == 0 {
            return Err(FrameError::AlreadyFree);
        }
        self.used[word] &= !bit;
        self.free_frames += 1;
        Ok(())
    }
}

/// Compile-time assertion that the default bitmap matches the 4 GiB frame window.
const _: () = assert!(MAX_PHYS_WORDS * 64 == MAX_PHYS_FRAMES);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_table_index_extraction() {
        assert_eq!(pml4_index(0xFFFF_8000_0000_0000), 256);
        assert_eq!(pml4_index(0), 0);
        assert_eq!(pdpt_index(0x4000_0000), 1);
        assert_eq!(pd_index(0x4000_0000), 0);
        assert_eq!(pd_index(0x0210_0000), 16);
        assert_eq!(pt_index(0x4000_1000), 1);
        assert_eq!(pd_index(0x7FFF_0000), 511);
    }

    #[test]
    fn entry_encoding_and_flag_round_trip() {
        let phys = 0x0123_4000;
        let rx = PageTableEntry::leaf(phys, PagePermissions::USER_EXECUTE);
        assert!(rx.is_present());
        assert!(rx.is_user());
        assert!(!rx.is_writable());
        assert!(!rx.is_nx());
        assert!(!rx.is_huge());
        assert!(!rx.is_uncached());
        assert_eq!(rx.physical_address(), phys);

        let rw = PageTableEntry::leaf(phys, PagePermissions::USER_DATA);
        assert!(rw.is_writable());
        assert!(rw.is_user());
        assert!(rw.is_nx());

        let kdata = PageTableEntry::leaf(phys, PagePermissions::KERNEL_DATA);
        assert!(!kdata.is_user());
        assert!(kdata.is_writable());
        assert!(kdata.is_nx());

        let huge = PageTableEntry::huge(
            0xFEE0_0000,
            PagePermissions {
                writable: true,
                user: false,
                executable: false,
                uncached: true,
            },
        );
        assert!(huge.is_present());
        assert!(huge.is_writable());
        assert!(huge.is_nx());
        assert!(huge.is_huge());
        assert!(huge.is_uncached());
        assert_eq!(huge.physical_address(), 0xFEE0_0000);

        let table = PageTableEntry::table(0x1000, true);
        assert!(table.is_present());
        assert!(table.is_writable());
        assert!(table.is_user());
        assert!(!table.is_nx());
        assert!(!table.is_huge());
        assert_eq!(table.physical_address(), 0x1000);
    }

    #[test]
    fn mark_usable_validates_alignment_and_duplicates() {
        let mut bitmap = FrameBitmap::<8>::new();
        assert_eq!(bitmap.capacity(), 512);
        assert_eq!(bitmap.free_frames(), 0);
        assert_eq!(
            bitmap.mark_usable_range(1, PAGE_SIZE),
            Err(FrameError::Unaligned)
        );
        assert_eq!(
            bitmap.mark_usable_range(0, PAGE_SIZE + 1),
            Err(FrameError::Unaligned)
        );
        assert_eq!(
            bitmap.mark_usable_range(0, 0),
            Err(FrameError::InvalidRange)
        );
        assert_eq!(
            bitmap.mark_usable_range(512 * PAGE_SIZE, PAGE_SIZE),
            Err(FrameError::InvalidRange)
        );
        assert!(bitmap.mark_usable_range(0x1000, 2 * PAGE_SIZE).is_ok());
        assert_eq!(bitmap.usable_frames(), 2);
        assert_eq!(bitmap.free_frames(), 2);
        assert_eq!(bitmap.allocated_frames(), 0);
        assert_eq!(
            bitmap.mark_usable_range(0x1000, PAGE_SIZE),
            Err(FrameError::AlreadyUsable)
        );
        assert_eq!(bitmap.free_frames(), 2);
    }

    #[test]
    fn alloc_free_reuse_and_exhaustion() {
        let mut bitmap = FrameBitmap::<8>::new();
        assert!(bitmap.mark_usable_range(0x2000, 2 * PAGE_SIZE).is_ok());
        assert_eq!(bitmap.alloc(), Ok(0x2000));
        assert_eq!(bitmap.alloc(), Ok(0x3000));
        assert_eq!(bitmap.alloc(), Err(FrameError::OutOfMemory));
        assert_eq!(bitmap.allocated_frames(), 2);
        assert_eq!(bitmap.free_frames(), 0);

        assert_eq!(bitmap.free(0x2000), Ok(()));
        assert_eq!(bitmap.allocated_frames(), 1);
        assert_eq!(bitmap.alloc(), Ok(0x2000));
        assert_eq!(bitmap.free(0x2000), Ok(()));
        assert_eq!(bitmap.free(0x3000), Ok(()));
        assert_eq!(bitmap.allocated_frames(), 0);
        assert_eq!(bitmap.free_frames(), 2);
    }

    #[test]
    fn free_rejects_double_free_unaligned_unusable_and_out_of_range() {
        let mut bitmap = FrameBitmap::<8>::new();
        assert!(bitmap.mark_usable_range(0x4000, PAGE_SIZE).is_ok());
        assert_eq!(bitmap.free(0x4000), Err(FrameError::AlreadyFree));
        assert_eq!(bitmap.free(0x4001), Err(FrameError::Unaligned));
        assert_eq!(bitmap.free(0x5000), Err(FrameError::NotUsable));
        assert_eq!(bitmap.free(512 * PAGE_SIZE), Err(FrameError::InvalidRange));
        assert_eq!(bitmap.alloc(), Ok(0x4000));
        assert_eq!(bitmap.free(0x4000), Ok(()));
        assert_eq!(bitmap.free(0x4000), Err(FrameError::AlreadyFree));
        assert_eq!(bitmap.free_frames(), 1);
    }
}
