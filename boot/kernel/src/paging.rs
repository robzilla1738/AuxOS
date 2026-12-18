//! x86-64 four-level page tables, kernel W^X mapping, per-process user address spaces,
//! and physical direct-map installation for AuxOS VM.

use core::sync::atomic::{AtomicU64, Ordering};

use auxos_kernel_memory::{
    FrameError, PAGE_SIZE, PagePermissions, PageTableEntry, pd_index, pdpt_index, pml4_index,
    pt_index,
};

use crate::layout::KernelLayout;
use crate::memory;
use crate::sync::SpinLock;

const ENTRIES_PER_TABLE: usize = 512;
/// LAPIC MMIO physical base mapped uncached inside the 4 GiB direct map.
pub(crate) const LAPIC_PHYS_BASE: u64 = 0xFEE0_0000;
/// Direct-map PDPT entry covering each GiB; 4 GiB window.
const DIRECT_MAP_PDPT_ENTRIES: usize = 4;
const HUGE_PAGE_BYTES: u64 = 2 * 1024 * 1024;

static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);
static KERNEL_PD0: AtomicU64 = AtomicU64::new(0);
static PAGING_LOCK: SpinLock<()> = SpinLock::new(());

/// Errors produced while building or destroying page tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PagingError {
    Frame(FrameError),
    Unaligned,
    NotUserAddress,
    AlreadyMapped,
    MissingTable,
    HugeUserMapping,
    ReservedKernelSlot,
    InvalidLayout,
}

impl From<FrameError> for PagingError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl PagingError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Frame(_) => "frame_error",
            Self::Unaligned => "unaligned",
            Self::NotUserAddress => "not_user_address",
            Self::AlreadyMapped => "already_mapped",
            Self::MissingTable => "missing_table",
            Self::HugeUserMapping => "huge_user_mapping",
            Self::ReservedKernelSlot => "reserved_kernel_slot",
            Self::InvalidLayout => "invalid_layout",
        }
    }
}

/// Structured reasons for the paging self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelftestError {
    Paging(PagingError),
    Frame(FrameError),
    TextPermissions,
    RodataPermissions,
    DataPermissions,
    GuardMapped,
    DirectMapMissing,
    DirectMapAttributes,
    UserMappingLookup,
    UserIsolation,
    TeardownAccounting,
}

impl From<PagingError> for SelftestError {
    fn from(value: PagingError) -> Self {
        Self::Paging(value)
    }
}

impl SelftestError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Paging(err) => err.as_str(),
            Self::Frame(_) => "frame_error",
            Self::TextPermissions => "text_permissions",
            Self::RodataPermissions => "rodata_permissions",
            Self::DataPermissions => "data_permissions",
            Self::GuardMapped => "guard_mapped",
            Self::DirectMapMissing => "direct_map_missing",
            Self::DirectMapAttributes => "direct_map_attributes",
            Self::UserMappingLookup => "user_mapping_lookup",
            Self::UserIsolation => "user_isolation",
            Self::TeardownAccounting => "teardown_accounting",
        }
    }
}

impl From<FrameError> for SelftestError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

// SAFETY: `frame` is a page-aligned page-table frame allocated from the managed frame pool.
// The boot identity map (before install) or kernel direct map (after install) covers it as
// 4 KiB supervisor-writable memory; `index < 512` stays inside the table.
unsafe fn entry_ptr(frame: u64, index: usize) -> *mut u64 {
    // SAFETY: Caller guarantees `frame` is a valid mapped page-table frame and index bounds.
    unsafe { (memory::phys_to_virt(frame) as *mut u64).add(index) }
}

// SAFETY: Caller guarantees `frame` is a valid mapped page-table frame.
unsafe fn read_entry(frame: u64, index: usize) -> PageTableEntry {
    // SAFETY: `entry_ptr` returns a valid aligned pointer for `index < 512`.
    PageTableEntry(unsafe { core::ptr::read_volatile(entry_ptr(frame, index)) })
}

// SAFETY: Caller guarantees `frame` is a valid mapped page-table frame and single-core
// exclusive access to this page table.
unsafe fn write_entry(frame: u64, index: usize, entry: PageTableEntry) {
    // SAFETY: `entry_ptr` returns a valid aligned pointer for `index < 512`.
    unsafe { core::ptr::write_volatile(entry_ptr(frame, index), entry.raw()) }
}

/// Page-table entry currently installed for `vaddr`, including huge mappings.
pub(crate) fn lookup_mapping(pml4_phys: u64, vaddr: u64) -> Option<PageTableEntry> {
    // SAFETY: `pml4_phys` is a live page-table frame owned by the kernel or a process.
    let pml4e = unsafe { read_entry(pml4_phys, pml4_index(vaddr)) };
    if !pml4e.is_present() || pml4e.is_huge() {
        return None;
    }
    // SAFETY: Intermediate present table entry points to an allocated page-table frame.
    let pdpte = unsafe { read_entry(pml4e.physical_address(), pdpt_index(vaddr)) };
    if !pdpte.is_present() || pdpte.is_huge() {
        return None;
    }
    // SAFETY: Intermediate present table entry points to an allocated page-table frame.
    let pde = unsafe { read_entry(pdpte.physical_address(), pd_index(vaddr)) };
    if !pde.is_present() {
        return None;
    }
    if pde.is_huge() {
        return Some(pde);
    }
    // SAFETY: Present non-huge PD entry points to an allocated page-table frame.
    let pte = unsafe { read_entry(pde.physical_address(), pt_index(vaddr)) };
    if pte.is_present() { Some(pte) } else { None }
}

/// Resolve a user-readable/writable leaf mapping, enforcing U/S on every level.
pub(crate) fn lookup_user_leaf(
    pml4_phys: u64,
    vaddr: u64,
    require_writable: bool,
) -> Option<PageTableEntry> {
    // SAFETY: `pml4_phys` is the current process's live page-table frame.
    let pml4e = unsafe { read_entry(pml4_phys, pml4_index(vaddr)) };
    if !pml4e.is_present() || pml4e.is_huge() || !pml4e.is_user() {
        return None;
    }
    // SAFETY: Present table entry points to an allocated PDPT frame.
    let pdpte = unsafe { read_entry(pml4e.physical_address(), pdpt_index(vaddr)) };
    if !pdpte.is_present() || pdpte.is_huge() || !pdpte.is_user() {
        return None;
    }
    // SAFETY: Present table entry points to an allocated PD frame.
    let pde = unsafe { read_entry(pdpte.physical_address(), pd_index(vaddr)) };
    if !pde.is_present() || pde.is_huge() || !pde.is_user() {
        return None;
    }
    // SAFETY: Present table entry points to an allocated PT frame.
    let pte = unsafe { read_entry(pde.physical_address(), pt_index(vaddr)) };
    if !pte.is_present() || pte.is_huge() || !pte.is_user() {
        return None;
    }
    if require_writable && !pte.is_writable() {
        return None;
    }
    Some(pte)
}

fn allocate_table() -> Result<u64, PagingError> {
    let frame = memory::alloc_frame()?;
    Ok(frame)
}

fn release_frame(frame: u64) -> Result<(), PagingError> {
    memory::free_frame(frame)?;
    Ok(())
}

/// Map one 4 KiB page in a PML4 hierarchy, allocating non-leaf tables as needed.
fn map_page_in(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    permissions: PagePermissions,
    user_tree: bool,
) -> Result<(), PagingError> {
    if vaddr & (PAGE_SIZE - 1) != 0 || paddr & (PAGE_SIZE - 1) != 0 {
        return Err(PagingError::Unaligned);
    }
    let pml4_idx = pml4_index(vaddr);
    // SAFETY: `pml4_phys` is a live page-table frame.
    let mut pml4e = unsafe { read_entry(pml4_phys, pml4_idx) };
    if !pml4e.is_present() {
        let pdpt = allocate_table()?;
        pml4e = PageTableEntry::table(pdpt, user_tree);
        // SAFETY: Caller owns this page-table frame exclusively under the paging lock or early boot.
        unsafe { write_entry(pml4_phys, pml4_idx, pml4e) };
    }
    let pdpt = pml4e.physical_address();
    // SAFETY: Present table entry points to an allocated PDPT frame.
    let mut pdpte = unsafe { read_entry(pdpt, pdpt_index(vaddr)) };
    if !pdpte.is_present() {
        let pd = allocate_table()?;
        pdpte = PageTableEntry::table(pd, user_tree);
        // SAFETY: Caller owns this page-table frame exclusively under the paging lock or early boot.
        unsafe { write_entry(pdpt, pdpt_index(vaddr), pdpte) };
    }
    let pd = pdpte.physical_address();
    // SAFETY: Present table entry points to an allocated PD frame.
    let mut pde = unsafe { read_entry(pd, pd_index(vaddr)) };
    if !pde.is_present() {
        let pt = allocate_table()?;
        pde = PageTableEntry::table(pt, user_tree);
        // SAFETY: Caller owns this page-table frame exclusively under the paging lock or early boot.
        unsafe { write_entry(pd, pd_index(vaddr), pde) };
    } else if pde.is_huge() {
        return Err(PagingError::HugeUserMapping);
    }
    let pt = pde.physical_address();
    // SAFETY: Present non-huge PD entry points to an allocated PT frame.
    let existing = unsafe { read_entry(pt, pt_index(vaddr)) };
    if existing.is_present() {
        return Err(PagingError::AlreadyMapped);
    }
    let pte = PageTableEntry::leaf(paddr, permissions);
    // SAFETY: Caller owns this page-table frame exclusively under the paging lock or early boot.
    unsafe { write_entry(pt, pt_index(vaddr), pte) };
    Ok(())
}

fn map_kernel_range(
    pml4_phys: u64,
    start: u64,
    end: u64,
    permissions: PagePermissions,
) -> Result<(), PagingError> {
    if start > end || start & (PAGE_SIZE - 1) != 0 || end & (PAGE_SIZE - 1) != 0 {
        return Err(PagingError::InvalidLayout);
    }
    let mut addr = start;
    while addr < end {
        map_page_in(pml4_phys, addr, addr, permissions, false)?;
        addr += PAGE_SIZE;
    }
    Ok(())
}

fn build_direct_map(pml4_phys: u64) -> Result<(), PagingError> {
    let direct_base = memory::PHYS_MAP_BASE;
    let pml4_idx = pml4_index(direct_base);
    let pdpt = allocate_table()?;
    // SAFETY: Single-core setup owns this newly allocated PML4 frame exclusively.
    unsafe {
        write_entry(pml4_phys, pml4_idx, PageTableEntry::table(pdpt, false));
    }
    let pdpt_idx_base = pdpt_index(direct_base);
    if pdpt_idx_base + DIRECT_MAP_PDPT_ENTRIES > ENTRIES_PER_TABLE {
        return Err(PagingError::InvalidLayout);
    }
    for entry_index in 0..DIRECT_MAP_PDPT_ENTRIES {
        let pd = allocate_table()?;
        // SAFETY: Single-core setup owns `pdpt` exclusively.
        unsafe {
            write_entry(
                pdpt,
                pdpt_idx_base + entry_index,
                PageTableEntry::table(pd, false),
            );
        }
        for pd_entry_index in 0..ENTRIES_PER_TABLE {
            let phys =
                ((entry_index * ENTRIES_PER_TABLE + pd_entry_index) as u64) * HUGE_PAGE_BYTES;
            let lapic = phys <= LAPIC_PHYS_BASE && LAPIC_PHYS_BASE < phys + HUGE_PAGE_BYTES;
            let permissions = PagePermissions {
                writable: true,
                user: false,
                executable: false,
                uncached: lapic,
            };
            // SAFETY: Single-core setup owns `pd` exclusively.
            unsafe {
                write_entry(pd, pd_entry_index, PageTableEntry::huge(phys, permissions));
            }
        }
    }
    Ok(())
}

/// Build and return the kernel PML4 physical address with W^X kernel mappings and direct map.
pub(crate) fn build_kernel_space(layout: &KernelLayout) -> Result<u64, PagingError> {
    if layout.start == 0
        || layout.end <= layout.start
        || layout.start != layout.text_start
        || layout.text_end != layout.rodata_start
        || layout.rodata_end != layout.data_start
        || layout.data_end != layout.bss_start
        || layout.bss_end != layout.stack_guard_start
        || layout.stack_guard_end != layout.stack_bottom
        || layout.stack_bottom >= layout.stack_top
        || layout.stack_top != layout.end
    {
        return Err(PagingError::InvalidLayout);
    }
    let pml4 = allocate_table()?;
    map_kernel_range(
        pml4,
        layout.text_start,
        layout.text_end,
        PagePermissions::KERNEL_EXECUTE,
    )?;
    map_kernel_range(
        pml4,
        layout.rodata_start,
        layout.rodata_end,
        PagePermissions::KERNEL_READ,
    )?;
    map_kernel_range(
        pml4,
        layout.data_start,
        layout.bss_end,
        PagePermissions::KERNEL_DATA,
    )?;
    // `[stack_guard_start, stack_guard_end)` is intentionally left unmapped.
    map_kernel_range(
        pml4,
        layout.stack_bottom,
        layout.stack_top,
        PagePermissions::KERNEL_DATA,
    )?;
    build_direct_map(pml4)?;

    // Capture the shared kernel PD covering [0, 1 GiB) so process spaces can share it.
    // SAFETY: `pml4` is a live page-table frame with the kernel low mapping installed.
    let pml4e0 = unsafe { read_entry(pml4, 0) };
    // SAFETY: Entry 0 points to the allocated kernel PDPT frame.
    let pdpte0 = unsafe { read_entry(pml4e0.physical_address(), 0) };
    if !pdpte0.is_present() {
        return Err(PagingError::MissingTable);
    }
    let pd0 = pdpte0.physical_address();
    KERNEL_PD0.store(pd0, Ordering::Release);
    KERNEL_PML4.store(pml4, Ordering::Release);
    Ok(pml4)
}

/// Activate the kernel page tables and enable hardware memory protections.
pub(crate) fn install_kernel_space(pml4_phys: u64, smep: bool, smap: bool) {
    crate::arch::enable_nxe();
    write_cr3(pml4_phys);
    memory::activate_direct_map();
    crate::arch::enable_write_protect_and_user_protections(smep, smap);
}

/// Kernel PML4 physical address established during boot.
pub(crate) fn kernel_pml4() -> u64 {
    KERNEL_PML4.load(Ordering::Acquire)
}

/// Create an empty per-process lower-half address space sharing kernel mappings.
pub(crate) fn create_user_space() -> Result<u64, PagingError> {
    let _guard = PAGING_LOCK.lock();
    let pml4 = allocate_table()?;
    let pdpt0 = match allocate_table() {
        Ok(frame) => frame,
        Err(err) => {
            let _ = release_frame(pml4);
            return Err(err);
        }
    };
    let pd_user = match allocate_table() {
        Ok(frame) => frame,
        Err(err) => {
            let _ = release_frame(pdpt0);
            let _ = release_frame(pml4);
            return Err(err);
        }
    };
    let kernel = kernel_pml4();
    if kernel == 0 {
        let _ = release_frame(pd_user);
        let _ = release_frame(pdpt0);
        let _ = release_frame(pml4);
        return Err(PagingError::MissingTable);
    }
    // SAFETY: All three frames are freshly zeroed and owned exclusively by this builder.
    unsafe {
        write_entry(pml4, 0, PageTableEntry::table(pdpt0, true));
        write_entry(
            pdpt0,
            0,
            PageTableEntry::table(KERNEL_PD0.load(Ordering::Acquire), false),
        );
        write_entry(pdpt0, 1, PageTableEntry::table(pd_user, true));
        // Share the supervisor-only direct-map PDPT entry.
        let direct_entry = read_entry(kernel, pml4_index(memory::PHYS_MAP_BASE));
        write_entry(pml4, pml4_index(memory::PHYS_MAP_BASE), direct_entry);
    }
    Ok(pml4)
}

/// Map a user-accessible 4 KiB page into a process address space.
pub(crate) fn map_user_page(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    permissions: PagePermissions,
) -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    if vaddr >= 0x0000_8000_0000_0000 || !permissions.user {
        return Err(PagingError::NotUserAddress);
    }
    if pdpt_index(vaddr) == 0 {
        return Err(PagingError::ReservedKernelSlot);
    }
    map_page_in(pml4_phys, vaddr, paddr, permissions, true)
}

fn ignore_and_free(frame: u64, first_error: &mut Option<PagingError>) {
    if let Err(err) = release_frame(frame)
        && first_error.is_none()
    {
        *first_error = Some(err);
    }
}

/// Tear down a process address space, freeing all user pages and private page-table frames.
pub(crate) fn destroy_user_space(pml4_phys: u64) -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    let mut first_error = None;
    // SAFETY: `pml4_phys` is a live per-process PML4 frame.
    let pml4e0 = unsafe { read_entry(pml4_phys, 0) };
    if !pml4e0.is_present() {
        release_frame(pml4_phys)?;
        return Ok(());
    }
    let pdpt0 = pml4e0.physical_address();
    for pdpt_idx in 1..ENTRIES_PER_TABLE {
        // SAFETY: `pdpt0` is the process PDPT frame referenced by `pml4e0`.
        let pdpte = unsafe { read_entry(pdpt0, pdpt_idx) };
        if !pdpte.is_present() {
            continue;
        }
        if pdpte.is_huge() {
            if first_error.is_none() {
                first_error = Some(PagingError::HugeUserMapping);
            }
            continue;
        }
        let pd = pdpte.physical_address();
        for pd_idx in 0..ENTRIES_PER_TABLE {
            // SAFETY: Present PDPT entry points to an allocated PD frame.
            let pde = unsafe { read_entry(pd, pd_idx) };
            if !pde.is_present() {
                continue;
            }
            if pde.is_huge() {
                if first_error.is_none() {
                    first_error = Some(PagingError::HugeUserMapping);
                }
                continue;
            }
            let pt = pde.physical_address();
            for pt_idx in 0..ENTRIES_PER_TABLE {
                // SAFETY: Present PD entry points to an allocated PT frame.
                let pte = unsafe { read_entry(pt, pt_idx) };
                if pte.is_present() {
                    ignore_and_free(pte.physical_address(), &mut first_error);
                }
            }
            ignore_and_free(pt, &mut first_error);
        }
        ignore_and_free(pd, &mut first_error);
    }
    ignore_and_free(pdpt0, &mut first_error);
    ignore_and_free(pml4_phys, &mut first_error);
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Load a PML4 physical address into CR3.
pub(crate) fn write_cr3(pml4_phys: u64) {
    // SAFETY: `pml4_phys` is a live PML4 frame with the kernel identity and direct mappings;
    // single-core context switch with interrupts disabled.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
    }
}

/// Map a low-memory identity page needed only during AP bootstrap transition.
pub(crate) fn map_low_trampoline_page(
    vaddr: u64,
    paddr: u64,
    permissions: PagePermissions,
) -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    map_page_in(kernel, vaddr, paddr, permissions, false)
}

fn low_trampoline_leaf(vaddr: u64) -> Result<(*mut u64, u64), PagingError> {
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: `kernel` is the live kernel PML4 and paging lock is held by the caller.
    let pml4e = unsafe { read_entry(kernel, 0) };
    if !pml4e.is_present() || pml4e.is_huge() {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: present intermediate entry references the allocated kernel PDPT.
    let pdpte = unsafe { read_entry(pml4e.physical_address(), 0) };
    if !pdpte.is_present() || pdpte.is_huge() {
        return Err(PagingError::MissingTable);
    }
    let pd = pdpte.physical_address();
    // SAFETY: present intermediate entry references the shared kernel PD.
    let pde = unsafe { read_entry(pd, pd_index(vaddr)) };
    if !pde.is_present() || pde.is_huge() {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: present non-huge PD entry references the low trampoline PT.
    let ptr = unsafe { entry_ptr(pde.physical_address(), pt_index(vaddr)) };
    Ok((ptr, pd))
}

/// Clear one low-memory trampoline identity leaf while keeping its table alive.
pub(crate) fn clear_low_trampoline_leaf(vaddr: u64) -> Result<bool, PagingError> {
    let _guard = PAGING_LOCK.lock();
    let (leaf, _pd) = low_trampoline_leaf(vaddr)?;
    // SAFETY: paging lock serializes the low trampoline leaf update.
    let old = unsafe { core::ptr::read_volatile(leaf) };
    // SAFETY: same paging lock excludes concurrent walkers.
    unsafe {
        core::ptr::write_volatile(leaf, 0);
    }
    Ok(old & 1 != 0)
}

/// Clear the low trampoline PD entry and release its now-empty PT frame.
pub(crate) fn release_low_trampoline_table() -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: paging lock held; kernel PML4 entries reference the kernel PDPT/PD.
    let pml4e = unsafe { read_entry(kernel, 0) };
    // SAFETY: present kernel entry references the kernel PDPT frame.
    let pdpte = unsafe { read_entry(pml4e.physical_address(), 0) };
    let pd = pdpte.physical_address();
    // SAFETY: present PD entry references the low trampoline PT frame.
    let pde = unsafe { read_entry(pd, 0) };
    if !pde.is_present() || pde.is_huge() {
        return Ok(());
    }
    let pt = pde.physical_address();
    for pt_idx in 0..ENTRIES_PER_TABLE {
        // SAFETY: PT frame belongs to the low trampoline mapping under paging lock.
        let pte = unsafe { read_entry(pt, pt_idx) };
        if pte.is_present() {
            return Err(PagingError::AlreadyMapped);
        }
    }
    // SAFETY: clear the PD entry before freeing the PT frame.
    unsafe {
        write_entry(pd, 0, PageTableEntry(0));
    }
    release_frame(pt)?;
    Ok(())
}

/// Invalidate a single TLB entry on the current CPU.
pub(crate) fn invlpg(vaddr: u64) {
    // SAFETY: INVLPG is a privileged serializing TLB invalidation for the given linear
    // address on the current CPU and has no memory side effects outside the TLB.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
}

fn probe_leaf_ptr(pml4_phys: u64, vaddr: u64) -> Result<*mut u64, PagingError> {
    if (0xFFFF_0000_0000_0000..0xFFFF_8000_0000_0000).contains(&vaddr) {
        return Err(PagingError::NotUserAddress);
    }
    // SAFETY: `pml4_phys` is the live kernel PML4 frame.
    let pml4e = unsafe { read_entry(pml4_phys, pml4_index(vaddr)) };
    if !pml4e.is_present() || pml4e.is_huge() {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: Present intermediate entry references an allocated PDPT frame.
    let pdpte = unsafe { read_entry(pml4e.physical_address(), pdpt_index(vaddr)) };
    if !pdpte.is_present() || pdpte.is_huge() {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: Present intermediate entry references an allocated PD frame.
    let pde = unsafe { read_entry(pdpte.physical_address(), pd_index(vaddr)) };
    if !pde.is_present() || pde.is_huge() {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: Present non-huge PD entry references an allocated PT frame.
    Ok(unsafe { entry_ptr(pde.physical_address(), pt_index(vaddr)) })
}

/// Map a single supervisor kernel probe page in the shared kernel address space.
pub(crate) fn map_kernel_probe(
    vaddr: u64,
    paddr: u64,
    permissions: PagePermissions,
) -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    map_page_in(kernel, vaddr, paddr, permissions, false)
}

/// Replace the leaf PTE of an existing supervisor kernel probe mapping.
pub(crate) fn remap_kernel_probe(
    vaddr: u64,
    paddr: u64,
    permissions: PagePermissions,
) -> Result<(), PagingError> {
    if vaddr & (PAGE_SIZE - 1) != 0 || paddr & (PAGE_SIZE - 1) != 0 {
        return Err(PagingError::Unaligned);
    }
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    let leaf = probe_leaf_ptr(kernel, vaddr)?;
    // SAFETY: `leaf` points into the kernel probe PT frame; paging lock serializes writers.
    unsafe {
        core::ptr::write_volatile(leaf, PageTableEntry::leaf(paddr, permissions).raw());
    }
    Ok(())
}

/// Clear the leaf PTE of an existing supervisor kernel probe mapping.
pub(crate) fn clear_kernel_probe_leaf(vaddr: u64) -> Result<bool, PagingError> {
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    let leaf = probe_leaf_ptr(kernel, vaddr)?;
    // SAFETY: `leaf` points into the kernel probe PT frame; paging lock serializes writers.
    let old = unsafe { core::ptr::read_volatile(leaf) };
    // SAFETY: same exclusive paging lock protects the leaf write.
    unsafe {
        core::ptr::write_volatile(leaf, 0);
    }
    Ok(old & 1 != 0)
}

/// Tear down the private page-table hierarchy created for one kernel probe page.
pub(crate) fn destroy_kernel_probe_tables(vaddr: u64) -> Result<(), PagingError> {
    let _guard = PAGING_LOCK.lock();
    let kernel = kernel_pml4();
    if kernel == 0 {
        return Err(PagingError::MissingTable);
    }
    // SAFETY: `kernel` is the live kernel PML4.
    let pml4e = unsafe { read_entry(kernel, pml4_index(vaddr)) };
    if !pml4e.is_present() || pml4e.is_huge() {
        return Ok(());
    }
    let pdpt = pml4e.physical_address();
    // SAFETY: Present entry references an allocated PDPT frame.
    let pdpte = unsafe { read_entry(pdpt, pdpt_index(vaddr)) };
    if !pdpte.is_present() || pdpte.is_huge() {
        return Err(PagingError::MissingTable);
    }
    let pd = pdpte.physical_address();
    // SAFETY: Present entry references an allocated PD frame.
    let pde = unsafe { read_entry(pd, pd_index(vaddr)) };
    if !pde.is_present() || pde.is_huge() {
        return Err(PagingError::MissingTable);
    }
    let pt = pde.physical_address();
    // SAFETY: Present entry references an allocated PT frame.
    let leaf = unsafe { read_entry(pt, pt_index(vaddr)) };
    if leaf.is_present() {
        return Err(PagingError::AlreadyMapped);
    }
    // SAFETY: Kernel probe hierarchy contains only this single leaf; paging lock excludes
    // concurrent walkers and the TLB shootdown completed before teardown.
    unsafe {
        write_entry(kernel, pml4_index(vaddr), PageTableEntry(0));
    }
    release_frame(pt)?;
    release_frame(pd)?;
    release_frame(pdpt)?;
    Ok(())
}

/// Run paging positive, permission, isolation, and reclamation checks.
pub(crate) fn selftest(layout: &KernelLayout) -> Result<(), SelftestError> {
    let kernel = kernel_pml4();
    let text = lookup_mapping(kernel, layout.text_start).ok_or(SelftestError::TextPermissions)?;
    if text.is_nx() || text.is_writable() || text.is_user() {
        return Err(SelftestError::TextPermissions);
    }
    let rodata =
        lookup_mapping(kernel, layout.rodata_start).ok_or(SelftestError::RodataPermissions)?;
    if !rodata.is_nx() || rodata.is_writable() || rodata.is_user() {
        return Err(SelftestError::RodataPermissions);
    }
    let data = lookup_mapping(kernel, layout.data_start).ok_or(SelftestError::DataPermissions)?;
    if !data.is_nx() || !data.is_writable() || data.is_user() {
        return Err(SelftestError::DataPermissions);
    }
    if lookup_mapping(kernel, layout.stack_guard_start).is_some() {
        return Err(SelftestError::GuardMapped);
    }
    let direct =
        lookup_mapping(kernel, memory::PHYS_MAP_BASE).ok_or(SelftestError::DirectMapMissing)?;
    if !direct.is_present() || !direct.is_huge() || !direct.is_nx() || direct.is_user() {
        return Err(SelftestError::DirectMapAttributes);
    }
    let lapic = lookup_mapping(kernel, memory::PHYS_MAP_BASE + LAPIC_PHYS_BASE)
        .ok_or(SelftestError::DirectMapMissing)?;
    if !lapic.is_uncached() || !lapic.is_writable() {
        return Err(SelftestError::DirectMapAttributes);
    }

    let baseline = memory::stats().allocated;
    let space = create_user_space()?;
    let frame = memory::alloc_frame()?;
    map_user_page(
        space,
        crate::process::USER_CODE_BASE,
        frame,
        PagePermissions::USER_EXECUTE,
    )?;
    let user_entry = lookup_user_leaf(space, crate::process::USER_CODE_BASE, false)
        .ok_or(SelftestError::UserMappingLookup)?;
    if user_entry.is_writable() || user_entry.is_nx() || !user_entry.is_user() {
        return Err(SelftestError::UserMappingLookup);
    }
    if lookup_user_leaf(space, crate::process::USER_DATA_BASE, false).is_some() {
        return Err(SelftestError::UserMappingLookup);
    }
    // Kernel identity mapping must remain supervisor-only inside a user PML4.
    let kernel_from_user = lookup_user_leaf(space, layout.text_start, false);
    if kernel_from_user.is_some() {
        return Err(SelftestError::UserIsolation);
    }
    destroy_user_space(space)?;
    if memory::stats().allocated != baseline {
        return Err(SelftestError::TeardownAccounting);
    }
    Ok(())
}
