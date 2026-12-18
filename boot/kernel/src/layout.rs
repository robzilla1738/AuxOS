//! Linker-exported kernel section boundaries shared by boot reporting and paging setup.

// SAFETY: Linker-exported section boundary symbols from `boot/kernel/linker.ld`. They are
// defined with page-aligned addresses within the kernel image and never written here.
unsafe extern "C" {
    static __kernel_start: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __data_end: u8;
    static __bss_start: u8;
    static __bss_end: u8;
    static __stack_guard_start: u8;
    static __stack_guard_end: u8;
    static __stack_bottom: u8;
    static __stack_top: u8;
    static __kernel_end: u8;
}

/// Page-aligned physical/virtual bounds of the statically linked kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelLayout {
    pub(crate) start: u64,
    pub(crate) text_start: u64,
    pub(crate) text_end: u64,
    pub(crate) rodata_start: u64,
    pub(crate) rodata_end: u64,
    pub(crate) data_start: u64,
    pub(crate) data_end: u64,
    pub(crate) bss_start: u64,
    pub(crate) bss_end: u64,
    pub(crate) stack_guard_start: u64,
    pub(crate) stack_guard_end: u64,
    pub(crate) stack_bottom: u64,
    pub(crate) stack_top: u64,
    pub(crate) end: u64,
}

/// Read the current addresses of the linker-defined kernel boundaries.
pub(crate) fn kernel_layout() -> KernelLayout {
    KernelLayout {
        start: &raw const __kernel_start as u64,
        text_start: &raw const __text_start as u64,
        text_end: &raw const __text_end as u64,
        rodata_start: &raw const __rodata_start as u64,
        rodata_end: &raw const __rodata_end as u64,
        data_start: &raw const __data_start as u64,
        data_end: &raw const __data_end as u64,
        bss_start: &raw const __bss_start as u64,
        bss_end: &raw const __bss_end as u64,
        stack_guard_start: &raw const __stack_guard_start as u64,
        stack_guard_end: &raw const __stack_guard_end as u64,
        stack_bottom: &raw const __stack_bottom as u64,
        stack_top: &raw const __stack_top as u64,
        end: &raw const __kernel_end as u64,
    }
}
