//! Shared user-address-space layout, syscall numbers, and child status encoding.

use auxos_kernel_memory::PAGE_SIZE;

/// Fixed per-process user code virtual base (first page of the 1 GiB..2 GiB PDPT slot).
pub(crate) const USER_CODE_BASE: u64 = 0x4000_0000;
/// Fixed per-process user writable data page.
pub(crate) const USER_DATA_BASE: u64 = 0x4000_1000;
/// User stack base; the guard page just below remains unmapped.
pub(crate) const USER_STACK_BASE: u64 = 0x7FFF_0000;
/// Number of mapped user stack pages (16 KiB).
pub(crate) const USER_STACK_PAGES: u64 = 4;
/// Top (initial RSP) of the mapped user stack.
pub(crate) const USER_STACK_TOP: u64 = USER_STACK_BASE + USER_STACK_PAGES * PAGE_SIZE;

/// Syscall number: log a bounded UTF-8 message from user memory.
pub(crate) const SYS_LOG: u64 = 1;
/// Syscall number: spawn an attenuated child process of the requested kind.
pub(crate) const SYS_SPAWN: u64 = 2;
/// Syscall number: wait for and reap a child, writing its status.
pub(crate) const SYS_WAIT: u64 = 3;
/// Syscall number: terminate the calling process with an exit code.
pub(crate) const SYS_EXIT: u64 = 4;
/// Syscall number: return monotonic timer tick count.
pub(crate) const SYS_CLOCK: u64 = 5;
/// Syscall number: return monotonic nanoseconds derived from the kernel timer.
pub(crate) const SYS_CLOCK_NS: u64 = 6;
/// Syscall number: map zeroed anonymous writable user pages for the PORT heap.
pub(crate) const SYS_MAP_ANON: u64 = 7;

/// Largest UTF-8 message accepted from a Ring-3 `SYS_LOG` call.
pub(crate) const MAX_USER_MESSAGE: usize = 240;

/// Child status recorded when a process is terminated for a Ring-3 fault.
pub(crate) const STATUS_FAULT: u64 = 0x8000_0001;

/// Child process image selection passed to `SYS_SPAWN`.
pub(crate) const WORKER_FAULT_KIND: u64 = 1;
/// Child process image selection passed to `SYS_SPAWN`.
pub(crate) const WORKER_OK_KIND: u64 = 2;
/// Dedicated process image kind for the unprivileged native PORT runtime.
pub(crate) const PORT_KIND: u64 = 3;
/// Dedicated process image kind for the unprivileged native SURFACE inspector.
pub(crate) const SURFACE_KIND: u64 = 4;
/// Dedicated process image kind for the unrelated SURFACE peer process.
pub(crate) const SURFACE_PEER_KIND: u64 = 5;
/// Dedicated process image kind for SMP multicore scheduling/exit workers.
pub(crate) const SMP_WORKER_KIND: u64 = 6;

/// Syscall errors encoded as negative return values (two's complement in `u64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysError {
    NotPermitted,
    InvalidArgument,
    NotFound,
    BadPointer,
    OutOfMemory,
    LimitReached,
    WouldBlock,
}

impl SysError {
    /// Encode as a negative syscall return value.
    pub(crate) const fn code(self) -> u64 {
        let value: i64 = match self {
            Self::NotPermitted => -1,
            Self::InvalidArgument => -2,
            Self::NotFound => -3,
            Self::BadPointer => -4,
            Self::OutOfMemory => -5,
            Self::LimitReached => -6,
            Self::WouldBlock => -7,
        };
        value as u64
    }
}
