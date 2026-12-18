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
/// Syscall number: scale and present a userspace BGRA8 frame to the VM preview framebuffer.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_PRESENT: u64 = 8;
/// Syscall number: poll one translated PS/2 keyboard key for the VM preview.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_KEY_READ: u64 = 9;
/// Syscall number: idle until the VM preview timer advances by the requested milliseconds.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_SLEEP_MS: u64 = 10;
/// Syscall number: report attached VM block device sector count.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_BLK_INFO: u64 = 11;
/// Syscall number: read one 512-byte sector into validated user memory.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_BLK_READ: u64 = 12;
/// Syscall number: write one 512-byte sector from validated user memory.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_BLK_WRITE: u64 = 13;
/// Syscall number: poll one packed PS/2 mouse event.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_MOUSE_READ: u64 = 14;
/// Syscall number: fill a user buffer with kernel entropy (1..=256 bytes).
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_RANDOM: u64 = 15;
/// Syscall number: return packed virtio-net status.
///
/// Encoding (success, never a negative error code):
/// - bits 0..8: flags, bit 0 = device present, bit 1 = link up;
/// - bits 8..56: 6-byte MAC address, byte `i` at bits `8 + 8*i`.
///
/// An absent device returns 0; a missing `CapKind::Net` grant returns `NotPermitted`.
#[cfg(feature = "vm-preview")]
pub(crate) const SYS_NET_INFO: u64 = 16;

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
/// Dedicated process image kind for the interactive VM desktop preview.
#[cfg(feature = "vm-preview")]
pub(crate) const VM_PREVIEW_KIND: u64 = 7;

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
