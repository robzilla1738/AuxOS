//! AuxOS Release 1 native driver supervision protocol (`IO`) — simulated development fixture.
//!
//! This crate implements the safe, deterministic software portion of the `drivers/native`
//! task: a bounded supervisor with generation-tagged handles, monotonic deadlines, resource
//! reclamation, bounded failure/restart policy and quarantine, plus deterministic simulated
//! device fixtures for NVMe block requests, USB input attach/detach/unplug, wired networking
//! link/queues, display scanout/fences and orderly power-off.
//!
//! **Physical device qualification is blocked.** No physical NVMe controller, USB host
//! controller/input peripheral, wired NIC, display controller/scanout engine or ACPI/firmware
//! power-off path is available in this workspace. Every backend is a clearly labeled software
//! simulation ([`NativeSupervisor`]). Passing the simulated drill proves supervisor and
//! protocol invariants only; it never establishes physical bring-up, real DMA/IOMMU isolation,
//! real interrupt handling, real unplug timing, real scanout fencing or real hardware
//! qualification. Reports and tests always carry `physical_devices=blocked`.
//!
//! No external crates, no allocation, no unsafe code and no production `unwrap`/`expect`/`panic`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod display;
mod error;
mod net;
mod nvme;
mod power;
mod supervisor;
mod types;
mod usb;

pub use display::{
    DISPLAY_BYTES_PER_PIXEL, DISPLAY_DEFAULT_SCANOUT_LATENCY_TICKS, DISPLAY_FENCE_HISTORY,
    DISPLAY_FRAME_BYTES, DISPLAY_HEIGHT, DISPLAY_MAX_BUFFERS, DISPLAY_MAX_PENDING_SCANOUTS,
    DISPLAY_WIDTH, DisplayBufferId, DisplayFenceId, DisplayFenceStatus, DisplayStatus,
};
pub use error::IoError;
pub use net::{
    NET_DEFAULT_TX_LATENCY_TICKS, NET_MAX_FRAME_BYTES, NET_RX_DEPTH, NET_TX_DEPTH, NetLinkReport,
    NetStatus, NetTxId, WIRED_NET_MAC, WIRED_NET_MTU,
};
pub use nvme::{
    NVME_BACKING_SECTORS, NVME_DEFAULT_LATENCY_TICKS, NVME_MAX_TRANSFER_BYTES,
    NVME_MAX_TRANSFER_SECTORS, NVME_QUEUE_DEPTH, NvmePoll, NvmeRequestId, NvmeStatus, SECTOR_SIZE,
};
pub use supervisor::NativeSupervisor;
pub use types::{
    DriverHandle, DriverKind, DriverRestartReport, DriverState, DriverStatus, FaultOutcome,
    PowerOffReport, PowerState, PowerStatus, QuarantineReason, ReclaimReport, ResourceUsage,
    RestartPolicy, SupervisorStats, TickReport,
};
pub use usb::{
    MAX_USB_DEVICES, MAX_USB_INPUT_EVENTS, UsbDetachReport, UsbDeviceId, UsbDeviceInfo,
    UsbDeviceKind, UsbInputEvent, UsbInputEventKind, UsbStatus,
};

/// Roadmap task implemented by this crate.
pub const TASK_ID: &str = "IO";
/// Qualification label rendered for every simulated result.
pub const QUALIFICATION_STATUS: &str = "simulated_fixture";
/// Physical qualification label: this crate has no physical device qualification path.
pub const PHYSICAL_QUALIFICATION_STATUS: &str = "blocked";
/// Stable reason recorded alongside the blocked physical qualification status.
pub const PHYSICAL_BLOCKER_REASON: &str = "no_physical_devices_qualified";
/// Fixed number of supervised driver domains: NVMe, USB input, wired net, display, power.
pub const MAX_DRIVERS: usize = 5;
/// Maximum configured automatic restart budget per rolling window.
pub const MAX_RESTART_BUDGET: u8 = 8;

/// Deterministic FNV-1a 64-bit digest used for simulated frame/fence verification.
pub fn digest_bytes(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
