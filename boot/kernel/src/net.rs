//! Polled legacy virtio-net PCI driver for the freestanding AuxOS x86-64 kernel.
//!
//! The driver discovers a legacy (`0x1000`) or transitional (`0x1041` with a
//! legacy I/O BAR0) virtio network device through PCI configuration mechanism #1
//! (`0xCF8`/`0xCFC`), requires an I/O-space BAR0, resets the device, negotiates
//! only the optional `VIRTIO_NET_F_MAC` and `VIRTIO_NET_F_STATUS` features, and
//! brings up queue 0 (receive) and queue 1 (transmit) in static, page-aligned DMA
//! pools inside the 4 GiB direct-map window. Requests are polled without
//! interrupts and serialized by a kernel `SpinLock`.
//!
//! Feature negotiation is deliberately minimal: only `VIRTIO_NET_F_MAC` and
//! `VIRTIO_NET_F_STATUS` are accepted when offered. `VIRTIO_F_VERSION_1` is never
//! negotiated (it is not representable in the legacy 32-bit guest-feature
//! register), so the virtio-net header is always the 10-byte legacy header.
//! Checksum offload, segmentation offload, mergeable RX buffers, multiqueue,
//! control virtqueue, and modern MMIO-only (`0x1041` without an I/O BAR)
//! transports are unsupported and rejected.
//!
//! Limitations and assumptions:
//! - DMA pools live in the kernel image, which is identity-mapped below 4 GiB, so
//!   each pool's virtual address is also its 32-bit DMA physical address. The
//!   address and length of every DMA region are checked at initialization and use
//!   time. x86 DMA is cache-coherent, so no cache maintenance is required.
//! - The driver is single-core and protected by a kernel spinlock. Callers must
//!   provide the kernel's usual Ring 0 execution context and must not otherwise
//!   access the device's PCI config space or BAR0 concurrently.
//! - Only one TX frame is outstanding at a time. `send_frame` waits for TX used
//!   completion with a bounded spin count. A timeout or malformed completion
//!   faults the device, resets the legacy BAR, and requires `init` to recover.
//! - RX uses at most 32 descriptors from a static 64 KiB buffer pool. A received
//!   frame larger than the caller's output slice is dropped and its descriptor is
//!   reposted. Malformed used-ring entries fault the device rather than looping
//!   or indexing outside the queue.
//! - No interrupt handler or MSI-X is programmed. MSI-X is disabled during probe
//!   and the legacy ISR status byte is read to acknowledge/clear pending INTx
//!   state while polling.

use core::arch::asm;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use crate::sync::SpinLock;

// PCI configuration mechanism #1.
const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;
const PCI_CONFIG_ENABLE: u32 = 0x8000_0000;
const PCI_VENDOR_ID: u16 = 0x1AF4;
const PCI_DEVICE_VIRTIO_NET_LEGACY: u16 = 0x1000;
const PCI_DEVICE_VIRTIO_NET_TRANSITIONAL: u16 = 0x1041;
const PCI_COMMAND_OFFSET: u8 = 0x04;
const PCI_STATUS_OFFSET: u8 = 0x06;
const PCI_HEADER_TYPE_OFFSET: u8 = 0x0E;
const PCI_BAR0_OFFSET: u8 = 0x10;
const PCI_CAPABILITIES_POINTER_OFFSET: u8 = 0x34;
const PCI_COMMAND_IO: u16 = 1 << 0;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_STATUS_CAPABILITIES: u16 = 1 << 4;
const PCI_CAP_ID_MSIX: u8 = 0x11;
const PCI_MSIX_CONTROL_ENABLE: u16 = 1 << 15;
const PCI_NO_VENDOR: u16 = 0xFFFF;

// Legacy virtio-pci BAR0 I/O register offsets.
const VIRTIO_PCI_HOST_FEATURES: u16 = 0x00;
const VIRTIO_PCI_GUEST_FEATURES: u16 = 0x04;
const VIRTIO_PCI_QUEUE_ADDRESS: u16 = 0x08;
const VIRTIO_PCI_QUEUE_SIZE: u16 = 0x0C;
const VIRTIO_PCI_QUEUE_SELECT: u16 = 0x0E;
const VIRTIO_PCI_QUEUE_NOTIFY: u16 = 0x10;
const VIRTIO_PCI_DEVICE_STATUS: u16 = 0x12;
const VIRTIO_PCI_ISR_STATUS: u16 = 0x13;
const VIRTIO_PCI_DEVICE_CONFIG: u16 = 0x14;
const VIRTIO_PCI_LEGACY_IO_SPAN: u16 = 0x1C;
const VIRTIO_NET_CONFIG_STATUS_OFFSET: u16 = 6;

// Legacy device status bits.
const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FAILED: u8 = 128;

// Virtio-net feature bits negotiated with the legacy 32-bit feature register.
const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
const VIRTIO_NET_S_LINK_UP: u16 = 1 << 0;
const GUEST_FEATURE_MASK: u32 = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
const FALLBACK_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

// Virtqueue layout and static DMA pool sizing.
const RX_QUEUE_INDEX: u16 = 0;
const TX_QUEUE_INDEX: u16 = 1;
const MAX_QUEUE_SIZE: usize = 256;
const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: usize = 1usize << PAGE_SHIFT;
const PAGE_ALIGN_MASK: u32 = (PAGE_SIZE as u32) - 1;
const QUEUE_MEM_SIZE: usize = 3 * PAGE_SIZE;
const RX_FRAME_CAPACITY: usize = 2048;
const RX_BUFFER_COUNT: usize = 32;
const RX_POOL_SIZE: usize = RX_BUFFER_COUNT * RX_BUFFER_SIZE;
const MAX_TX_FRAME_LEN: usize = 1518;
const TX_BUFFER_SIZE: usize = VIRTIO_NET_HDR_LEN + MAX_TX_FRAME_LEN;
const TX_DESCRIPTOR_INDEX: u16 = 0;
const VRING_DESC_F_WRITE: u16 = 2;
const RESET_SPINS: u32 = 1_000_000;
const TX_COMPLETION_SPINS: u32 = 10_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct VringDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VringUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl VirtioNetHdr {
    const ZERO: Self = Self {
        flags: 0,
        gso_type: 0,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
    };
}

const VIRTIO_NET_HDR_LEN: usize = size_of::<VirtioNetHdr>();
const RX_BUFFER_SIZE: usize = VIRTIO_NET_HDR_LEN + RX_FRAME_CAPACITY;

const _: () = assert!(size_of::<VringDesc>() == 16);
const _: () = assert!(size_of::<VringUsedElem>() == 8);
const _: () = assert!(VIRTIO_NET_HDR_LEN == 10);
const _: () = assert!(RX_BUFFER_COUNT <= MAX_QUEUE_SIZE);
const _: () = assert!(TX_BUFFER_SIZE >= VIRTIO_NET_HDR_LEN + MAX_TX_FRAME_LEN);
const _: () = assert!(QUEUE_MEM_SIZE == 3 * PAGE_SIZE);

#[derive(Clone, Copy)]
struct QueueGeometry {
    qsize: usize,
    avail_off: usize,
    used_off: usize,
}

#[repr(C, align(4096))]
struct DmaPool<const N: usize>([u8; N]);

#[repr(C, align(4096))]
struct Device {
    rx_queue_mem: DmaPool<QUEUE_MEM_SIZE>,
    tx_queue_mem: DmaPool<QUEUE_MEM_SIZE>,
    rx_pool: DmaPool<RX_POOL_SIZE>,
    tx_buffer: DmaPool<TX_BUFFER_SIZE>,
    io_base: u16,
    rx_qsize: u16,
    tx_qsize: u16,
    rx_used_seen: u16,
    tx_used_seen: u16,
    mac: [u8; 6],
    initialized: bool,
    faulted: bool,
    has_status: bool,
    tx_pending: bool,
}

impl Device {
    const fn new() -> Self {
        Self {
            rx_queue_mem: DmaPool([0; QUEUE_MEM_SIZE]),
            tx_queue_mem: DmaPool([0; QUEUE_MEM_SIZE]),
            rx_pool: DmaPool([0; RX_POOL_SIZE]),
            tx_buffer: DmaPool([0; TX_BUFFER_SIZE]),
            io_base: 0,
            rx_qsize: 0,
            tx_qsize: 0,
            rx_used_seen: 0,
            tx_used_seen: 0,
            mac: [0; 6],
            initialized: false,
            faulted: false,
            has_status: false,
            tx_pending: false,
        }
    }

    fn clear_runtime_state(&mut self) {
        self.io_base = 0;
        self.rx_qsize = 0;
        self.tx_qsize = 0;
        self.rx_used_seen = 0;
        self.tx_used_seen = 0;
        self.mac = [0; 6];
        self.initialized = false;
        self.faulted = false;
        self.has_status = false;
        self.tx_pending = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetInfo {
    pub(crate) mac: [u8; 6],
    pub(crate) link_up: bool,
}

#[derive(Clone, Copy)]
struct PciDevice {
    bus: u8,
    slot: u8,
    function: u8,
    io_base: u16,
}

static DEVICE: SpinLock<Device> = SpinLock::new(Device::new());

/// Marker prefix for the VM preview serial record, matching
/// `AUXOS_VM_STORAGE` and the other `AUXOS_VM_*` boot records.
pub(crate) const STATUS_MARKER: &str = "AUXOS_VM_NET";

// Ring-0 port I/O helpers. All callers use only fixed PCI configuration ports
// or validated legacy virtio BAR0 offsets while holding the device lock.

fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Ring-0 port read from a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn outb(port: u16, value: u8) {
    // SAFETY: Ring-0 port write to a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: Ring-0 port read from a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn outw(port: u16, value: u16) {
    // SAFETY: Ring-0 port write to a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: Ring-0 port read from a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn outl(port: u16, value: u32) {
    // SAFETY: Ring-0 port write to a fixed PCI config port or a validated legacy
    // virtio BAR0 offset; callers serialize device access under the DEVICE lock.
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn reg(io_base: u16, offset: u16) -> u16 {
    io_base.wrapping_add(offset)
}

fn read8(io_base: u16, offset: u16) -> u8 {
    inb(reg(io_base, offset))
}

fn read16(io_base: u16, offset: u16) -> u16 {
    inw(reg(io_base, offset))
}

fn read32(io_base: u16, offset: u16) -> u32 {
    inl(reg(io_base, offset))
}

fn write8(io_base: u16, offset: u16, value: u8) {
    outb(reg(io_base, offset), value);
}

fn write16(io_base: u16, offset: u16, value: u16) {
    outw(reg(io_base, offset), value);
}

fn write32(io_base: u16, offset: u16, value: u32) {
    outl(reg(io_base, offset), value);
}

fn pci_config_address(bus: u8, slot: u8, function: u8, offset: u8) -> u32 {
    PCI_CONFIG_ENABLE
        | (u32::from(bus) << 16)
        | (u32::from(slot) << 11)
        | (u32::from(function) << 8)
        | (u32::from(offset) & 0xFC)
}

fn pci_read32(bus: u8, slot: u8, function: u8, offset: u8) -> u32 {
    outl(
        PCI_CONFIG_ADDRESS,
        pci_config_address(bus, slot, function, offset),
    );
    inl(PCI_CONFIG_DATA)
}

fn pci_read16(bus: u8, slot: u8, function: u8, offset: u8) -> u16 {
    let aligned = offset & !0x03;
    let shift = u32::from(offset & 0x02) * 8;
    ((pci_read32(bus, slot, function, aligned) >> shift) & 0xFFFF) as u16
}

fn pci_read8(bus: u8, slot: u8, function: u8, offset: u8) -> u8 {
    let aligned = offset & !0x03;
    let shift = u32::from(offset & 0x03) * 8;
    ((pci_read32(bus, slot, function, aligned) >> shift) & 0xFF) as u8
}

fn pci_write16(bus: u8, slot: u8, function: u8, offset: u8, value: u16) {
    let aligned = offset & !0x03;
    outl(
        PCI_CONFIG_ADDRESS,
        pci_config_address(bus, slot, function, aligned),
    );
    // Write only the addressed 16-bit lane so adjacent status (W1C) bits stay untouched.
    outw(PCI_CONFIG_DATA + u16::from(offset & 0x02), value);
}

fn disable_msix(bus: u8, slot: u8, function: u8) {
    let status = pci_read16(bus, slot, function, PCI_STATUS_OFFSET);
    if status & PCI_STATUS_CAPABILITIES == 0 {
        return;
    }
    let mut pointer = pci_read8(bus, slot, function, PCI_CAPABILITIES_POINTER_OFFSET) & !0x03;
    let mut hops = 0u8;
    while pointer != 0 && pointer != 0xFF && hops < 48 {
        let id = pci_read8(bus, slot, function, pointer);
        let next = pci_read8(bus, slot, function, pointer.wrapping_add(1)) & !0x03;
        if id == PCI_CAP_ID_MSIX {
            let control = pci_read16(bus, slot, function, pointer.wrapping_add(2));
            if control & PCI_MSIX_CONTROL_ENABLE != 0 {
                pci_write16(
                    bus,
                    slot,
                    function,
                    pointer.wrapping_add(2),
                    control & !PCI_MSIX_CONTROL_ENABLE,
                );
            }
            return;
        }
        pointer = next;
        hops = hops.saturating_add(1);
    }
}

fn enable_pci_device(bus: u8, slot: u8, function: u8) {
    let command = pci_read16(bus, slot, function, PCI_COMMAND_OFFSET);
    let desired = command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER;
    if desired != command {
        pci_write16(bus, slot, function, PCI_COMMAND_OFFSET, desired);
    }
}

fn decode_io_bar(bar0: u32) -> Result<u16, &'static str> {
    if bar0 & 1 == 0 {
        return Err("virtio_net_no_io_bar");
    }
    if bar0 & 0xFFFF_0000 != 0 {
        return Err("virtio_net_bad_io_bar");
    }
    let base = (bar0 & 0xFFFF_FFFC) as u16;
    if base == 0 {
        return Err("virtio_net_bad_io_bar");
    }
    let Some(io_end) = u32::from(base).checked_add(u32::from(VIRTIO_PCI_LEGACY_IO_SPAN)) else {
        return Err("virtio_net_bad_io_bar");
    };
    if io_end > 0x1_0000 {
        return Err("virtio_net_bad_io_bar");
    }
    Ok(base)
}

fn find_virtio_net() -> Result<PciDevice, &'static str> {
    let mut saw_modern_mmio = false;
    for bus in 0..=u8::MAX {
        for slot in 0..32u8 {
            let vendor0 = pci_read16(bus, slot, 0, 0x00);
            if vendor0 == PCI_NO_VENDOR {
                continue;
            }
            let header_type = pci_read8(bus, slot, 0, PCI_HEADER_TYPE_OFFSET);
            let functions: u8 = if header_type & 0x80 != 0 { 8 } else { 1 };
            for function in 0..functions {
                let vendor = if function == 0 {
                    vendor0
                } else {
                    pci_read16(bus, slot, function, 0x00)
                };
                if vendor != PCI_VENDOR_ID {
                    continue;
                }
                let device = pci_read16(bus, slot, function, 0x02);
                if device != PCI_DEVICE_VIRTIO_NET_LEGACY
                    && device != PCI_DEVICE_VIRTIO_NET_TRANSITIONAL
                {
                    continue;
                }
                let bar0 = pci_read32(bus, slot, function, PCI_BAR0_OFFSET);
                if bar0 & 1 == 0 {
                    if device == PCI_DEVICE_VIRTIO_NET_TRANSITIONAL {
                        saw_modern_mmio = true;
                        continue;
                    }
                    return Err("virtio_net_no_io_bar");
                }
                let io_base = decode_io_bar(bar0)?;
                return Ok(PciDevice {
                    bus,
                    slot,
                    function,
                    io_base,
                });
            }
        }
    }
    if saw_modern_mmio {
        Err("virtio_net_modern_mmio")
    } else {
        Err("virtio_net_not_found")
    }
}

// Volatile DMA accessors. Offsets are validated against the static pool layout
// before use and all access is serialized by the DEVICE lock.

fn zero_region(base: *mut u8, len: usize) {
    // SAFETY: Callers pass a live static DMA pool base and its exact length while
    // holding the DEVICE lock and with no device access to the region in flight.
    unsafe {
        ptr::write_bytes(base, 0, len);
    }
}

fn copy_into_region(base: *mut u8, offset: usize, source: &[u8]) {
    // SAFETY: Callers ensure `offset + source.len()` is within the live static
    // DMA region, and that the device is not reading the region concurrently.
    unsafe {
        ptr::copy_nonoverlapping(source.as_ptr(), base.add(offset), source.len());
    }
}

fn copy_from_region(base: *mut u8, offset: usize, destination: &mut [u8]) {
    // SAFETY: Callers ensure `offset + destination.len()` is within the live
    // static DMA region and the device has finished writing the used buffer.
    unsafe {
        ptr::copy_nonoverlapping(
            base.add(offset),
            destination.as_mut_ptr(),
            destination.len(),
        );
    }
}

fn dma_write_u8(base: *mut u8, offset: usize, value: u8) {
    // SAFETY: `offset` is a validated in-pool byte offset aligned for `u8`; the
    // pointer stays inside the live static DMA pool while the DEVICE lock is held.
    unsafe {
        ptr::write_volatile(base.add(offset), value);
    }
}

fn dma_write_u16(base: *mut u8, offset: usize, value: u16) {
    // SAFETY: `offset` is a validated in-pool 2-byte-aligned offset; the pointer
    // stays inside the live static DMA pool while the DEVICE lock is held.
    unsafe {
        ptr::write_volatile(base.add(offset).cast::<u16>(), value.to_le());
    }
}

fn dma_write_u32(base: *mut u8, offset: usize, value: u32) {
    // SAFETY: `offset` is a validated in-pool 4-byte-aligned offset; the pointer
    // stays inside the live static DMA pool while the DEVICE lock is held.
    unsafe {
        ptr::write_volatile(base.add(offset).cast::<u32>(), value.to_le());
    }
}

fn dma_write_u64(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: `offset` is a validated in-pool 8-byte-aligned offset; the pointer
    // stays inside the live static DMA pool while the DEVICE lock is held.
    unsafe {
        ptr::write_volatile(base.add(offset).cast::<u64>(), value.to_le());
    }
}

fn dma_read_u16(base: *mut u8, offset: usize) -> u16 {
    // SAFETY: `offset` is a validated in-pool 2-byte-aligned offset; the pointer
    // stays inside the live static DMA pool while the DEVICE lock is held.
    unsafe { u16::from_le(ptr::read_volatile(base.add(offset).cast::<u16>())) }
}

fn write_desc(base: *mut u8, index: usize, desc: VringDesc) {
    let offset = index * size_of::<VringDesc>();
    dma_write_u64(base, offset, desc.addr);
    dma_write_u32(base, offset + 8, desc.len);
    dma_write_u16(base, offset + 12, desc.flags);
    dma_write_u16(base, offset + 14, desc.next);
}

fn read_used_elem(base: *mut u8, offset: usize) -> VringUsedElem {
    // SAFETY: `offset` is a 4-byte-aligned validated offset in the used ring of
    // the live static DMA queue region while the DEVICE lock is held.
    unsafe { ptr::read_volatile(base.add(offset).cast::<VringUsedElem>()) }
}

fn write_tx_header(base: *mut u8) {
    let header = VirtioNetHdr::ZERO;
    dma_write_u8(base, 0, header.flags);
    dma_write_u8(base, 1, header.gso_type);
    dma_write_u16(base, 2, header.hdr_len);
    dma_write_u16(base, 4, header.gso_size);
    dma_write_u16(base, 6, header.csum_start);
    dma_write_u16(base, 8, header.csum_offset);
}

fn dma_address(base: *mut u8, len: usize) -> Result<u32, &'static str> {
    let start = base as usize;
    let end = start.checked_add(len).ok_or("virtio_net_dma_range")?;
    if start == 0 || end > (1usize << 32) {
        return Err("virtio_net_dma_range");
    }
    u32::try_from(start).map_err(|_| "virtio_net_dma_range")
}

fn align_up_page(value: usize) -> Option<usize> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|aligned| aligned & !(PAGE_SIZE - 1))
}

fn queue_geometry(qsize: u16) -> Result<QueueGeometry, &'static str> {
    let qsize = usize::from(qsize);
    if !(2..=MAX_QUEUE_SIZE).contains(&qsize) || !qsize.is_power_of_two() {
        return Err("virtio_net_queue_size");
    }
    let avail_off = qsize
        .checked_mul(size_of::<VringDesc>())
        .ok_or("virtio_net_queue_memory")?;
    let avail_len = qsize
        .checked_mul(2)
        .and_then(|ring| ring.checked_add(6))
        .ok_or("virtio_net_queue_memory")?;
    let used_off = avail_off
        .checked_add(avail_len)
        .and_then(align_up_page)
        .ok_or("virtio_net_queue_memory")?;
    let used_len = qsize
        .checked_mul(size_of::<VringUsedElem>())
        .and_then(|ring| ring.checked_add(6))
        .ok_or("virtio_net_queue_memory")?;
    let used_end = used_off
        .checked_add(used_len)
        .ok_or("virtio_net_queue_memory")?;
    if used_end > QUEUE_MEM_SIZE {
        return Err("virtio_net_queue_memory");
    }
    Ok(QueueGeometry {
        qsize,
        avail_off,
        used_off,
    })
}

fn setup_rx_queue(device: &mut Device, qsize: u16) -> Result<(), &'static str> {
    let geometry = queue_geometry(qsize)?;
    let rx_count = geometry.qsize.min(RX_BUFFER_COUNT);
    let queue_base = device.rx_queue_mem.0.as_mut_ptr();
    let pool_base = device.rx_pool.0.as_mut_ptr();
    let pool_addr = dma_address(pool_base, RX_POOL_SIZE)?;
    if pool_addr & PAGE_ALIGN_MASK != 0 {
        return Err("virtio_net_dma_alignment");
    }
    zero_region(queue_base, QUEUE_MEM_SIZE);
    let mut index = 0usize;
    while index < rx_count {
        let offset = index * RX_BUFFER_SIZE;
        let offset_u32 = u32::try_from(offset).map_err(|_| "virtio_net_dma_range")?;
        let buffer_addr = pool_addr
            .checked_add(offset_u32)
            .ok_or("virtio_net_dma_range")?;
        let descriptor_index = u16::try_from(index).map_err(|_| "virtio_net_queue_size")?;
        let len = u32::try_from(RX_BUFFER_SIZE).map_err(|_| "virtio_net_queue_memory")?;
        write_desc(
            queue_base,
            index,
            VringDesc {
                addr: u64::from(buffer_addr),
                len,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail_slot = geometry.avail_off + 4 + index * 2;
        dma_write_u16(queue_base, avail_slot, descriptor_index);
        index += 1;
    }
    fence(Ordering::SeqCst);
    let post_count = u16::try_from(rx_count).map_err(|_| "virtio_net_queue_size")?;
    dma_write_u16(queue_base, geometry.avail_off + 2, post_count);
    Ok(())
}

fn setup_tx_queue(device: &mut Device, qsize: u16) -> Result<(), &'static str> {
    let _geometry = queue_geometry(qsize)?;
    zero_region(device.tx_queue_mem.0.as_mut_ptr(), QUEUE_MEM_SIZE);
    Ok(())
}

fn reset_hardware(io_base: u16) -> Result<(), &'static str> {
    if io_base == 0 {
        return Ok(());
    }
    write8(io_base, VIRTIO_PCI_DEVICE_STATUS, 0);
    let mut spins = 0u32;
    while read8(io_base, VIRTIO_PCI_DEVICE_STATUS) != 0 {
        if spins >= RESET_SPINS {
            return Err("virtio_net_reset_timeout");
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);
    Ok(())
}

fn read_mac(io_base: u16) -> [u8; 6] {
    [
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG),
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG + 1),
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG + 2),
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG + 3),
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG + 4),
        read8(io_base, VIRTIO_PCI_DEVICE_CONFIG + 5),
    ]
}

fn read_link_status(io_base: u16) -> u16 {
    let low = read8(
        io_base,
        VIRTIO_PCI_DEVICE_CONFIG + VIRTIO_NET_CONFIG_STATUS_OFFSET,
    );
    let high = read8(
        io_base,
        VIRTIO_PCI_DEVICE_CONFIG + VIRTIO_NET_CONFIG_STATUS_OFFSET + 1,
    );
    u16::from_le_bytes([low, high])
}

fn initialize_bar(device: &mut Device, io_base: u16) -> Result<(), &'static str> {
    reset_hardware(io_base)?;

    write8(io_base, VIRTIO_PCI_DEVICE_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
    write8(
        io_base,
        VIRTIO_PCI_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
    );

    let host_features = read32(io_base, VIRTIO_PCI_HOST_FEATURES);
    if host_features == u32::MAX {
        return Err("virtio_net_not_responding");
    }
    let guest_features = host_features & GUEST_FEATURE_MASK;
    write32(io_base, VIRTIO_PCI_GUEST_FEATURES, guest_features);
    let has_mac = guest_features & VIRTIO_NET_F_MAC != 0;
    let has_status = guest_features & VIRTIO_NET_F_STATUS != 0;

    let mut mac = if has_mac { read_mac(io_base) } else { [0; 6] };
    if mac == [0; 6] {
        mac = FALLBACK_MAC;
    }

    zero_region(device.rx_pool.0.as_mut_ptr(), RX_POOL_SIZE);
    zero_region(device.tx_buffer.0.as_mut_ptr(), TX_BUFFER_SIZE);

    write16(io_base, VIRTIO_PCI_QUEUE_SELECT, RX_QUEUE_INDEX);
    let rx_qsize = read16(io_base, VIRTIO_PCI_QUEUE_SIZE);
    setup_rx_queue(device, rx_qsize)?;
    let rx_queue_addr = dma_address(device.rx_queue_mem.0.as_mut_ptr(), QUEUE_MEM_SIZE)?;
    if rx_queue_addr & PAGE_ALIGN_MASK != 0 {
        return Err("virtio_net_rx_alignment");
    }
    write32(
        io_base,
        VIRTIO_PCI_QUEUE_ADDRESS,
        rx_queue_addr >> PAGE_SHIFT,
    );

    write16(io_base, VIRTIO_PCI_QUEUE_SELECT, TX_QUEUE_INDEX);
    let tx_qsize = read16(io_base, VIRTIO_PCI_QUEUE_SIZE);
    setup_tx_queue(device, tx_qsize)?;
    let tx_queue_addr = dma_address(device.tx_queue_mem.0.as_mut_ptr(), QUEUE_MEM_SIZE)?;
    if tx_queue_addr & PAGE_ALIGN_MASK != 0 {
        return Err("virtio_net_tx_alignment");
    }
    write32(
        io_base,
        VIRTIO_PCI_QUEUE_ADDRESS,
        tx_queue_addr >> PAGE_SHIFT,
    );

    fence(Ordering::SeqCst);
    write8(
        io_base,
        VIRTIO_PCI_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );
    let status = read8(io_base, VIRTIO_PCI_DEVICE_STATUS);
    if status & VIRTIO_STATUS_FAILED != 0 || status & VIRTIO_STATUS_DRIVER_OK == 0 {
        return Err("virtio_net_device_failed");
    }

    fence(Ordering::SeqCst);
    write16(io_base, VIRTIO_PCI_QUEUE_NOTIFY, RX_QUEUE_INDEX);
    let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);

    device.io_base = io_base;
    device.rx_qsize = rx_qsize;
    device.tx_qsize = tx_qsize;
    device.rx_used_seen = 0;
    device.tx_used_seen = 0;
    device.mac = mac;
    device.has_status = has_status;
    device.tx_pending = false;
    device.initialized = true;
    device.faulted = false;
    Ok(())
}

fn initialize_device(device: &mut Device) -> Result<(), &'static str> {
    device.clear_runtime_state();
    let pci = find_virtio_net()?;
    disable_msix(pci.bus, pci.slot, pci.function);
    enable_pci_device(pci.bus, pci.slot, pci.function);
    if let Err(error) = initialize_bar(device, pci.io_base) {
        let _ = reset_hardware(pci.io_base);
        device.clear_runtime_state();
        return Err(error);
    }
    Ok(())
}

fn link_is_up(device: &Device) -> bool {
    if !device.initialized || device.faulted {
        return false;
    }
    if !device.has_status {
        return true;
    }
    let status = read_link_status(device.io_base);
    status & VIRTIO_NET_S_LINK_UP != 0
}

fn fault_device(device: &mut Device) {
    let io_base = device.io_base;
    if io_base != 0 {
        let _ = reset_hardware(io_base);
    }
    device.clear_runtime_state();
    device.faulted = true;
}

fn submit_tx(device: &mut Device, frame: &[u8]) -> Result<(), &'static str> {
    let geometry = queue_geometry(device.tx_qsize)?;
    let queue_base = device.tx_queue_mem.0.as_mut_ptr();
    let buffer_base = device.tx_buffer.0.as_mut_ptr();
    let buffer_addr = dma_address(buffer_base, TX_BUFFER_SIZE)?;
    let io_base = device.io_base;

    if device.tx_pending {
        fence(Ordering::Acquire);
        let used_idx = dma_read_u16(queue_base, geometry.used_off + 2);
        if used_idx == device.tx_used_seen {
            return Err("virtio_net_tx_busy");
        }
        if used_idx.wrapping_sub(device.tx_used_seen) != 1 {
            return Err("virtio_net_tx_bad_used");
        }
        let slot = usize::from(device.tx_used_seen) % geometry.qsize;
        let used_offset = geometry.used_off + 4 + slot * size_of::<VringUsedElem>();
        let elem = read_used_elem(queue_base, used_offset);
        device.tx_used_seen = used_idx;
        device.tx_pending = false;
        let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);
        if elem.id != u32::from(TX_DESCRIPTOR_INDEX) {
            return Err("virtio_net_tx_bad_id");
        }
    }

    write_tx_header(buffer_base);
    copy_into_region(buffer_base, VIRTIO_NET_HDR_LEN, frame);
    let len = u32::try_from(VIRTIO_NET_HDR_LEN + frame.len())
        .map_err(|_| "virtio_net_frame_too_large")?;
    write_desc(
        queue_base,
        usize::from(TX_DESCRIPTOR_INDEX),
        VringDesc {
            addr: u64::from(buffer_addr),
            len,
            flags: 0,
            next: 0,
        },
    );
    fence(Ordering::SeqCst);

    let avail_idx = dma_read_u16(queue_base, geometry.avail_off + 2);
    let avail_slot = usize::from(avail_idx) % geometry.qsize;
    dma_write_u16(
        queue_base,
        geometry.avail_off + 4 + avail_slot * 2,
        TX_DESCRIPTOR_INDEX,
    );
    fence(Ordering::SeqCst);
    dma_write_u16(
        queue_base,
        geometry.avail_off + 2,
        avail_idx.wrapping_add(1),
    );
    fence(Ordering::SeqCst);
    write16(io_base, VIRTIO_PCI_QUEUE_NOTIFY, TX_QUEUE_INDEX);
    device.tx_pending = true;

    let mut spins = 0u32;
    while spins < TX_COMPLETION_SPINS {
        fence(Ordering::Acquire);
        let used_idx = dma_read_u16(queue_base, geometry.used_off + 2);
        if used_idx != device.tx_used_seen {
            if used_idx.wrapping_sub(device.tx_used_seen) != 1 {
                return Err("virtio_net_tx_bad_used");
            }
            let slot = usize::from(device.tx_used_seen) % geometry.qsize;
            let used_offset = geometry.used_off + 4 + slot * size_of::<VringUsedElem>();
            let elem = read_used_elem(queue_base, used_offset);
            device.tx_used_seen = used_idx;
            device.tx_pending = false;
            let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);
            if elem.id != u32::from(TX_DESCRIPTOR_INDEX) {
                return Err("virtio_net_tx_bad_id");
            }
            return Ok(());
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    Err("virtio_net_tx_timeout")
}

fn poll_rx_queue(device: &mut Device, out: &mut [u8]) -> Result<Option<usize>, &'static str> {
    let geometry = queue_geometry(device.rx_qsize)?;
    let queue_base = device.rx_queue_mem.0.as_mut_ptr();
    let pool_base = device.rx_pool.0.as_mut_ptr();
    let pool_addr = dma_address(pool_base, RX_POOL_SIZE)?;
    let io_base = device.io_base;
    let rx_count = geometry.qsize.min(RX_BUFFER_COUNT);

    fence(Ordering::Acquire);
    let used_idx = dma_read_u16(queue_base, geometry.used_off + 2);
    let pending = used_idx.wrapping_sub(device.rx_used_seen);
    if pending == 0 {
        return Ok(None);
    }
    if usize::from(pending) > geometry.qsize {
        return Err("virtio_net_rx_bad_used");
    }

    let mut seen = device.rx_used_seen;
    let mut processed = 0usize;
    let mut found = None;
    let mut reposted = false;
    let mut avail_idx = dma_read_u16(queue_base, geometry.avail_off + 2);

    while processed < usize::from(pending) {
        let slot = usize::from(seen) % geometry.qsize;
        let used_offset = geometry.used_off + 4 + slot * size_of::<VringUsedElem>();
        let elem = read_used_elem(queue_base, used_offset);
        seen = seen.wrapping_add(1);
        processed += 1;

        let id = usize::try_from(elem.id).map_err(|_| "virtio_net_rx_bad_id")?;
        if id >= rx_count {
            return Err("virtio_net_rx_bad_id");
        }
        let total_len = usize::try_from(elem.len).map_err(|_| "virtio_net_rx_bad_len")?;
        if total_len > RX_BUFFER_SIZE {
            return Err("virtio_net_rx_bad_len");
        }
        if total_len >= VIRTIO_NET_HDR_LEN {
            let frame_len = total_len - VIRTIO_NET_HDR_LEN;
            if found.is_none() && frame_len <= out.len() {
                let buffer_offset = id * RX_BUFFER_SIZE;
                copy_from_region(
                    pool_base,
                    buffer_offset + VIRTIO_NET_HDR_LEN,
                    &mut out[..frame_len],
                );
                found = Some(frame_len);
            }
        }

        let offset = id * RX_BUFFER_SIZE;
        let offset_u32 = u32::try_from(offset).map_err(|_| "virtio_net_dma_range")?;
        let buffer_addr = pool_addr
            .checked_add(offset_u32)
            .ok_or("virtio_net_dma_range")?;
        let descriptor_index = u16::try_from(id).map_err(|_| "virtio_net_queue_size")?;
        let len = u32::try_from(RX_BUFFER_SIZE).map_err(|_| "virtio_net_queue_memory")?;
        write_desc(
            queue_base,
            id,
            VringDesc {
                addr: u64::from(buffer_addr),
                len,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail_slot = usize::from(avail_idx) % geometry.qsize;
        dma_write_u16(
            queue_base,
            geometry.avail_off + 4 + avail_slot * 2,
            descriptor_index,
        );
        avail_idx = avail_idx.wrapping_add(1);
        reposted = true;

        if found.is_some() {
            break;
        }
    }

    device.rx_used_seen = seen;
    if processed > 0 {
        let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);
    }
    if reposted {
        fence(Ordering::SeqCst);
        dma_write_u16(queue_base, geometry.avail_off + 2, avail_idx);
        fence(Ordering::SeqCst);
        write16(io_base, VIRTIO_PCI_QUEUE_NOTIFY, RX_QUEUE_INDEX);
    }
    Ok(found)
}

/// Probe and initialize the legacy virtio-net device.
///
/// Returns `Ok(())` when already initialized and healthy; reinitializes from a
/// clean reset after a previous failure or fault.
pub(crate) fn init() -> Result<(), &'static str> {
    let mut device = DEVICE.lock();
    if device.initialized && !device.faulted {
        return Ok(());
    }
    initialize_device(&mut device)
}

/// True when a healthy virtio-net device was initialized.
pub(crate) fn present() -> bool {
    let device = DEVICE.lock();
    device.initialized && !device.faulted
}

/// Return the device MAC address and link state, or zeros/`false` before `init`.
pub(crate) fn info() -> NetInfo {
    let device = DEVICE.lock();
    if !device.initialized || device.faulted {
        return NetInfo {
            mac: [0; 6],
            link_up: false,
        };
    }
    NetInfo {
        mac: device.mac,
        link_up: link_is_up(&device),
    }
}

/// Transmit one Ethernet frame (without FCS) and wait for TX completion.
///
/// A timeout or malformed used-ring completion faults and resets the device;
/// call `init` again to recover. A still-pending previous transmit returns
/// `virtio_net_tx_busy` without faulting the device.
pub(crate) fn send_frame(frame: &[u8]) -> Result<(), &'static str> {
    if frame.is_empty() {
        return Err("virtio_net_empty_frame");
    }
    if frame.len() > MAX_TX_FRAME_LEN {
        return Err("virtio_net_frame_too_large");
    }

    let mut device = DEVICE.lock();
    if device.faulted {
        return Err("virtio_net_faulted");
    }
    if !device.initialized {
        return Err("virtio_net_not_initialized");
    }
    if !link_is_up(&device) {
        return Err("virtio_net_link_down");
    }

    match submit_tx(&mut device, frame) {
        Ok(()) => Ok(()),
        Err(reason) => {
            if reason != "virtio_net_tx_busy" {
                fault_device(&mut device);
            }
            Err(reason)
        }
    }
}

/// Poll for one received Ethernet frame, stripping the 10-byte legacy virtio-net
/// header. Returns `Ok(None)` when no frame is ready, or `Ok(Some(len))` after
/// writing `len` bytes into `out`.
///
/// Frames larger than `out` are dropped and their RX buffers are reposted.
/// Malformed used-ring entries fault and reset the device.
pub(crate) fn recv_frame(out: &mut [u8]) -> Result<Option<usize>, &'static str> {
    let mut device = DEVICE.lock();
    if device.faulted {
        return Err("virtio_net_faulted");
    }
    if !device.initialized {
        return Err("virtio_net_not_initialized");
    }
    match poll_rx_queue(&mut device, out) {
        Ok(frame) => Ok(frame),
        Err(reason) => {
            fault_device(&mut device);
            Err(reason)
        }
    }
}

/// Emit the VM preview boot marker for a completed `init` attempt.
///
/// Emits `AUXOS_VM_NET status=present ...` on success and
/// `AUXOS_VM_NET status=absent reason=...` on failure, matching the storage
/// marker format in `main.rs`.
pub(crate) fn log_status(result: Result<(), &'static str>) {
    match result {
        Ok(()) => {
            let info = info();
            let [a, b, c, d, e, f] = info.mac;
            crate::serial_println!(
                "{} status=present mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}",
                STATUS_MARKER,
                a,
                b,
                c,
                d,
                e,
                f,
                if info.link_up { "up" } else { "down" }
            );
        }
        Err(reason) => {
            crate::serial_println!("{} status=absent reason={}", STATUS_MARKER, reason);
        }
    }
}
