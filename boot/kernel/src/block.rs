//! Polled legacy virtio-blk PCI driver for the freestanding AuxOS x86-64 kernel.
//!
//! The driver discovers a virtio block device on PCI via legacy configuration mechanism #1
//! (`0xCF8`/`0xCFC`), drives the legacy I/O BAR interface (BAR0 with bit 0 set), resets the
//! device, negotiates no optional features, and brings up queue 0 with a single static,
//! page-aligned, physically contiguous DMA pool. Requests are submitted one at a time under a
//! `SpinLock` and completed by bounded polling of the used ring; no interrupts are required or
//! enabled. Sectors are fixed at 512 bytes.
//!
//! Limits: polled operation only, one request outstanding, legacy split virtqueue only, and
//! 512-byte sectors. Modern MMIO-only virtio-blk devices (`0x1042` without a legacy I/O BAR0)
//! are rejected with a clear error because this kernel does not establish an MMIO transport
//! mapping here. QEMU/UTM transitional virtio-blk-pci devices expose the legacy I/O BAR0 and
//! are supported. The legacy transport fixes the queue size reported by the device (QEMU
//! reports 256 descriptors), so the ring layout is sized for the validated device-reported
//! size up to 256 entries while every request uses a fixed 3-descriptor chain.

use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{Ordering, fence};

use crate::sync::SpinLock;

const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;
const PCI_VENDOR_ID: u16 = 0x1AF4;
const PCI_DEVICE_VIRTIO_BLK_LEGACY: u16 = 0x1001;
const PCI_DEVICE_VIRTIO_BLK_MODERN: u16 = 0x1042;

const PCI_COMMAND_IO: u16 = 1 << 0;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_STATUS_CAPABILITIES: u16 = 1 << 4;
const PCI_CAP_ID_MSIX: u8 = 0x11;
const PCI_MSIX_CONTROL_ENABLE: u16 = 1 << 15;

const REG_HOST_FEATURES: u16 = 0x00;
const REG_GUEST_FEATURES: u16 = 0x04;
const REG_QUEUE_PFN: u16 = 0x08;
const REG_QUEUE_SIZE: u16 = 0x0C;
const REG_QUEUE_SELECT: u16 = 0x0E;
const REG_QUEUE_NOTIFY: u16 = 0x10;
const REG_DEVICE_STATUS: u16 = 0x12;
const REG_ISR_STATUS: u16 = 0x13;
const REG_DEVICE_CONFIG: u16 = 0x14;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FAILED: u8 = 0x80;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const SECTOR_SIZE: usize = 512;
const REQUEST_HEADER_BYTES: usize = 16;
const REQUEST_DESCRIPTORS: usize = 3;
const MAX_QUEUE_SIZE: usize = 256;
const RING_AREA_BYTES: usize = 3 * 4096;
const PAGE_SIZE: u64 = 4096;
const RESET_SPINS: u32 = 100_000;
const POLL_SPINS: u32 = 50_000_000;

/// Page-aligned, physically contiguous static DMA pool.
///
/// The kernel image is identity mapped at its link address, so the address of this static is
/// both its virtual and physical address. `ring` holds the split virtqueue (descriptor table,
/// available ring, and page-aligned used ring); `header`, `data`, and `status` are the shared
/// request buffers referenced by the descriptor chain.
#[repr(C, align(4096))]
struct DmaPool {
    ring: [u8; RING_AREA_BYTES],
    header: [u8; REQUEST_HEADER_BYTES],
    data: [u8; SECTOR_SIZE],
    status: u8,
}

struct DmaCell(UnsafeCell<DmaPool>);

// SAFETY: All access to the DMA pool is serialized by `STATE`; only the CPU holding that lock
// writes the pool or reads device-written results, and the device only reads/writes the pool
// while a request owned by that lock is in flight.
unsafe impl Sync for DmaCell {}

static DMA: DmaCell = DmaCell(UnsafeCell::new(DmaPool {
    ring: [0; RING_AREA_BYTES],
    header: [0; REQUEST_HEADER_BYTES],
    data: [0; SECTOR_SIZE],
    status: 0,
}));

#[derive(Debug, Clone, Copy)]
struct PciDevice {
    bus: u8,
    device: u8,
    function: u8,
    io_base: u16,
}

#[derive(Debug, Clone, Copy)]
struct BlockState {
    present: bool,
    faulted: bool,
    io_base: u16,
    capacity_sectors: u64,
    queue_num: u16,
    avail_off: usize,
    used_off: usize,
    avail_idx: u16,
    last_used_idx: u16,
}

const EMPTY_STATE: BlockState = BlockState {
    present: false,
    faulted: false,
    io_base: 0,
    capacity_sectors: 0,
    queue_num: 0,
    avail_off: 0,
    used_off: 0,
    avail_idx: 0,
    last_used_idx: 0,
};

static STATE: SpinLock<BlockState> = SpinLock::new(EMPTY_STATE);

fn dma_base() -> *mut u8 {
    DMA.0.get().cast::<u8>()
}

fn dma_write_u8(offset: usize, value: u8) {
    // SAFETY: `offset` is a validated in-pool byte offset used only under the state lock;
    // the pointer stays inside the static `DmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset), value);
    }
}

fn dma_write_u16(offset: usize, value: u16) {
    // SAFETY: `offset` is an aligned in-pool offset used only under the state lock; the
    // pointer stays inside the static `DmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u16>(), value.to_le());
    }
}

fn dma_write_u32(offset: usize, value: u32) {
    // SAFETY: `offset` is an aligned in-pool offset used only under the state lock; the
    // pointer stays inside the static `DmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u32>(), value.to_le());
    }
}

fn dma_write_u64(offset: usize, value: u64) {
    // SAFETY: `offset` is an aligned in-pool offset used only under the state lock; the
    // pointer stays inside the static `DmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u64>(), value.to_le());
    }
}

fn dma_read_u8(offset: usize) -> u8 {
    // SAFETY: `offset` is a validated in-pool byte offset used only under the state lock;
    // the pointer stays inside the static `DmaPool`.
    unsafe { core::ptr::read_volatile(dma_base().add(offset)) }
}

fn dma_read_u16(offset: usize) -> u16 {
    // SAFETY: `offset` is an aligned in-pool offset used only under the state lock; the
    // pointer stays inside the static `DmaPool`.
    unsafe {
        u16::from_le(core::ptr::read_volatile(
            dma_base().add(offset).cast::<u16>(),
        ))
    }
}

fn dma_read_u32(offset: usize) -> u32 {
    // SAFETY: `offset` is an aligned in-pool offset used only under the state lock; the
    // pointer stays inside the static `DmaPool`.
    unsafe {
        u32::from_le(core::ptr::read_volatile(
            dma_base().add(offset).cast::<u32>(),
        ))
    }
}

fn zero_dma_pool() {
    // SAFETY: `dma_base()` points to the unique static `DmaPool`; clearing all of its bytes
    // while holding the state lock during device reset is valid and aligned.
    unsafe {
        core::ptr::write_bytes(dma_base(), 0, core::mem::size_of::<DmaPool>());
    }
}

fn dma_copy_in(source: &[u8; SECTOR_SIZE]) {
    let data_off = offset_of!(DmaPool, data);
    // SAFETY: `source` is exactly 512 bytes, and the data field of the static DMA pool is a
    // disjoint 512-byte region; no request is in flight while the caller holds the state lock.
    unsafe {
        core::ptr::copy_nonoverlapping(source.as_ptr(), dma_base().add(data_off), SECTOR_SIZE);
    }
}

fn dma_copy_out(destination: &mut [u8; SECTOR_SIZE]) {
    let data_off = offset_of!(DmaPool, data);
    // SAFETY: `destination` is exactly 512 bytes, and the data field of the static DMA pool is
    // a disjoint 512-byte region; the request completed while the caller holds the state lock.
    unsafe {
        core::ptr::copy_nonoverlapping(
            dma_base().add(data_off),
            destination.as_mut_ptr(),
            SECTOR_SIZE,
        );
    }
}

// Ring-0 port I/O helpers. All callers pass fixed PCI or virtio legacy BAR ports.
fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Ring-0 port read from a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: Ring-0 port read from a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: Ring-0 port read from a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn outb(port: u16, value: u8) {
    // SAFETY: Ring-0 port write to a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

fn outw(port: u16, value: u16) {
    // SAFETY: Ring-0 port write to a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn outl(port: u16, value: u32) {
    // SAFETY: Ring-0 port write to a PCI config or legacy virtio BAR port; callers serialize
    // device access under the state lock and use only validated port ranges.
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn pci_address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000
        | (u32::from(bus) << 16)
        | (u32::from(device) << 11)
        | (u32::from(function) << 8)
        | (u32::from(offset) & 0xFC)
}

fn pci_read32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    outl(
        PCI_CONFIG_ADDRESS,
        pci_address(bus, device, function, offset),
    );
    inl(PCI_CONFIG_DATA)
}

fn pci_read16(bus: u8, device: u8, function: u8, offset: u8) -> u16 {
    let aligned = offset & !0x03;
    let shift = u32::from(offset & 0x02) * 8;
    ((pci_read32(bus, device, function, aligned) >> shift) & 0xFFFF) as u16
}

fn pci_read8(bus: u8, device: u8, function: u8, offset: u8) -> u8 {
    let aligned = offset & !0x03;
    let shift = u32::from(offset & 0x03) * 8;
    ((pci_read32(bus, device, function, aligned) >> shift) & 0xFF) as u8
}

fn pci_write16(bus: u8, device: u8, function: u8, offset: u8, value: u16) {
    let aligned = offset & !0x03;
    outl(
        PCI_CONFIG_ADDRESS,
        pci_address(bus, device, function, aligned),
    );
    // Write only the addressed 16-bit lane so adjacent status (W1C) bits stay untouched.
    outw(PCI_CONFIG_DATA + u16::from(offset & 0x02), value);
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

fn legacy_io_bar(bus: u8, device: u8, function: u8) -> Result<u16, &'static str> {
    let bar0 = pci_read32(bus, device, function, 0x10);
    if bar0 & 1 == 0 {
        return Err("virtio-blk: BAR0 is not an I/O BAR");
    }
    if bar0 & 0xFFFF_0000 != 0 {
        return Err("virtio-blk: I/O BAR base out of range");
    }
    let base = (bar0 & 0xFFFF_FFFC) as u16;
    if base == 0 {
        return Err("virtio-blk: I/O BAR base is zero");
    }
    if base.checked_add(0x40).is_none() {
        return Err("virtio-blk: I/O BAR wraps port space");
    }
    Ok(base)
}

fn find_virtio_blk() -> Result<PciDevice, &'static str> {
    let mut saw_modern_mmio = false;
    for bus_raw in 0..=255u16 {
        let bus = bus_raw as u8;
        for device in 0..32u8 {
            let vendor0 = pci_read16(bus, device, 0, 0x00);
            if vendor0 == 0xFFFF {
                continue;
            }
            let header_type = pci_read8(bus, device, 0, 0x0E);
            let functions: u8 = if header_type & 0x80 != 0 { 8 } else { 1 };
            for function in 0..functions {
                let vendor = if function == 0 {
                    vendor0
                } else {
                    pci_read16(bus, device, function, 0x00)
                };
                if vendor == 0xFFFF || vendor != PCI_VENDOR_ID {
                    continue;
                }
                let device_id = pci_read16(bus, device, function, 0x02);
                if device_id == PCI_DEVICE_VIRTIO_BLK_LEGACY {
                    let io_base = legacy_io_bar(bus, device, function)?;
                    return Ok(PciDevice {
                        bus,
                        device,
                        function,
                        io_base,
                    });
                }
                if device_id == PCI_DEVICE_VIRTIO_BLK_MODERN {
                    let bar0 = pci_read32(bus, device, function, 0x10);
                    if bar0 & 1 != 0 {
                        let io_base = legacy_io_bar(bus, device, function)?;
                        return Ok(PciDevice {
                            bus,
                            device,
                            function,
                            io_base,
                        });
                    }
                    saw_modern_mmio = true;
                }
            }
        }
    }
    if saw_modern_mmio {
        Err("virtio-blk: modern MMIO device 0x1042 has no legacy I/O BAR")
    } else {
        Err("virtio-blk: no virtio block device found")
    }
}

fn disable_msix(bus: u8, device: u8, function: u8) {
    let status = pci_read16(bus, device, function, 0x06);
    if status & PCI_STATUS_CAPABILITIES == 0 {
        return;
    }
    let raw_pointer = pci_read8(bus, device, function, 0x34);
    let mut pointer = raw_pointer & !0x03;
    let mut hops = 0u8;
    while raw_pointer != 0 && pointer >= 0x40 && pointer <= 0xFC && hops < 48 {
        let id = pci_read8(bus, device, function, pointer);
        if id == PCI_CAP_ID_MSIX {
            let control = pci_read16(bus, device, function, pointer.wrapping_add(2));
            if control & PCI_MSIX_CONTROL_ENABLE != 0 {
                pci_write16(
                    bus,
                    device,
                    function,
                    pointer.wrapping_add(2),
                    control & !PCI_MSIX_CONTROL_ENABLE,
                );
            }
            return;
        }
        let raw_next = pci_read8(bus, device, function, pointer.wrapping_add(1));
        if raw_next == 0 || raw_next == 0xFF {
            return;
        }
        pointer = raw_next & !0x03;
        hops = hops.saturating_add(1);
    }
}

fn enable_pci_device(bus: u8, device: u8, function: u8) {
    let command = pci_read16(bus, device, function, 0x04);
    let desired = command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER;
    if desired != command {
        pci_write16(bus, device, function, 0x04, desired);
    }
}

fn align_up_4096(value: usize) -> Option<usize> {
    value.checked_add(4095).map(|aligned| aligned & !4095)
}

/// Initialize the legacy virtio-blk PCI device and queue 0.
///
/// Returns `Err` when no supported device exists or setup fails; the driver is left
/// uninitialized in that case. The device is reset first, so repeated initialization starts
/// from a clean transport state.
pub(crate) fn init() -> Result<(), &'static str> {
    let pci = find_virtio_blk()?;
    let mut state = STATE.lock();
    *state = EMPTY_STATE;

    disable_msix(pci.bus, pci.device, pci.function);
    enable_pci_device(pci.bus, pci.device, pci.function);

    let io_base = pci.io_base;
    zero_dma_pool();

    write8(io_base, REG_DEVICE_STATUS, 0);
    let mut reset_ok = false;
    let mut spins = 0u32;
    while spins < RESET_SPINS {
        if read8(io_base, REG_DEVICE_STATUS) == 0 {
            reset_ok = true;
            break;
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    if !reset_ok {
        return Err("virtio-blk: device reset timed out");
    }
    let _isr = read8(io_base, REG_ISR_STATUS);

    write8(io_base, REG_DEVICE_STATUS, STATUS_ACKNOWLEDGE);
    write8(
        io_base,
        REG_DEVICE_STATUS,
        STATUS_ACKNOWLEDGE | STATUS_DRIVER,
    );

    let host_features = read32(io_base, REG_HOST_FEATURES);
    if host_features == u32::MAX {
        return Err("virtio-blk: device is not responding");
    }
    write32(io_base, REG_GUEST_FEATURES, 0);

    write16(io_base, REG_QUEUE_SELECT, 0);
    let queue_num = read16(io_base, REG_QUEUE_SIZE);
    let queue_num_usize = usize::from(queue_num);
    if queue_num_usize < REQUEST_DESCRIPTORS || queue_num_usize > MAX_QUEUE_SIZE {
        return Err("virtio-blk: unsupported queue size");
    }

    let desc_bytes = queue_num_usize
        .checked_mul(16)
        .ok_or("virtio-blk: descriptor table size overflow")?;
    let avail_ring_bytes = queue_num_usize
        .checked_mul(2)
        .ok_or("virtio-blk: available ring size overflow")?;
    let avail_bytes = avail_ring_bytes
        .checked_add(6)
        .ok_or("virtio-blk: available ring size overflow")?;
    let used_rel = desc_bytes
        .checked_add(avail_bytes)
        .and_then(align_up_4096)
        .ok_or("virtio-blk: used ring offset overflow")?;
    let used_entry_bytes = queue_num_usize
        .checked_mul(8)
        .ok_or("virtio-blk: used ring size overflow")?;
    let used_end = used_rel
        .checked_add(6)
        .and_then(|value| value.checked_add(used_entry_bytes))
        .ok_or("virtio-blk: used ring end overflow")?;
    if used_end > RING_AREA_BYTES {
        return Err("virtio-blk: queue layout exceeds DMA pool");
    }

    let ring_off = offset_of!(DmaPool, ring);
    let avail_off = ring_off
        .checked_add(desc_bytes)
        .ok_or("virtio-blk: available ring offset overflow")?;
    let used_off = ring_off
        .checked_add(used_rel)
        .ok_or("virtio-blk: used ring offset overflow")?;

    let ring_phys = dma_base() as u64;
    if ring_phys & (PAGE_SIZE - 1) != 0 {
        return Err("virtio-blk: DMA pool is not page aligned");
    }
    let pfn = ring_phys / PAGE_SIZE;
    if pfn > u64::from(u32::MAX) {
        return Err("virtio-blk: DMA pool above legacy PFN range");
    }

    // Legacy virtio-pci transport queue granularity is fixed at 4096 bytes; only the PFN
    // register is programmed (GuestPageSize at 0x28 is a virtio-mmio register only).
    write32(io_base, REG_QUEUE_PFN, pfn as u32);
    write8(
        io_base,
        REG_DEVICE_STATUS,
        STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK,
    );

    let device_status = read8(io_base, REG_DEVICE_STATUS);
    if device_status & STATUS_FAILED != 0 || device_status & STATUS_DRIVER_OK == 0 {
        return Err("virtio-blk: device failed to start");
    }

    let capacity_low = read32(io_base, REG_DEVICE_CONFIG);
    let capacity_high = read32(io_base, REG_DEVICE_CONFIG + 4);
    let capacity_sectors = u64::from(capacity_low) | (u64::from(capacity_high) << 32);

    *state = BlockState {
        present: true,
        faulted: false,
        io_base,
        capacity_sectors,
        queue_num,
        avail_off,
        used_off,
        avail_idx: 0,
        last_used_idx: 0,
    };
    Ok(())
}

/// Number of 512-byte sectors reported by the device, or 0 when uninitialized.
pub(crate) fn sector_count() -> u64 {
    let state = STATE.lock();
    if state.present {
        state.capacity_sectors
    } else {
        0
    }
}

fn validate_request(state: &BlockState, lba: u64) -> Result<(), &'static str> {
    if !state.present {
        return Err("virtio-blk: device not initialized");
    }
    if state.faulted {
        return Err("virtio-blk: device faulted");
    }
    if lba >= state.capacity_sectors {
        return Err("virtio-blk: sector out of range");
    }
    Ok(())
}

fn start_request(state: &mut BlockState, lba: u64, write: bool) -> Result<(), &'static str> {
    let queue_num = usize::from(state.queue_num);
    if queue_num < REQUEST_DESCRIPTORS {
        state.faulted = true;
        return Err("virtio-blk: invalid queue state");
    }

    let ring_off = offset_of!(DmaPool, ring);
    let header_off = offset_of!(DmaPool, header);
    let data_off = offset_of!(DmaPool, data);
    let status_off = offset_of!(DmaPool, status);
    let base_addr = dma_base() as u64;
    let header_addr = base_addr + header_off as u64;
    let data_addr = base_addr + data_off as u64;
    let status_addr = base_addr + status_off as u64;

    let request_type = if write {
        VIRTIO_BLK_T_OUT
    } else {
        VIRTIO_BLK_T_IN
    };
    dma_write_u32(header_off, request_type);
    dma_write_u32(header_off + 4, 0);
    dma_write_u64(header_off + 8, lba);
    dma_write_u8(status_off, 0xFF);

    let desc0 = ring_off;
    let desc1 = ring_off + 16;
    let desc2 = ring_off + 32;

    dma_write_u64(desc0, header_addr);
    dma_write_u32(desc0 + 8, REQUEST_HEADER_BYTES as u32);
    dma_write_u16(desc0 + 12, VIRTQ_DESC_F_NEXT);
    dma_write_u16(desc0 + 14, 1);

    let data_flags = if write {
        VIRTQ_DESC_F_NEXT
    } else {
        VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
    };
    dma_write_u64(desc1, data_addr);
    dma_write_u32(desc1 + 8, SECTOR_SIZE as u32);
    dma_write_u16(desc1 + 12, data_flags);
    dma_write_u16(desc1 + 14, 2);

    dma_write_u64(desc2, status_addr);
    dma_write_u32(desc2 + 8, 1);
    dma_write_u16(desc2 + 12, VIRTQ_DESC_F_WRITE);
    dma_write_u16(desc2 + 14, 0);

    let slot = usize::from(state.avail_idx) % queue_num;
    let avail_entry_off = state
        .avail_off
        .checked_add(4)
        .and_then(|value| value.checked_add(slot.checked_mul(2)?))
        .ok_or("virtio-blk: available ring offset overflow")?;
    dma_write_u16(avail_entry_off, 0);

    let next_avail = state.avail_idx.wrapping_add(1);
    fence(Ordering::SeqCst);
    dma_write_u16(state.avail_off + 2, next_avail);
    fence(Ordering::SeqCst);
    state.avail_idx = next_avail;

    write16(state.io_base, REG_QUEUE_NOTIFY, 0);
    Ok(())
}

fn finish_request(state: &mut BlockState, write: bool) -> Result<(), &'static str> {
    let queue_num = usize::from(state.queue_num);
    if queue_num < REQUEST_DESCRIPTORS {
        state.faulted = true;
        return Err("virtio-blk: invalid queue state");
    }

    let expected_used = state.last_used_idx.wrapping_add(1);
    let mut completed = false;
    let mut spins = 0u32;
    while spins < POLL_SPINS {
        let used_idx = dma_read_u16(state.used_off + 2);
        if used_idx == expected_used {
            completed = true;
            break;
        }
        if used_idx != state.last_used_idx {
            state.faulted = true;
            return Err("virtio-blk: unexpected used index");
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    if !completed {
        state.faulted = true;
        return Err("virtio-blk: request timed out");
    }

    fence(Ordering::SeqCst);
    let slot = usize::from(state.last_used_idx) % queue_num;
    let used_entry_off = state
        .used_off
        .checked_add(4)
        .and_then(|value| value.checked_add(slot.checked_mul(8)?))
        .ok_or("virtio-blk: used ring offset overflow")?;
    let id = dma_read_u32(used_entry_off);
    let len = dma_read_u32(used_entry_off + 4);
    let _isr = read8(state.io_base, REG_ISR_STATUS);
    state.last_used_idx = expected_used;

    if id != 0 {
        state.faulted = true;
        return Err("virtio-blk: used ring id mismatch");
    }
    let expected_len = if write { 1 } else { 513 };
    if len != expected_len {
        state.faulted = true;
        return Err("virtio-blk: used ring length mismatch");
    }

    let status = dma_read_u8(offset_of!(DmaPool, status));
    match status {
        0 => Ok(()),
        1 => Err("virtio-blk: device I/O error"),
        2 => Err("virtio-blk: unsupported request"),
        _ => {
            state.faulted = true;
            Err("virtio-blk: invalid device status")
        }
    }
}

/// Read one 512-byte sector at `lba` into `out`.
pub(crate) fn read_sector(lba: u64, out: &mut [u8; 512]) -> Result<(), &'static str> {
    let mut state = STATE.lock();
    validate_request(&state, lba)?;
    start_request(&mut state, lba, false)?;
    finish_request(&mut state, false)?;
    dma_copy_out(out);
    Ok(())
}

/// Write one 512-byte sector at `lba` from `data`.
pub(crate) fn write_sector(lba: u64, data: &[u8; 512]) -> Result<(), &'static str> {
    let mut state = STATE.lock();
    validate_request(&state, lba)?;
    dma_copy_in(data);
    start_request(&mut state, lba, true)?;
    finish_request(&mut state, true)?;
    Ok(())
}
