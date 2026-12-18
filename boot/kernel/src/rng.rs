//! Kernel entropy service for the VM preview.
//!
//! Entropy source precedence is explicit: CPU `RDRAND` when CPUID advertises it and
//! bounded retries succeed, then a legacy `virtio-rng-pci` device (PCI ID `0x1005`)
//! on a legacy I/O BAR0. If the selected hardware source faults or exhausts its
//! retries, `fill` fails over to the other hardware source when available; it never
//! falls back to timer material for secret bytes.
//!
//! The timer-derived source mixes `RDTSC`, the LAPIC tick counter, and the PIT
//! counter through SHA-256. It is non-cryptographic and used only for
//! status/diagnostic reporting: when no hardware source is available, `init`
//! reports `AUXOS_VM_ENTROPY status=degraded source=timer-fallback` and `fill`
//! fails closed with `Err("no_hardware_entropy")` so `SYS_RANDOM` returns
//! `WouldBlock`. Hardware entropy is required for login and workspace setup; keys
//! and nonces are never generated from the timer fallback.
//!
//! Hardware output is a SHA-256 hash stream keyed by previous state, a monotonic
//! counter, and fresh source material.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{Ordering, fence};

use auxos_boot_handoff::sha256::Sha256;

use crate::arch;
use crate::sched;
use crate::serial_println;
use crate::sync::SpinLock;

// PCI configuration mechanism #1.
const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;
const PCI_VENDOR_ID: u16 = 0x1AF4;
const PCI_DEVICE_VIRTIO_RNG_LEGACY: u16 = 0x1005;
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

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FAILED: u8 = 128;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const PAGE_SIZE: u64 = 4096;
const RING_AREA_BYTES: usize = 3 * 4096;
const MAX_QUEUE_SIZE: usize = 256;
const MAX_REQUEST_BYTES: usize = 64;
const RAW_BLOCK_BYTES: usize = 32;
const RESET_SPINS: u32 = 1_000_000;
const POLL_SPINS: u32 = 10_000_000;
const RDRAND_RETRIES: u32 = 32;

const _: () = assert!(RAW_BLOCK_BYTES <= MAX_REQUEST_BYTES);
const _: () = assert!(MAX_REQUEST_BYTES <= 64);

#[repr(C, align(4096))]
struct RngDmaPool {
    ring: [u8; RING_AREA_BYTES],
    data: [u8; MAX_REQUEST_BYTES],
}

struct RngDmaCell(UnsafeCell<RngDmaPool>);

// SAFETY: Every access to the DMA pool occurs while the caller holds the single `STATE`
// lock, so only one CPU touches the buffer or reads device-written completions at a time.
unsafe impl Sync for RngDmaCell {}

static DMA: RngDmaCell = RngDmaCell(UnsafeCell::new(RngDmaPool {
    ring: [0; RING_AREA_BYTES],
    data: [0; MAX_REQUEST_BYTES],
}));

fn dma_base() -> *mut u8 {
    DMA.0.get().cast::<u8>()
}

fn dma_write_u8(offset: usize, value: u8) {
    // SAFETY: `offset` is a validated in-pool byte offset used while holding the state
    // lock; the pointer stays inside the static `RngDmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset), value);
    }
}

fn dma_write_u16(offset: usize, value: u16) {
    // SAFETY: `offset` is an aligned in-pool offset used while holding the state lock;
    // the pointer stays inside the static `RngDmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u16>(), value.to_le());
    }
}

fn dma_write_u32(offset: usize, value: u32) {
    // SAFETY: `offset` is an aligned in-pool offset used while holding the state lock;
    // the pointer stays inside the static `RngDmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u32>(), value.to_le());
    }
}

fn dma_write_u64(offset: usize, value: u64) {
    // SAFETY: `offset` is an aligned in-pool offset used while holding the state lock;
    // the pointer stays inside the static `RngDmaPool`.
    unsafe {
        core::ptr::write_volatile(dma_base().add(offset).cast::<u64>(), value.to_le());
    }
}

fn dma_read_u8(offset: usize) -> u8 {
    // SAFETY: `offset` is a validated in-pool byte offset used while holding the state
    // lock; the pointer stays inside the static `RngDmaPool`.
    unsafe { core::ptr::read_volatile(dma_base().add(offset)) }
}

fn dma_read_u16(offset: usize) -> u16 {
    // SAFETY: `offset` is an aligned in-pool offset used while holding the state lock;
    // the pointer stays inside the static `RngDmaPool`.
    unsafe {
        u16::from_le(core::ptr::read_volatile(
            dma_base().add(offset).cast::<u16>(),
        ))
    }
}

fn dma_read_u32(offset: usize) -> u32 {
    // SAFETY: `offset` is an aligned in-pool offset used while holding the state lock;
    // the pointer stays inside the static `RngDmaPool`.
    unsafe {
        u32::from_le(core::ptr::read_volatile(
            dma_base().add(offset).cast::<u32>(),
        ))
    }
}

fn zero_dma_pool() {
    // SAFETY: `dma_base()` points to the unique static `RngDmaPool`; clearing all of its
    // bytes while holding the state lock during device initialization is valid and aligned.
    unsafe {
        core::ptr::write_bytes(dma_base(), 0, core::mem::size_of::<RngDmaPool>());
    }
}

// Ring-0 port I/O helpers. All callers pass fixed PCI, PIT, or virtio BAR ports.
fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Ring-0 port read from a fixed PCI config or legacy device port; callers
    // serialize device access and use only validated port ranges.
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

fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: Ring-0 port read from a fixed PCI config or legacy device port; callers
    // serialize device access and use only validated port ranges.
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

fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: Ring-0 port read from a fixed PCI config or legacy device port; callers
    // serialize device access and use only validated port ranges.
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

fn outb(port: u16, value: u8) {
    // SAFETY: Ring-0 port write to a fixed PCI config, PIT, or legacy device port;
    // callers serialize device access and use only validated port ranges.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

fn outw(port: u16, value: u16) {
    // SAFETY: Ring-0 port write to a fixed PCI config or legacy device port; callers
    // serialize device access and use only validated port ranges.
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn outl(port: u16, value: u32) {
    // SAFETY: Ring-0 port write to a fixed PCI config or legacy device port; callers
    // serialize device access and use only validated port ranges.
    unsafe {
        asm!(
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

#[derive(Debug, Clone, Copy)]
struct PciDevice {
    bus: u8,
    device: u8,
    function: u8,
    io_base: u16,
}

fn legacy_io_bar(bus: u8, device: u8, function: u8) -> Result<u16, &'static str> {
    let bar0 = pci_read32(bus, device, function, PCI_BAR0_OFFSET);
    if bar0 & 1 == 0 {
        return Err("virtio-rng: BAR0 is not an I/O BAR");
    }
    if bar0 & 0xFFFF_0000 != 0 {
        return Err("virtio-rng: I/O BAR base out of range");
    }
    let base = (bar0 & 0xFFFF_FFFC) as u16;
    if base == 0 {
        return Err("virtio-rng: I/O BAR base is zero");
    }
    if base.checked_add(0x40).is_none() {
        return Err("virtio-rng: I/O BAR wraps port space");
    }
    Ok(base)
}

fn disable_pci_io_bus_master(bus: u8, device: u8, function: u8) {
    let command = pci_read16(bus, device, function, PCI_COMMAND_OFFSET);
    let desired = command & !(PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER);
    if desired != command {
        pci_write16(bus, device, function, PCI_COMMAND_OFFSET, desired);
    }
}

fn reset_virtio_device(io_base: u16, bus: u8, device: u8, function: u8) {
    write8(io_base, VIRTIO_PCI_DEVICE_STATUS, 0);
    disable_pci_io_bus_master(bus, device, function);
}

fn find_virtio_rng() -> Result<PciDevice, &'static str> {
    let mut saw_rejected = false;
    for bus_raw in 0..=255u16 {
        let bus = bus_raw as u8;
        for device in 0..32u8 {
            let vendor0 = pci_read16(bus, device, 0, 0x00);
            if vendor0 == PCI_NO_VENDOR {
                continue;
            }
            let header_type = pci_read8(bus, device, 0, PCI_HEADER_TYPE_OFFSET);
            let functions: u8 = if header_type & 0x80 != 0 { 8 } else { 1 };
            for function in 0..functions {
                let vendor = if function == 0 {
                    vendor0
                } else {
                    pci_read16(bus, device, function, 0x00)
                };
                if vendor == PCI_NO_VENDOR || vendor != PCI_VENDOR_ID {
                    continue;
                }
                let device_id = pci_read16(bus, device, function, 0x02);
                if device_id != PCI_DEVICE_VIRTIO_RNG_LEGACY {
                    continue;
                }
                let bar0 = pci_read32(bus, device, function, PCI_BAR0_OFFSET);
                if bar0 & 1 == 0 {
                    // Skip malformed legacy candidates and keep scanning for a usable device.
                    disable_pci_io_bus_master(bus, device, function);
                    saw_rejected = true;
                    continue;
                }
                match legacy_io_bar(bus, device, function) {
                    Ok(io_base) => {
                        return Ok(PciDevice {
                            bus,
                            device,
                            function,
                            io_base,
                        });
                    }
                    Err(_) => {
                        disable_pci_io_bus_master(bus, device, function);
                        saw_rejected = true;
                        continue;
                    }
                }
            }
        }
    }
    if saw_rejected {
        Err("virtio-rng: no usable legacy I/O virtio RNG device")
    } else {
        Err("virtio-rng: no virtio RNG device found")
    }
}

fn disable_msix(bus: u8, device: u8, function: u8) {
    let status = pci_read16(bus, device, function, PCI_STATUS_OFFSET);
    if status & PCI_STATUS_CAPABILITIES == 0 {
        return;
    }
    let raw_pointer = pci_read8(bus, device, function, PCI_CAPABILITIES_POINTER_OFFSET);
    let mut pointer = raw_pointer & !0x03;
    let mut hops = 0u8;
    while raw_pointer != 0 && (0x40..=0xFC).contains(&pointer) && hops < 48 {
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
    let command = pci_read16(bus, device, function, PCI_COMMAND_OFFSET);
    let desired = command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER;
    if desired != command {
        pci_write16(bus, device, function, PCI_COMMAND_OFFSET, desired);
    }
}

fn align_up_4096(value: usize) -> Option<usize> {
    value.checked_add(4095).map(|aligned| aligned & !4095)
}

#[derive(Debug, Clone, Copy)]
struct VirtioRng {
    present: bool,
    faulted: bool,
    bus: u8,
    device: u8,
    function: u8,
    io_base: u16,
    queue_num: u16,
    avail_off: usize,
    used_off: usize,
    avail_idx: u16,
    last_used_idx: u16,
}

const EMPTY_VIRTIO: VirtioRng = VirtioRng {
    present: false,
    faulted: false,
    bus: 0,
    device: 0,
    function: 0,
    io_base: 0,
    queue_num: 0,
    avail_off: 0,
    used_off: 0,
    avail_idx: 0,
    last_used_idx: 0,
};

fn init_virtio_rng() -> Result<VirtioRng, &'static str> {
    let pci = find_virtio_rng()?;
    disable_msix(pci.bus, pci.device, pci.function);
    enable_pci_device(pci.bus, pci.device, pci.function);
    match init_virtio_rng_device(pci) {
        Ok(virtio) => Ok(virtio),
        Err(reason) => {
            reset_virtio_device(pci.io_base, pci.bus, pci.device, pci.function);
            Err(reason)
        }
    }
}

fn init_virtio_rng_device(pci: PciDevice) -> Result<VirtioRng, &'static str> {
    let io_base = pci.io_base;
    zero_dma_pool();

    write8(io_base, VIRTIO_PCI_DEVICE_STATUS, 0);
    let mut reset_ok = false;
    let mut spins = 0u32;
    while spins < RESET_SPINS {
        if read8(io_base, VIRTIO_PCI_DEVICE_STATUS) == 0 {
            reset_ok = true;
            break;
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    if !reset_ok {
        return Err("virtio-rng: device reset timed out");
    }
    let _isr = read8(io_base, VIRTIO_PCI_ISR_STATUS);

    write8(io_base, VIRTIO_PCI_DEVICE_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
    write8(
        io_base,
        VIRTIO_PCI_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
    );

    let host_features = read32(io_base, VIRTIO_PCI_HOST_FEATURES);
    if host_features == u32::MAX {
        return Err("virtio-rng: device is not responding");
    }
    write32(io_base, VIRTIO_PCI_GUEST_FEATURES, 0);

    write16(io_base, VIRTIO_PCI_QUEUE_SELECT, 0);
    let queue_num = read16(io_base, VIRTIO_PCI_QUEUE_SIZE);
    let queue_num_usize = usize::from(queue_num);
    if queue_num_usize == 0 || queue_num_usize > MAX_QUEUE_SIZE {
        return Err("virtio-rng: unsupported queue size");
    }

    let desc_bytes = queue_num_usize
        .checked_mul(16)
        .ok_or("virtio-rng: descriptor table size overflow")?;
    let avail_ring_bytes = queue_num_usize
        .checked_mul(2)
        .ok_or("virtio-rng: available ring size overflow")?;
    let avail_bytes = avail_ring_bytes
        .checked_add(6)
        .ok_or("virtio-rng: available ring size overflow")?;
    let used_rel = desc_bytes
        .checked_add(avail_bytes)
        .and_then(align_up_4096)
        .ok_or("virtio-rng: used ring offset overflow")?;
    let used_entry_bytes = queue_num_usize
        .checked_mul(8)
        .ok_or("virtio-rng: used ring size overflow")?;
    let used_end = used_rel
        .checked_add(6)
        .and_then(|value| value.checked_add(used_entry_bytes))
        .ok_or("virtio-rng: used ring end overflow")?;
    if used_end > RING_AREA_BYTES {
        return Err("virtio-rng: queue layout exceeds DMA pool");
    }

    let ring_off = offset_of!(RngDmaPool, ring);
    let avail_off = ring_off
        .checked_add(desc_bytes)
        .ok_or("virtio-rng: available ring offset overflow")?;
    let used_off = ring_off
        .checked_add(used_rel)
        .ok_or("virtio-rng: used ring offset overflow")?;

    let ring_phys = dma_base() as u64;
    if ring_phys & (PAGE_SIZE - 1) != 0 {
        return Err("virtio-rng: DMA pool is not page aligned");
    }
    let pfn = ring_phys / PAGE_SIZE;
    if pfn > u64::from(u32::MAX) {
        return Err("virtio-rng: DMA pool above legacy PFN range");
    }

    // Legacy virtio-pci transport queue granularity is fixed at 4096 bytes; only the PFN
    // register is programmed (GuestPageSize at 0x28 is a virtio-mmio register only).
    write32(io_base, VIRTIO_PCI_QUEUE_ADDRESS, pfn as u32);
    write8(
        io_base,
        VIRTIO_PCI_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );

    let device_status = read8(io_base, VIRTIO_PCI_DEVICE_STATUS);
    if device_status & VIRTIO_STATUS_FAILED != 0 || device_status & VIRTIO_STATUS_DRIVER_OK == 0 {
        return Err("virtio-rng: device failed to start");
    }

    Ok(VirtioRng {
        present: true,
        faulted: false,
        bus: pci.bus,
        device: pci.device,
        function: pci.function,
        io_base,
        queue_num,
        avail_off,
        used_off,
        avail_idx: 0,
        last_used_idx: 0,
    })
}

fn latch_virtio_fault(virtio: &mut VirtioRng) {
    virtio.faulted = true;
    reset_virtio_device(virtio.io_base, virtio.bus, virtio.device, virtio.function);
}

fn virtio_request(
    virtio: &mut VirtioRng,
    out: &mut [u8; RAW_BLOCK_BYTES],
) -> Result<(), &'static str> {
    if !virtio.present {
        return Err("virtio-rng: device not initialized");
    }
    if virtio.faulted {
        return Err("virtio-rng: device faulted");
    }
    let request_len = out.len();
    if request_len == 0 || request_len > MAX_REQUEST_BYTES {
        return Err("virtio-rng: invalid request length");
    }
    let queue_num = usize::from(virtio.queue_num);
    if queue_num == 0 {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: invalid queue state");
    }

    let ring_off = offset_of!(RngDmaPool, ring);
    let data_off = offset_of!(RngDmaPool, data);
    let data_addr = dma_base() as u64 + data_off as u64;

    for index in 0..request_len {
        dma_write_u8(data_off + index, 0);
    }

    let desc_off = ring_off;
    dma_write_u64(desc_off, data_addr);
    dma_write_u32(desc_off + 8, request_len as u32);
    dma_write_u16(desc_off + 12, VIRTQ_DESC_F_WRITE);
    dma_write_u16(desc_off + 14, 0);

    let slot = usize::from(virtio.avail_idx) % queue_num;
    let Some(avail_entry_off) = virtio.avail_off.checked_add(4).and_then(|value| {
        slot.checked_mul(2)
            .and_then(|offset| value.checked_add(offset))
    }) else {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: available ring offset overflow");
    };
    dma_write_u16(avail_entry_off, 0);

    let next_avail = virtio.avail_idx.wrapping_add(1);
    fence(Ordering::SeqCst);
    dma_write_u16(virtio.avail_off + 2, next_avail);
    fence(Ordering::SeqCst);
    virtio.avail_idx = next_avail;

    write16(virtio.io_base, VIRTIO_PCI_QUEUE_NOTIFY, 0);

    let expected_used = virtio.last_used_idx.wrapping_add(1);
    let mut completed = false;
    let mut spins = 0u32;
    while spins < POLL_SPINS {
        let used_idx = dma_read_u16(virtio.used_off + 2);
        if used_idx == expected_used {
            completed = true;
            break;
        }
        if used_idx != virtio.last_used_idx {
            latch_virtio_fault(virtio);
            return Err("virtio-rng: unexpected used index");
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
    if !completed {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: request timed out");
    }

    fence(Ordering::SeqCst);
    let slot = usize::from(virtio.last_used_idx) % queue_num;
    let Some(used_entry_off) = virtio.used_off.checked_add(4).and_then(|value| {
        slot.checked_mul(8)
            .and_then(|offset| value.checked_add(offset))
    }) else {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: used ring offset overflow");
    };
    let id = dma_read_u32(used_entry_off);
    let len = dma_read_u32(used_entry_off + 4);
    let _isr = read8(virtio.io_base, VIRTIO_PCI_ISR_STATUS);
    virtio.last_used_idx = expected_used;

    if id != 0 {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: used ring id mismatch");
    }
    if len != request_len as u32 {
        latch_virtio_fault(virtio);
        return Err("virtio-rng: used ring length mismatch");
    }

    for (index, byte) in out.iter_mut().enumerate() {
        *byte = dma_read_u8(data_off + index);
    }
    Ok(())
}

fn rdrand_u64() -> Option<u64> {
    let mut attempt = 0u32;
    while attempt < RDRAND_RETRIES {
        let value: u64;
        let ok: u8;
        // SAFETY: `RDRAND` is only called after CPUID leaf 1 ECX bit 30 confirmed support;
        // Ring 0 execution is valid and `setc` reads the carry flag produced by `rdrand`.
        unsafe {
            asm!(
                "rdrand {value}",
                "setc {ok}",
                value = out(reg) value,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(value);
        }
        attempt = attempt.saturating_add(1);
    }
    None
}

fn rdrand_block(out: &mut [u8; RAW_BLOCK_BYTES]) -> bool {
    for chunk in out.as_chunks_mut::<8>().0.iter_mut() {
        let Some(value) = rdrand_u64() else {
            return false;
        };
        *chunk = value.to_le_bytes();
    }
    true
}

fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: `RDTSC` is an unprivileged timing read available in Ring 0 with no memory
    // side effects; it does not modify flags.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn pit_counter() -> u16 {
    // Latch channel 0 of the 8254 PIT, then read the latched count low byte first.
    outb(0x43, 0x00);
    let low = u16::from(inb(0x40));
    let high = u16::from(inb(0x40));
    (high << 8) | low
}

fn timer_block(out: &mut [u8; RAW_BLOCK_BYTES], previous: &[u8; 32]) {
    let mut hasher = Sha256::new();
    hasher.update(b"AuxOS-RNG-timer-fallback-v1");
    hasher.update(previous);
    let mut samples = 0u32;
    while samples < 4 {
        let stamp = rdtsc();
        hasher.update(&stamp.to_le_bytes());
        let mut spins = 0u32;
        while spins < 64 {
            core::hint::spin_loop();
            spins = spins.saturating_add(1);
        }
        samples = samples.saturating_add(1);
    }
    hasher.update(&sched::tick_count().to_le_bytes());
    hasher.update(&pit_counter().to_le_bytes());
    hasher.update(&pit_counter().to_le_bytes());
    *out = hasher.finalize();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Rdrand,
    VirtioRng,
    TimerFallback,
}

impl Source {
    const fn name(self) -> &'static str {
        match self {
            Self::Rdrand => "rdrand",
            Self::VirtioRng => "virtio-rng",
            Self::TimerFallback => "timer-fallback",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RngState {
    initialized: bool,
    source: Source,
    rdrand_available: bool,
    pool: [u8; 32],
    counter: u64,
    virtio: VirtioRng,
}

const EMPTY_STATE: RngState = RngState {
    initialized: false,
    source: Source::TimerFallback,
    rdrand_available: false,
    pool: [0; 32],
    counter: 0,
    virtio: EMPTY_VIRTIO,
};

static STATE: SpinLock<RngState> = SpinLock::new(EMPTY_STATE);

/// Initialize the entropy service, probe RDRAND and virtio-rng, and log the selected source.
pub(crate) fn init() {
    let rdrand_capable = arch::rdrand_supported();
    let mut seed = Sha256::new();
    seed.update(b"AuxOS-RNG-init-v1");

    let mut rdrand_ok = false;
    if rdrand_capable {
        let mut raw = [0u8; RAW_BLOCK_BYTES];
        if rdrand_block(&mut raw) {
            seed.update(b"AuxOS-RNG-init-rdrand-v1");
            seed.update(&raw);
            rdrand_ok = true;
        }
    }

    let mut virtio_ok = false;
    let mut virtio_state = EMPTY_VIRTIO;
    if let Ok(mut device) = init_virtio_rng() {
        let mut raw = [0u8; RAW_BLOCK_BYTES];
        if virtio_request(&mut device, &mut raw).is_ok() {
            seed.update(b"AuxOS-RNG-init-virtio-v1");
            seed.update(&raw);
            virtio_ok = true;
            virtio_state = device;
        }
    }

    let hardware_available = rdrand_ok || virtio_ok;
    let source = if rdrand_ok {
        Source::Rdrand
    } else if virtio_ok {
        Source::VirtioRng
    } else {
        Source::TimerFallback
    };
    let pool = if hardware_available {
        seed.finalize()
    } else {
        // Diagnostic-only state; `fill` refuses to serve it as secret material.
        let mut timer_seed = [0u8; RAW_BLOCK_BYTES];
        timer_block(&mut timer_seed, &[0u8; 32]);
        let mut degraded = Sha256::new();
        degraded.update(b"AuxOS-RNG-degraded-diagnostic-v1");
        degraded.update(&timer_seed);
        degraded.finalize()
    };

    {
        let mut state = STATE.lock();
        state.initialized = true;
        state.source = source;
        state.rdrand_available = rdrand_ok;
        state.pool = pool;
        state.counter = 1;
        state.virtio = virtio_state;
    }

    if hardware_available {
        serial_println!(
            "AUXOS_VM_ENTROPY status=ready source={} rdrand={} virtio_rng={}",
            source.name(),
            u8::from(rdrand_ok),
            u8::from(virtio_ok),
        );
    } else {
        serial_println!(
            "AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0"
        );
    }
}

fn try_rdrand_block(state: &mut RngState, raw: &mut [u8; RAW_BLOCK_BYTES]) -> bool {
    if !state.rdrand_available {
        return false;
    }
    if rdrand_block(raw) {
        return true;
    }
    state.rdrand_available = false;
    false
}

fn try_virtio_block(state: &mut RngState, raw: &mut [u8; RAW_BLOCK_BYTES]) -> bool {
    if !state.virtio.present || state.virtio.faulted {
        return false;
    }
    virtio_request(&mut state.virtio, raw).is_ok()
}

fn acquire_block(state: &mut RngState, raw: &mut [u8; RAW_BLOCK_BYTES]) -> bool {
    match state.source {
        Source::Rdrand => {
            if try_rdrand_block(state, raw) {
                return true;
            }
            try_virtio_block(state, raw)
        }
        Source::VirtioRng => {
            if try_virtio_block(state, raw) {
                return true;
            }
            try_rdrand_block(state, raw)
        }
        Source::TimerFallback => false,
    }
}

fn mix_failure_state(state: &mut RngState) {
    let mut hasher = Sha256::new();
    hasher.update(b"AuxOS-RNG-fault-reseed-v1");
    hasher.update(&state.pool);
    hasher.update(&state.counter.to_le_bytes());
    state.pool = hasher.finalize();
    state.counter = state.counter.wrapping_add(1);
}

/// Fill `buf` with kernel entropy from hardware sources, mixed through SHA-256.
///
/// Fails closed with `Err("no_hardware_entropy")` when only the timer fallback
/// is available or when both hardware sources fail; timer material is never
/// returned as secret bytes.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut state = STATE.lock();
    if !state.initialized {
        return Err("rng: entropy service not initialized");
    }
    if state.source == Source::TimerFallback {
        return Err("no_hardware_entropy");
    }

    let mut offset = 0usize;
    while offset < buf.len() {
        let mut raw = [0u8; RAW_BLOCK_BYTES];
        if !acquire_block(&mut state, &mut raw) {
            mix_failure_state(&mut state);
            return Err("no_hardware_entropy");
        }

        let pool = state.pool;
        let counter = state.counter;
        let mut hasher = Sha256::new();
        hasher.update(b"AuxOS-RNG-stream-v1");
        hasher.update(&pool);
        hasher.update(&counter.to_le_bytes());
        hasher.update(&raw);
        let digest = hasher.finalize();

        state.pool = digest;
        state.counter = state.counter.wrapping_add(1);

        let remaining = buf.len() - offset;
        let take = if remaining < digest.len() {
            remaining
        } else {
            digest.len()
        };
        buf[offset..offset + take].copy_from_slice(&digest[..take]);
        offset += take;
    }

    Ok(())
}
