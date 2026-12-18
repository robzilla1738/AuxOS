//! Local APIC periodic timer and cross-core IPI delivery for SMP scheduling.

use core::arch::asm;

use crate::memory;
use crate::paging::LAPIC_PHYS_BASE;

const MSR_APIC_BASE: u32 = 0x1B;
const APIC_BASE_MASK: u64 = 0xFFFF_F000;
const APIC_ENABLE: u64 = 1 << 11;

const LAPIC_EOI: u64 = 0x0B0;
const LAPIC_SVR: u64 = 0x0F0;
const LAPIC_TPR: u64 = 0x080;
const LAPIC_LVT_TIMER: u64 = 0x320;
const LAPIC_TIMER_INIT: u64 = 0x380;
const LAPIC_TIMER_DIVIDE: u64 = 0x3E0;
const LAPIC_ICR_LOW: u64 = 0x300;
const LAPIC_ICR_HIGH: u64 = 0x310;

const SPURIOUS_VECTOR: u32 = 0xFF;
const TIMER_VECTOR: u32 = 32;
const LVT_PERIODIC: u32 = 1 << 17;
const TIMER_DIVIDE_BY_16: u32 = 0x3;
/// Count producing a short (~1 ms) periodic scheduling slice on QEMU LAPIC.
const TIMER_INITIAL_COUNT: u32 = 100_000;
const ICR_DELIVERY_PENDING: u32 = 1 << 12;
const IPI_SPIN_LIMIT: u32 = 2_000_000;

const PIC1_DATA: u16 = 0x21;
const PIC2_DATA: u16 = 0xA1;

/// Timer setup failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimerError {
    UnexpectedApicBase,
    MissingDirectMap,
    IpiTimeout,
}

fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDMSR in Ring 0 reads an architecturally defined MSR without memory side effects.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn write_msr(msr: u32, value: u64) {
    let low = (value & 0xFFFF_FFFF) as u32;
    let high = (value >> 32) as u32;
    // SAFETY: WRMSR in Ring 0 writes an architecturally defined MSR with a valid value.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn lapic_base_virt() -> u64 {
    memory::phys_to_virt(LAPIC_PHYS_BASE)
}

fn lapic_write(offset: u64, value: u32) {
    let ptr = (lapic_base_virt() + offset) as *mut u32;
    // SAFETY: LAPIC MMIO is mapped uncached writable supervisor memory via the direct map;
    // `offset` is an aligned APIC register offset and Ring 0 owns the local LAPIC.
    unsafe { core::ptr::write_volatile(ptr, value) }
}

fn lapic_read(offset: u64) -> u32 {
    let ptr = (lapic_base_virt() + offset) as *const u32;
    // SAFETY: LAPIC MMIO is mapped uncached readable supervisor memory via the direct map;
    // `offset` is an aligned APIC register offset.
    unsafe { core::ptr::read_volatile(ptr) }
}

/// Acknowledge the in-service interrupt at this CPU's local APIC.
pub(crate) fn eoi() {
    lapic_write(LAPIC_EOI, 0);
}

// SAFETY: Ring 0 write to a legacy PIC command/data port; interrupts are disabled during boot
// and the legacy PIC is masked off in favor of the local APIC timer.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: Caller guarantees Ring 0 and valid port access.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn init_local_apic() -> Result<(), TimerError> {
    if !memory::direct_map_active() {
        return Err(TimerError::MissingDirectMap);
    }
    let msr = read_msr(MSR_APIC_BASE);
    let base = msr & APIC_BASE_MASK;
    if base != LAPIC_PHYS_BASE {
        return Err(TimerError::UnexpectedApicBase);
    }
    write_msr(MSR_APIC_BASE, base | APIC_ENABLE);
    lapic_write(LAPIC_TPR, 0);
    lapic_write(LAPIC_SVR, 0x100 | SPURIOUS_VECTOR);
    lapic_write(LAPIC_TIMER_DIVIDE, TIMER_DIVIDE_BY_16);
    lapic_write(LAPIC_LVT_TIMER, LVT_PERIODIC | TIMER_VECTOR);
    lapic_write(LAPIC_TIMER_INIT, TIMER_INITIAL_COUNT);
    Ok(())
}

/// Initialize the BSP local APIC periodic timer after kernel paging is active.
pub(crate) fn init() -> Result<(), TimerError> {
    if !memory::direct_map_active() {
        return Err(TimerError::MissingDirectMap);
    }
    // Mask both legacy 8259 PICs; the LAPIC timer is the only interrupt source.
    // SAFETY: BSP Ring 0 boot owns the legacy PIC data ports with interrupts disabled;
    // writing all-ones to each mask register masks every PIC IRQ line.
    unsafe {
        outb(PIC1_DATA, 0xFF);
        outb(PIC2_DATA, 0xFF);
    }
    init_local_apic()
}

/// Initialize the local APIC timer on an application processor.
pub(crate) fn init_ap() -> Result<(), TimerError> {
    init_local_apic()
}

/// Write the xAPIC ICR for a fixed destination AP and wait (bounded) for acceptance.
pub(crate) fn send_lapic_ipi(target_apic_id: u32, icr_low: u32) -> Result<(), TimerError> {
    let mut spins = 0u32;
    while lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_PENDING != 0 {
        core::hint::spin_loop();
        spins += 1;
        if spins >= IPI_SPIN_LIMIT {
            return Err(TimerError::IpiTimeout);
        }
    }
    lapic_write(LAPIC_ICR_HIGH, target_apic_id << 24);
    lapic_write(LAPIC_ICR_LOW, icr_low);
    let mut spins = 0u32;
    while lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_PENDING != 0 {
        core::hint::spin_loop();
        spins += 1;
        if spins >= IPI_SPIN_LIMIT {
            return Err(TimerError::IpiTimeout);
        }
    }
    Ok(())
}

/// Send a fixed-delivery IPI (vector only, edge-triggered) to `target_apic_id`.
pub(crate) fn send_fixed_ipi(target_apic_id: u32, vector: u8) -> Result<(), TimerError> {
    send_lapic_ipi(target_apic_id, u32::from(vector) | (1 << 14))
}
