//! x86-64 SMP discovery, ACPI MADT parsing, AP bring-up, cross-core IPIs, TLB shootdown,
//! and bounded synchronization for AuxOS `SMP`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use auxos_kernel_ipc::{
    BootstrapGrant, Bounds, Generation, Handle, KernelAuthority, ObjectKind as IpcObjectKind,
    Operation, Outcome, Rights, SlotIndex, TaskId, TransferMode,
};
use auxos_kernel_memory::PagePermissions;
use auxos_kernel_smp::{
    ExpectedDecision, SCRIPT, SCRIPT_LEN, ScriptHandle, ScriptKind, ScriptMode, ScriptOp,
};

use crate::arch::{self, MAX_CPUS, VECTOR_TLB_SHOOTDOWN};
use crate::memory::{self, MAX_PHYS_BYTES};
use crate::paging::{self, LAPIC_PHYS_BASE};
use crate::sched;
use crate::serial_println;
use crate::sync::SpinLock;
use crate::timer;

/// Low-memory physical trampoline page used by INIT-SIPI-SIPI AP startup.
const AP_TRAMPOLINE_PHYS: u64 = 0x8000;
/// Low-memory physical real/protected-mode bootstrap stack page (top at 0x8000).
const AP_BOOT_STACK_PHYS: u64 = 0x7000;
/// Fixed low-memory boot parameter block read by the real-mode trampoline.
const AP_BOOT_INFO_PHYS: u64 = 0x8F00;
const AP_BOOT_CR3_OFFSET: u64 = 0x00;
const AP_BOOT_STACK_OFFSET: u64 = 0x08;
const AP_BOOT_CPU_OFFSET: u64 = 0x10;
const AP_BOOT_ENTRY_OFFSET: u64 = 0x18;
const AP_GDT_PHYS: u64 = 0x8E00;
const AP_GDTR_PHYS: u64 = 0x8DF0;
/// AP idle kernel stacks in `.bss` (16 KiB each).
const AP_STACK_SIZE: usize = 16 * 1024;
const AP_DELAY_SPINS: u32 = 200_000;
const AP_ONLINE_SPIN_LIMIT: u32 = 20_000_000;
const TLB_SPIN_LIMIT: u32 = 20_000_000;
const AP_COMMAND_SPIN_LIMIT: u32 = 400_000_000;
const PROBE_VA: u64 = 0xFFFF_9000_0000_1000;
const PROBE_OLD_VALUE: u8 = 0x41;
const PROBE_NEW_VALUE: u8 = 0x42;
const AP_CMD_NONE: u32 = 0;
const AP_CMD_TLB_OLD: u32 = 1;
const AP_CMD_TLB_NEW: u32 = 2;
const AP_CMD_PTE_ABSENT: u32 = 3;
const AP_CMD_AUTH: u32 = 4;
const AP_CMD_FINISH: u32 = 5;

#[repr(C, align(16))]
struct AlignedStack([u8; AP_STACK_SIZE]);

static mut AP_STACKS: [AlignedStack; MAX_CPUS] =
    [const { AlignedStack([0; AP_STACK_SIZE]) }; MAX_CPUS];
static CPU_APIC_IDS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static CPU_COUNT: AtomicUsize = AtomicUsize::new(0);
static CPU_ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static CPU_SMEP: AtomicBool = AtomicBool::new(false);
static CPU_SMAP: AtomicBool = AtomicBool::new(false);
static TLB_LOCK: SpinLock<()> = SpinLock::new(());
static TLB_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static TLB_ADDRESS: AtomicU64 = AtomicU64::new(0);
static TLB_ACK: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static AP_WORK_PENDING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static AP_WORK_ACTIVE: AtomicBool = AtomicBool::new(false);
static AP_WORK_DONE: AtomicBool = AtomicBool::new(false);
static AP_CMD: AtomicU32 = AtomicU32::new(AP_CMD_NONE);
static AP_ARG: AtomicU64 = AtomicU64::new(0);
static AP_ACK: AtomicU32 = AtomicU32::new(0);
static AP_RESULT: AtomicU64 = AtomicU64::new(0);
static AUTH_DECISIONS: AtomicU32 = AtomicU32::new(0);
static AUTH_MISMATCHES: AtomicU32 = AtomicU32::new(0);

struct AuthorityState {
    authority: Option<KernelAuthority>,
    next_step: usize,
}

static AUTH_STATE: SpinLock<AuthorityState> = SpinLock::new(AuthorityState {
    authority: None,
    next_step: 0,
});

/// Structured SMP discovery/bring-up/synchronization failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmpError {
    MissingDirectMap,
    InvalidRsdp,
    InvalidAcpi,
    MissingMadt,
    UnsupportedApic,
    NoLocalApic,
    TooManyCpus,
    TrampolineTooLarge,
    IpiTimeout,
    ApTimeout,
    ApOnlineMismatch,
    PageMap,
    TlbTimeout,
    ModelInit,
    AuthorityMismatch,
    Scheduler,
    FrameLeak,
    Probe,
    ApCommandTimeout,
}

impl SmpError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDirectMap => "missing_direct_map",
            Self::InvalidRsdp => "invalid_rsdp",
            Self::InvalidAcpi => "invalid_acpi",
            Self::MissingMadt => "missing_madt",
            Self::UnsupportedApic => "unsupported_apic",
            Self::NoLocalApic => "no_local_apic",
            Self::TooManyCpus => "too_many_cpus",
            Self::TrampolineTooLarge => "trampoline_too_large",
            Self::IpiTimeout => "ipi_timeout",
            Self::ApTimeout => "ap_timeout",
            Self::ApOnlineMismatch => "ap_online_mismatch",
            Self::PageMap => "page_map",
            Self::TlbTimeout => "tlb_timeout",
            Self::ModelInit => "model_init",
            Self::AuthorityMismatch => "authority_mismatch",
            Self::Scheduler => "scheduler",
            Self::FrameLeak => "frame_leak",
            Self::Probe => "probe",
            Self::ApCommandTimeout => "ap_command_timeout",
        }
    }
}

// SAFETY: The AP trampoline is copied verbatim into low physical page 0x8000 and executed by
// a freshly reset AP in real mode, then transitions it through 32-bit protected mode into
// 64-bit long mode with the kernel PML4 loaded from the fixed boot parameter block. Relative
// label differences stay valid across the copy; absolute kernel addresses are read only from
// the boot parameter block after paging is active.
core::arch::global_asm!(
    r#"
.pushsection .text.ap, "ax"
.global auxos_ap_trampoline_start
.global auxos_ap_trampoline_end
.code16
auxos_ap_trampoline_start:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x8000
    lgdt [0x8DF0]
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, 0x8F00
    mov eax, [eax]
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x900
    wrmsr
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    push 0x0008
    push 0x8100
    .byte 0xcb

.org 0x100
.code32
2:
    mov eax, cr0
    or eax, 0x80010000
    mov cr0, eax
    push 0x0018
    push 0x8180
    retf

.org 0x180
.code64
3:
    mov ax, 0x20
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov eax, 0x8F08
    mov rsp, [rax]
    mov eax, 0x8F10
    mov rdi, [rax]
    mov eax, 0x8F18
    mov rax, [rax]
    jmp rax
.global auxos_ap_trampoline_end
auxos_ap_trampoline_end:
.code64
.popsection
"#
);

// SAFETY: Defined by the `global_asm!` block above; symbols bracket the copied trampoline.
unsafe extern "C" {
    static auxos_ap_trampoline_start: u8;
    static auxos_ap_trampoline_end: u8;
}

fn phys_read_u8(addr: u64) -> Option<u8> {
    if addr >= MAX_PHYS_BYTES {
        return None;
    }
    let ptr = memory::phys_to_virt(addr) as *const u8;
    // SAFETY: `addr` lies inside the active 4 GiB kernel physical direct map and is read-only.
    Some(unsafe { core::ptr::read_volatile(ptr) })
}

fn phys_read_u32(addr: u64) -> Option<u32> {
    let mut bytes = [0u8; 4];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = phys_read_u8(addr.checked_add(index as u64)?)?;
    }
    Some(u32::from_le_bytes(bytes))
}

fn phys_read_u64(addr: u64) -> Option<u64> {
    let low = u64::from(phys_read_u32(addr)?);
    let high = u64::from(phys_read_u32(addr.checked_add(4)?)?);
    Some((high << 32) | low)
}

fn phys_write_u64(addr: u64, value: u64) {
    let ptr = memory::phys_to_virt(addr) as *mut u64;
    // SAFETY: `addr` is inside the active direct map and uniquely reserved for AP boot info.
    unsafe {
        core::ptr::write_volatile(ptr, value);
    }
}

fn phys_checksum_ok(addr: u64, len: u32) -> Option<bool> {
    if len == 0 || u64::from(len) > MAX_PHYS_BYTES || addr > MAX_PHYS_BYTES - u64::from(len) {
        return None;
    }
    let mut sum = 0u8;
    for offset in 0..len {
        sum = sum.wrapping_add(phys_read_u8(addr.checked_add(u64::from(offset))?)?);
    }
    Some(sum == 0)
}

fn table_signature_matches(addr: u64, signature: &[u8]) -> Option<bool> {
    for (offset, expected) in signature.iter().enumerate() {
        if phys_read_u8(addr.checked_add(offset as u64)?)? != *expected {
            return Some(false);
        }
    }
    Some(true)
}

fn find_madt_table(rsdp: u64) -> Result<(u64, u32), SmpError> {
    if !table_signature_matches(rsdp, b"RSD PTR ").ok_or(SmpError::InvalidRsdp)? {
        return Err(SmpError::InvalidRsdp);
    }
    if !phys_checksum_ok(rsdp, 20).ok_or(SmpError::InvalidRsdp)? {
        return Err(SmpError::InvalidRsdp);
    }
    let revision = phys_read_u8(rsdp.checked_add(15).ok_or(SmpError::InvalidRsdp)?)
        .ok_or(SmpError::InvalidRsdp)?;
    let (root_addr, root_xsdt) = if revision >= 2 {
        let length = phys_read_u32(rsdp.checked_add(20).ok_or(SmpError::InvalidRsdp)?)
            .ok_or(SmpError::InvalidRsdp)?;
        if !(36..=4096).contains(&length)
            || !phys_checksum_ok(rsdp, length).ok_or(SmpError::InvalidRsdp)?
        {
            return Err(SmpError::InvalidRsdp);
        }
        let xsdt = phys_read_u64(rsdp.checked_add(24).ok_or(SmpError::InvalidRsdp)?)
            .ok_or(SmpError::InvalidRsdp)?;
        (xsdt, true)
    } else {
        let rsdt = u64::from(
            phys_read_u32(rsdp.checked_add(16).ok_or(SmpError::InvalidRsdp)?)
                .ok_or(SmpError::InvalidRsdp)?,
        );
        (rsdt, false)
    };
    if root_addr == 0 {
        return Err(SmpError::InvalidAcpi);
    }
    let root_sig = if root_xsdt { b"XSDT" } else { b"RSDT" };
    if !table_signature_matches(root_addr, root_sig).ok_or(SmpError::InvalidAcpi)? {
        return Err(SmpError::InvalidAcpi);
    }
    let root_len = phys_read_u32(root_addr.checked_add(4).ok_or(SmpError::InvalidAcpi)?)
        .ok_or(SmpError::InvalidAcpi)?;
    if !(36..=65536).contains(&root_len)
        || !phys_checksum_ok(root_addr, root_len).ok_or(SmpError::InvalidAcpi)?
    {
        return Err(SmpError::InvalidAcpi);
    }
    let entry_size = if root_xsdt { 8u64 } else { 4u64 };
    let entries = u64::from((root_len - 36) / entry_size as u32);
    let mut index = 0u64;
    while index < entries {
        let entry_addr = root_addr
            .checked_add(36 + index * entry_size)
            .ok_or(SmpError::InvalidAcpi)?;
        let table_addr = if root_xsdt {
            phys_read_u64(entry_addr).ok_or(SmpError::InvalidAcpi)?
        } else {
            u64::from(phys_read_u32(entry_addr).ok_or(SmpError::InvalidAcpi)?)
        };
        if table_addr != 0
            && table_signature_matches(table_addr, b"APIC").ok_or(SmpError::InvalidAcpi)?
        {
            let len = phys_read_u32(table_addr.checked_add(4).ok_or(SmpError::InvalidAcpi)?)
                .ok_or(SmpError::InvalidAcpi)?;
            if !(44..=65536).contains(&len)
                || !phys_checksum_ok(table_addr, len).ok_or(SmpError::InvalidAcpi)?
            {
                return Err(SmpError::InvalidAcpi);
            }
            return Ok((table_addr, len));
        }
        index += 1;
    }
    Err(SmpError::MissingMadt)
}

fn add_unique_id(ids: &mut [u32; MAX_CPUS], count: &mut usize, id: u32) -> Result<(), SmpError> {
    let mut index = 0usize;
    while index < *count {
        if ids[index] == id {
            return Ok(());
        }
        index += 1;
    }
    if *count >= MAX_CPUS {
        return Err(SmpError::TooManyCpus);
    }
    ids[*count] = id;
    *count += 1;
    Ok(())
}

fn parse_madt(rsdp: u64, bsp_apic_id: u32) -> Result<([u32; MAX_CPUS], usize), SmpError> {
    let (madt, len) = find_madt_table(rsdp)?;
    let lapic_addr = phys_read_u32(madt.checked_add(36).ok_or(SmpError::InvalidAcpi)?)
        .ok_or(SmpError::InvalidAcpi)?;
    let mut lapic_base = u64::from(lapic_addr);
    let mut ids = [0u32; MAX_CPUS];
    let mut count = 0usize;
    let mut offset = 44u32;
    while offset.saturating_add(2) <= len {
        let entry_addr = madt
            .checked_add(u64::from(offset))
            .ok_or(SmpError::InvalidAcpi)?;
        let entry_type = phys_read_u8(entry_addr).ok_or(SmpError::InvalidAcpi)?;
        let entry_len = u32::from(
            phys_read_u8(entry_addr.checked_add(1).ok_or(SmpError::InvalidAcpi)?)
                .ok_or(SmpError::InvalidAcpi)?,
        );
        if entry_len < 2 || offset.checked_add(entry_len).ok_or(SmpError::InvalidAcpi)? > len {
            return Err(SmpError::InvalidAcpi);
        }
        match entry_type {
            0 => {
                if entry_len < 8 {
                    return Err(SmpError::InvalidAcpi);
                }
                let apic_id = u32::from(
                    phys_read_u8(entry_addr.checked_add(3).ok_or(SmpError::InvalidAcpi)?)
                        .ok_or(SmpError::InvalidAcpi)?,
                );
                let flags = phys_read_u32(entry_addr.checked_add(4).ok_or(SmpError::InvalidAcpi)?)
                    .ok_or(SmpError::InvalidAcpi)?;
                if flags & 1 != 0 {
                    add_unique_id(&mut ids, &mut count, apic_id)?;
                }
            }
            5 => {
                if entry_len < 12 {
                    return Err(SmpError::InvalidAcpi);
                }
                lapic_base = u64::from(
                    phys_read_u32(entry_addr.checked_add(4).ok_or(SmpError::InvalidAcpi)?)
                        .ok_or(SmpError::InvalidAcpi)?,
                );
            }
            9 => {
                if entry_len < 16 {
                    return Err(SmpError::InvalidAcpi);
                }
                let x2apic_id =
                    phys_read_u32(entry_addr.checked_add(4).ok_or(SmpError::InvalidAcpi)?)
                        .ok_or(SmpError::InvalidAcpi)?;
                let flags = phys_read_u32(entry_addr.checked_add(8).ok_or(SmpError::InvalidAcpi)?)
                    .ok_or(SmpError::InvalidAcpi)?;
                if flags & 1 != 0 {
                    if x2apic_id > 255 {
                        return Err(SmpError::UnsupportedApic);
                    }
                    add_unique_id(&mut ids, &mut count, x2apic_id)?;
                }
            }
            _ => {}
        }
        offset += entry_len;
    }
    if lapic_base != LAPIC_PHYS_BASE {
        return Err(SmpError::UnsupportedApic);
    }
    if count == 0 {
        return Err(SmpError::NoLocalApic);
    }
    let mut found_bsp = false;
    let mut index = 0usize;
    while index < count {
        if ids[index] == bsp_apic_id {
            found_bsp = true;
            break;
        }
        index += 1;
    }
    if !found_bsp {
        return Err(SmpError::NoLocalApic);
    }
    // Place BSP at logical CPU 0 and sort discovered APs deterministically by APIC ID.
    let mut ordered = [0u32; MAX_CPUS];
    ordered[0] = bsp_apic_id;
    let mut out = 1usize;
    let mut next = 0usize;
    while next < count {
        if ids[next] != bsp_apic_id {
            let id = ids[next];
            let mut pos = out;
            while pos > 1 && ordered[pos - 1] > id {
                ordered[pos] = ordered[pos - 1];
                pos -= 1;
            }
            ordered[pos] = id;
            out += 1;
        }
        next += 1;
    }
    Ok((ordered, count))
}

/// Current logical CPU index derived from the architectural initial APIC ID.
pub(crate) fn current_cpu_index() -> usize {
    let count = CPU_COUNT.load(Ordering::Acquire);
    if count <= 1 {
        return 0;
    }
    let apic_id = arch::initial_apic_id();
    let mut index = 0usize;
    while index < count {
        if CPU_APIC_IDS[index].load(Ordering::Acquire) == apic_id {
            return index;
        }
        index += 1;
    }
    0
}

/// Number of discovered CPUs (BSP included).
pub(crate) fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Acquire)
}

/// Number of CPUs marked online (including BSP once bring-up completes).
pub(crate) fn online_count() -> usize {
    let count = cpu_count();
    let mut online = 0usize;
    let mut index = 0usize;
    while index < count {
        if CPU_ONLINE[index].load(Ordering::Acquire) {
            online += 1;
        }
        index += 1;
    }
    online
}

/// Physical APIC ID of logical CPU `cpu`.
pub(crate) fn apic_id(cpu: usize) -> u32 {
    CPU_APIC_IDS[cpu].load(Ordering::Acquire)
}

fn delay_spins(iterations: u32) {
    let mut remaining = iterations;
    while remaining > 0 {
        core::hint::spin_loop();
        remaining -= 1;
    }
}

fn ap_stack_top(cpu: usize) -> u64 {
    // SAFETY: `cpu` is below MAX_CPUS and the static array lives for the kernel lifetime.
    let base = core::ptr::addr_of_mut!(AP_STACKS) as u64;
    base + ((cpu + 1) * AP_STACK_SIZE) as u64
}

fn copy_trampoline() -> Result<(), SmpError> {
    let start = &raw const auxos_ap_trampoline_start as u64;
    let end = &raw const auxos_ap_trampoline_end as u64;
    let len = end.checked_sub(start).ok_or(SmpError::TrampolineTooLarge)?;
    let max_len = AP_BOOT_INFO_PHYS - AP_TRAMPOLINE_PHYS;
    if len == 0 || len > max_len {
        return Err(SmpError::TrampolineTooLarge);
    }
    let dst = memory::phys_to_virt(AP_TRAMPOLINE_PHYS) as *mut u8;
    // SAFETY: Source is immutable `.text.ap`; destination is the reserved low AP trampoline
    // page via the active direct map and `len <= max_len` fits before boot info.
    unsafe {
        core::ptr::copy_nonoverlapping(start as *const u8, dst, len as usize);
    }
    Ok(())
}

fn map_low_page(vaddr: u64, paddr: u64, permissions: PagePermissions) -> Result<(), SmpError> {
    paging::map_low_trampoline_page(vaddr, paddr, permissions).map_err(|_| SmpError::PageMap)
}

fn cleanup_low_mapping() -> Result<(), SmpError> {
    let _ = paging::clear_low_trampoline_leaf(AP_BOOT_STACK_PHYS).map_err(|_| SmpError::PageMap)?;
    let _ = paging::clear_low_trampoline_leaf(AP_TRAMPOLINE_PHYS).map_err(|_| SmpError::PageMap)?;
    shootdown_page(AP_BOOT_STACK_PHYS)?;
    shootdown_page(AP_TRAMPOLINE_PHYS)?;
    paging::release_low_trampoline_table().map_err(|_| SmpError::PageMap)
}

fn start_aps(count: usize) -> Result<(), SmpError> {
    if count <= 1 {
        return Ok(());
    }
    if !memory::direct_map_active() {
        return Err(SmpError::MissingDirectMap);
    }
    copy_trampoline()?;
    map_low_page(
        AP_BOOT_STACK_PHYS,
        AP_BOOT_STACK_PHYS,
        PagePermissions::KERNEL_DATA,
    )?;
    map_low_page(
        AP_TRAMPOLINE_PHYS,
        AP_TRAMPOLINE_PHYS,
        PagePermissions {
            writable: true,
            user: false,
            executable: true,
            uncached: false,
        },
    )?;
    let kernel_cr3 = paging::kernel_pml4();
    let boot_info = memory::phys_to_virt(AP_BOOT_INFO_PHYS);
    // SAFETY: Boot info block lies in the direct-mapped trampoline page and is written before
    // each AP is released by INIT/SIPI while previous APs have already acknowledged online.
    unsafe {
        core::ptr::write_bytes(boot_info as *mut u8, 0, 0x100);
    }
    let entry_addr = auxos_ap_entry as *const () as usize as u64;
    let gdt = [
        0x0000_0000_0000_0000u64,
        0x00CF_9A00_0000_FFFFu64,
        0x00CF_9200_0000_FFFFu64,
        0x00AF_9A00_0000_FFFFu64,
        0x00CF_9200_0000_FFFFu64,
    ];
    let mut index = 0usize;
    while index < gdt.len() {
        phys_write_u64(AP_GDT_PHYS + (index as u64) * 8, gdt[index]);
        index += 1;
    }
    phys_write_u64(AP_GDTR_PHYS, (AP_GDT_PHYS << 16) | 0x27);
    phys_write_u64(AP_BOOT_INFO_PHYS + AP_BOOT_CR3_OFFSET, kernel_cr3);
    phys_write_u64(AP_BOOT_INFO_PHYS + AP_BOOT_ENTRY_OFFSET, entry_addr);
    let mut cpu = 1usize;
    while cpu < count {
        let target_apic = apic_id(cpu);
        let stack_top = ap_stack_top(cpu);
        phys_write_u64(AP_BOOT_INFO_PHYS + AP_BOOT_STACK_OFFSET, stack_top);
        phys_write_u64(AP_BOOT_INFO_PHYS + AP_BOOT_CPU_OFFSET, cpu as u64);
        timer::send_lapic_ipi(target_apic, 0x0000_4500).map_err(|_| SmpError::IpiTimeout)?;
        delay_spins(AP_DELAY_SPINS);
        timer::send_lapic_ipi(target_apic, 0x0000_0608).map_err(|_| SmpError::IpiTimeout)?;
        delay_spins(AP_DELAY_SPINS);
        let mut spins = 0u32;
        while !CPU_ONLINE[cpu].load(Ordering::Acquire) {
            if spins == 0 {
                // Retry SIPI once if the AP did not start on the first attempt.
            } else if spins == AP_ONLINE_SPIN_LIMIT / 4 || spins == AP_ONLINE_SPIN_LIMIT / 2 {
                let _ = timer::send_lapic_ipi(target_apic, 0x0000_0608);
            }
            core::hint::spin_loop();
            spins += 1;
            if spins >= AP_ONLINE_SPIN_LIMIT {
                return Err(SmpError::ApTimeout);
            }
        }
        cpu += 1;
    }
    cleanup_low_mapping()?;
    Ok(())
}

/// Initialize SMP topology from ACPI, bring up all discovered APs, and clean up low mapping.
pub(crate) fn init(rsdp_addr: u64, smep: bool, smap: bool) -> Result<usize, SmpError> {
    if !memory::direct_map_active() {
        return Err(SmpError::MissingDirectMap);
    }
    let bsp_apic = arch::initial_apic_id();
    let (ids, count) = parse_madt(rsdp_addr, bsp_apic)?;
    let mut index = 0usize;
    while index < count {
        CPU_APIC_IDS[index].store(ids[index], Ordering::Release);
        index += 1;
    }
    CPU_SMEP.store(smep, Ordering::Release);
    CPU_SMAP.store(smap, Ordering::Release);
    CPU_COUNT.store(count, Ordering::Release);
    CPU_ONLINE[0].store(true, Ordering::Release);
    serial_println!(
        "AUXOS_SMP_TOPOLOGY cores={} bsp_apic_id={}",
        count,
        bsp_apic
    );
    start_aps(count)?;
    let online = online_count();
    if online != count {
        return Err(SmpError::ApOnlineMismatch);
    }
    serial_println!(
        "AUXOS_SMP_BRINGUP status=pass cores={} online={} low_trampoline_unmapped=1",
        count,
        online
    );
    Ok(count)
}

/// AP entry after long-mode transition; initializes per-CPU tables/APIC then idles.
#[unsafe(no_mangle)]
extern "C" fn auxos_ap_entry(cpu: usize) -> ! {
    if cpu == 0 || cpu >= MAX_CPUS || apic_id(cpu) != arch::initial_apic_id() {
        serial_println!("AUXOS_SMP_FAIL reason=ap_identity_mismatch cpu={}", cpu);
        crate::serial::halt_forever();
    }
    // SAFETY: AP runs Ring 0 with interrupts disabled on its dedicated AP stack after the
    // trampoline loaded the kernel PML4 and PAE/long mode; `cpu` is in range.
    unsafe {
        arch::init_ap_cpu(cpu);
        arch::enable_write_protect_and_user_protections(
            CPU_SMEP.load(Ordering::Acquire),
            CPU_SMAP.load(Ordering::Acquire),
        );
    }
    if timer::init_ap().is_err() {
        serial_println!("AUXOS_SMP_FAIL reason=ap_timer_init cpu={}", cpu);
        crate::serial::halt_forever();
    }
    CPU_ONLINE[cpu].store(true, Ordering::Release);
    crate::sched::ap_scheduler_loop(cpu)
}

/// Invalidate one page across all online CPUs and wait for acknowledgement quiescence.
pub(crate) fn shootdown_page(vaddr: u64) -> Result<(), SmpError> {
    let current = current_cpu_index();
    let _guard = TLB_LOCK.lock();
    TLB_ADDRESS.store(vaddr, Ordering::Relaxed);
    let sequence = TLB_SEQUENCE.fetch_add(1, Ordering::Release) + 1;
    paging::invlpg(vaddr);
    let count = cpu_count();
    let mut cpu = 0usize;
    while cpu < count {
        if cpu != current && CPU_ONLINE[cpu].load(Ordering::Acquire) {
            timer::send_fixed_ipi(apic_id(cpu), VECTOR_TLB_SHOOTDOWN as u8)
                .map_err(|_| SmpError::IpiTimeout)?;
        }
        cpu += 1;
    }
    let mut spins = 0u32;
    loop {
        let mut all_acked = true;
        let mut cpu = 0usize;
        while cpu < count {
            if cpu != current
                && CPU_ONLINE[cpu].load(Ordering::Acquire)
                && TLB_ACK[cpu].load(Ordering::Acquire) < sequence
            {
                all_acked = false;
            }
            cpu += 1;
        }
        if all_acked {
            return Ok(());
        }
        core::hint::spin_loop();
        spins += 1;
        if spins >= TLB_SPIN_LIMIT {
            return Err(SmpError::TlbTimeout);
        }
    }
}

/// Handle a cross-core TLB shootdown IPI on the receiving CPU.
pub(crate) fn handle_tlb_ipi() {
    let cpu = current_cpu_index();
    let sequence = TLB_SEQUENCE.load(Ordering::Acquire);
    let address = TLB_ADDRESS.load(Ordering::Relaxed);
    paging::invlpg(address);
    TLB_ACK[cpu].store(sequence, Ordering::Release);
    timer::eoi();
}

fn script_handle(handle: ScriptHandle) -> Handle {
    Handle {
        slot: SlotIndex(handle.slot),
        generation: Generation(handle.generation),
    }
}

fn script_operation(op: ScriptOp) -> Operation {
    match op {
        ScriptOp::IssueRoot { task, kind, rights } => Operation::IssueRoot {
            target_task: TaskId(task),
            kind: match kind {
                ScriptKind::Memory => IpcObjectKind::Memory,
                ScriptKind::Endpoint => IpcObjectKind::Endpoint,
            },
            rights: Rights::from_bits(rights),
        },
        ScriptOp::CreateTask {
            parent,
            budget_limit,
            bootstrap_source,
            bootstrap_rights,
        } => Operation::CreateTask {
            parent: TaskId(parent),
            budget_limit,
            bootstrap: bootstrap_source.map(|source| BootstrapGrant {
                source: script_handle(source),
                rights: Rights::from_bits(bootstrap_rights),
            }),
        },
        ScriptOp::Derive {
            task,
            source,
            rights,
        } => Operation::Derive {
            task: TaskId(task),
            source: script_handle(source),
            new_rights: Rights::from_bits(rights),
        },
        ScriptOp::Send {
            sender,
            endpoint,
            payload,
            mode,
        } => Operation::Send {
            sender: TaskId(sender),
            endpoint: script_handle(endpoint),
            payload: script_handle(payload),
            mode: match mode {
                ScriptMode::Copy => TransferMode::Copy,
                ScriptMode::Move => TransferMode::Move,
            },
        },
        ScriptOp::Revoke { task, handle } => Operation::Revoke {
            task: TaskId(task),
            handle: script_handle(handle),
        },
        ScriptOp::Receive { receiver, endpoint } => Operation::Receive {
            receiver: TaskId(receiver),
            endpoint: script_handle(endpoint),
        },
        ScriptOp::Admit {
            task,
            handle,
            rights,
            cost,
        } => Operation::Admit {
            task: TaskId(task),
            handle: script_handle(handle),
            required: Rights::from_bits(rights),
            cost,
        },
        ScriptOp::ReclaimRevoked => Operation::ReclaimRevoked,
        ScriptOp::KillTask { task } => Operation::KillTask { task: TaskId(task) },
        ScriptOp::ReclaimTask { task } => Operation::ReclaimTask { task: TaskId(task) },
    }
}

fn outcome_tag(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::TaskCreated { .. } => "TaskCreated",
        Outcome::TaskKilled { .. } => "TaskKilled",
        Outcome::TaskReclaimed { .. } => "TaskReclaimed",
        Outcome::RootIssued { .. } => "RootIssued",
        Outcome::Derived { .. } => "Derived",
        Outcome::Copied { .. } => "Copied",
        Outcome::Moved { .. } => "Moved",
        Outcome::HandleClosed { .. } => "HandleClosed",
        Outcome::TransferQueued { .. } => "TransferQueued",
        Outcome::TransferReceived { .. } => "TransferReceived",
        Outcome::TransferRejectedRevoked { .. } => "TransferRejectedRevoked",
        Outcome::TransferCancelled { .. } => "TransferCancelled",
        Outcome::Admitted { .. } => "Admitted",
        Outcome::Revoked { .. } => "Revoked",
        Outcome::RevocationsReclaimed { .. } => "RevocationsReclaimed",
        Outcome::BudgetReserved { .. } => "BudgetReserved",
        Outcome::BudgetSpent { .. } => "BudgetSpent",
        Outcome::BudgetReleased { .. } => "BudgetReleased",
    }
}

fn init_authority_engine() -> Result<(), SmpError> {
    let bounds = Bounds {
        max_tasks: 4,
        max_slots_per_task: 8,
        max_objects: 6,
        max_grants: 20,
        max_delegation_depth: 2,
        max_endpoint_queue: 2,
        max_generation: 4,
    };
    let authority = KernelAuthority::new(bounds, 8).map_err(|_| SmpError::ModelInit)?;
    let mut state = AUTH_STATE.lock();
    state.authority = Some(authority);
    state.next_step = 0;
    AUTH_DECISIONS.store(0, Ordering::Release);
    AUTH_MISMATCHES.store(0, Ordering::Release);
    Ok(())
}

fn execute_authority_step(index: usize) -> bool {
    let Some(step) = SCRIPT.get(index).copied() else {
        let _ = AUTH_MISMATCHES.fetch_add(1, Ordering::SeqCst);
        return false;
    };
    let matched = {
        let mut state = AUTH_STATE.lock();
        if state.next_step != index {
            false
        } else if let Some(authority) = state.authority.as_mut() {
            let result = authority.step(script_operation(step.op));
            let decision = match result {
                Ok(outcome) => ExpectedDecision::Ok(outcome_tag(outcome)),
                Err(error) => ExpectedDecision::Err(error.as_str()),
            };
            state.next_step = index + 1;
            decision == step.expected
        } else {
            false
        }
    };
    if matched {
        let _ = AUTH_DECISIONS.fetch_add(1, Ordering::SeqCst);
    } else {
        let _ = AUTH_MISMATCHES.fetch_add(1, Ordering::SeqCst);
    }
    matched
}

fn ap_worker_command(command: u32, argument: u64) -> Result<u64, SmpError> {
    AP_RESULT.store(0, Ordering::Relaxed);
    AP_ACK.store(0, Ordering::Release);
    AP_ARG.store(argument, Ordering::Relaxed);
    AP_CMD.store(command, Ordering::Release);
    let mut spins = 0u32;
    while AP_ACK.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
        spins += 1;
        if spins >= AP_COMMAND_SPIN_LIMIT {
            return Err(SmpError::ApCommandTimeout);
        }
    }
    Ok(AP_RESULT.load(Ordering::Acquire))
}

fn ap_worker_main() {
    // SAFETY: AP worker runs in Ring 0 on its dedicated AP stack with interrupts disabled;
    // enabling interrupts allows cross-core TLB shootdown and timer IPIs to be serviced while
    // the worker spins on the command mailbox. No scheduler/IRQ handler locks AUTH_STATE.
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack));
    }
    AP_WORK_ACTIVE.store(true, Ordering::Release);
    loop {
        let command = loop {
            let candidate = AP_CMD.load(Ordering::Acquire);
            if candidate != AP_CMD_NONE {
                break candidate;
            }
            core::hint::spin_loop();
        };
        let argument = AP_ARG.load(Ordering::Relaxed);
        let result: u64 = match command {
            AP_CMD_TLB_OLD | AP_CMD_TLB_NEW => {
                let ptr = PROBE_VA as *const u8;
                // SAFETY: The probe page is mapped read-only supervisor memory by the BSP for
                // this TLB shootdown phase; the BSP only unmaps it after a shootdown quiesce
                // and after the worker has completed the new-value read command.
                u64::from(unsafe { core::ptr::read_volatile(ptr) })
            }
            AP_CMD_PTE_ABSENT => {
                u64::from(paging::lookup_mapping(paging::kernel_pml4(), PROBE_VA).is_none())
            }
            AP_CMD_AUTH => u64::from(execute_authority_step(argument as usize)),
            _ => 0,
        };
        AP_RESULT.store(result, Ordering::Release);
        AP_CMD.store(AP_CMD_NONE, Ordering::Release);
        AP_ACK.store(1, Ordering::Release);
        if command == AP_CMD_FINISH {
            break;
        }
    }
    AP_WORK_ACTIVE.store(false, Ordering::Release);
    AP_WORK_DONE.store(true, Ordering::Release);
    // SAFETY: Return to the AP scheduler idle loop with interrupts disabled so lock/context
    // switch invariants match the rest of the kernel.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
    }
}

fn start_ap_worker() -> Result<(), SmpError> {
    AP_WORK_ACTIVE.store(false, Ordering::Release);
    AP_WORK_DONE.store(false, Ordering::Release);
    AP_CMD.store(AP_CMD_NONE, Ordering::Release);
    AP_ACK.store(0, Ordering::Release);
    AP_WORK_PENDING[1].store(true, Ordering::Release);
    kick_cpu(1);
    let mut spins = 0u32;
    while !AP_WORK_ACTIVE.load(Ordering::Acquire) {
        core::hint::spin_loop();
        spins += 1;
        if spins >= AP_COMMAND_SPIN_LIMIT {
            return Err(SmpError::ApCommandTimeout);
        }
    }
    Ok(())
}

/// Run inline AP kernel work if requested (used by SMP TLB quiescence verification).
pub(crate) fn run_ap_work_if_pending(cpu: usize) -> bool {
    if cpu == 0 || cpu >= MAX_CPUS {
        return false;
    }
    if AP_WORK_PENDING[cpu].swap(false, Ordering::AcqRel) {
        if cpu == 1 {
            ap_worker_main();
        }
        return true;
    }
    false
}

/// Send a reschedule wakeup IPI to `cpu`.
pub(crate) fn kick_cpu(cpu: usize) {
    if cpu == 0 || cpu >= MAX_CPUS {
        return;
    }
    let _ = timer::send_fixed_ipi(apic_id(cpu), arch::VECTOR_RESCHEDULE as u8);
}

fn log_interleave(sequence: &mut u32, core: u8, operation: &str, detail: &str) {
    serial_println!(
        "AUXOS_SMP_INTERLEAVE seq={} core={} op={} detail={}",
        *sequence,
        core,
        operation,
        detail
    );
    *sequence += 1;
}

fn run_multicore_scheduling_phase(baseline: usize) -> Result<(u64, u64), SmpError> {
    let before = sched::preemptions_per_cpu();
    let mut pids = [0u64; 4];
    let mut index = 0usize;
    while index < 4 {
        let affinity = if index < 2 { 1u32 } else { 2u32 };
        pids[index] = sched::spawn_detached_worker(affinity).map_err(|_| SmpError::Scheduler)?;
        index += 1;
    }
    sched::run_until_no_runnable();
    let mut cpu0_exits = 0u64;
    let mut cpu1_exits = 0u64;
    index = 0;
    while index < 4 {
        let reaped = sched::reap_detached(pids[index]).map_err(|_| SmpError::Scheduler)?;
        if reaped.status != 0 {
            return Err(SmpError::Scheduler);
        }
        let expected_cpu = if index < 2 { 0 } else { 1 };
        if reaped.exit_cpu != expected_cpu {
            return Err(SmpError::Scheduler);
        }
        if expected_cpu == 0 {
            cpu0_exits += 1;
        } else {
            cpu1_exits += 1;
        }
        index += 1;
    }
    let after = sched::preemptions_per_cpu();
    if after[0] <= before[0] || after[1] <= before[1] {
        return Err(SmpError::Scheduler);
    }
    if memory::stats().allocated != baseline {
        return Err(SmpError::FrameLeak);
    }
    serial_println!(
        "AUXOS_SMP_SCHED status=pass tasks=4 cpu0_tasks={} cpu1_tasks={} preemptions_cpu0=observed preemptions_cpu1=observed frame_leak=0",
        cpu0_exits,
        cpu1_exits
    );
    Ok((cpu0_exits, cpu1_exits))
}

fn run_tlb_and_authority_interleave(baseline: usize) -> Result<(), SmpError> {
    let old_frame = memory::alloc_frame().map_err(|_| SmpError::Probe)?;
    let new_frame = memory::alloc_frame().map_err(|_| SmpError::Probe)?;
    memory::fill_frame(old_frame, PROBE_OLD_VALUE);
    memory::fill_frame(new_frame, PROBE_NEW_VALUE);
    paging::map_kernel_probe(PROBE_VA, old_frame, PagePermissions::KERNEL_READ)
        .map_err(|_| SmpError::PageMap)?;
    paging::invlpg(PROBE_VA);
    init_authority_engine()?;
    let mut sequence = 0u32;
    // Setup decisions execute on core 0 and are compared with the model.
    let mut step_index = 0usize;
    while step_index < 7 {
        if !execute_authority_step(step_index) {
            return Err(SmpError::AuthorityMismatch);
        }
        let core = SCRIPT[step_index].core;
        log_interleave(&mut sequence, core, "model", "setup_match");
        step_index += 1;
    }
    // Real Ring-3 process exit on CPU 1 overlaps the core-0 transfer queue decision.
    let exit_pid = sched::spawn_detached_worker(2).map_err(|_| SmpError::Scheduler)?;
    log_interleave(&mut sequence, 1, "process_exit", "ring3_start");
    if !execute_authority_step(7) {
        return Err(SmpError::AuthorityMismatch);
    }
    log_interleave(&mut sequence, SCRIPT[7].core, "transfer", "queue_match");
    let reaped = sched::reap_detached(exit_pid).map_err(|_| SmpError::Scheduler)?;
    if reaped.status != 0 || reaped.exit_cpu != 1 {
        return Err(SmpError::Scheduler);
    }
    log_interleave(&mut sequence, 1, "process_exit", "ring3_reaped_cpu1");
    start_ap_worker()?;
    // TLB mapping/shootdown phase interleaved with core-1 revoke/transfer/admit decisions.
    let old_observed = ap_worker_command(AP_CMD_TLB_OLD, 0)?;
    if old_observed != u64::from(PROBE_OLD_VALUE) {
        return Err(SmpError::Probe);
    }
    log_interleave(&mut sequence, 0, "map", "probe_old_mapped");
    log_interleave(&mut sequence, 1, "map", "tlb_read_old_ok");
    step_index = 8;
    if SCRIPT[step_index].core != 1 || !execute_ap_auth_step(step_index)? {
        return Err(SmpError::AuthorityMismatch);
    }
    log_interleave(&mut sequence, 1, "revoke", "decision_match");
    paging::remap_kernel_probe(PROBE_VA, new_frame, PagePermissions::KERNEL_READ)
        .map_err(|_| SmpError::PageMap)?;
    paging::invlpg(PROBE_VA);
    shootdown_page(PROBE_VA)?;
    let new_observed = ap_worker_command(AP_CMD_TLB_NEW, 0)?;
    if new_observed != u64::from(PROBE_NEW_VALUE) {
        return Err(SmpError::Probe);
    }
    log_interleave(&mut sequence, 0, "map", "remap_new_shootdown_ack");
    log_interleave(&mut sequence, 1, "map", "tlb_read_new_no_stale");
    // Step 9 receive after revocation on core 0.
    if SCRIPT[9].core != 0 || !execute_authority_step(9) {
        return Err(SmpError::AuthorityMismatch);
    }
    log_interleave(&mut sequence, 0, "transfer", "receive_rejected_match");
    // Step 10 admit revoked handle on core 1.
    if SCRIPT[10].core != 1 || !execute_ap_auth_step(10)? {
        return Err(SmpError::AuthorityMismatch);
    }
    log_interleave(&mut sequence, 1, "revoke", "admit_denied_match");
    let _ = paging::clear_kernel_probe_leaf(PROBE_VA).map_err(|_| SmpError::PageMap)?;
    paging::invlpg(PROBE_VA);
    shootdown_page(PROBE_VA)?;
    let absent = ap_worker_command(AP_CMD_PTE_ABSENT, 0)?;
    if absent != 1 || paging::lookup_mapping(paging::kernel_pml4(), PROBE_VA).is_some() {
        return Err(SmpError::Probe);
    }
    paging::destroy_kernel_probe_tables(PROBE_VA).map_err(|_| SmpError::PageMap)?;
    memory::free_frame(old_frame).map_err(|_| SmpError::Probe)?;
    memory::free_frame(new_frame).map_err(|_| SmpError::Probe)?;
    log_interleave(&mut sequence, 0, "map", "unmap_quiesced_absent");
    // Remaining authority decisions alternate cores 0/1.
    step_index = 11;
    while step_index < SCRIPT_LEN {
        let expected_core = SCRIPT[step_index].core;
        let matched = if expected_core == 0 {
            execute_authority_step(step_index)
        } else {
            execute_ap_auth_step(step_index)?
        };
        if !matched {
            return Err(SmpError::AuthorityMismatch);
        }
        let detail = match step_index {
            11 => "reclaim_revoked_match",
            12 => "admit_sibling_match",
            13 => "queue_task1_match",
            14 => "kill_task1_match",
            15 => "reclaim_task1_match",
            _ => "decision_match",
        };
        let operation = match step_index {
            11 => "revoke",
            12 => "admit",
            13 => "transfer",
            14 | 15 => "process_exit",
            _ => "model",
        };
        log_interleave(&mut sequence, expected_core, operation, detail);
        step_index += 1;
    }
    let _ = ap_worker_command(AP_CMD_FINISH, 0)?;
    let mut spins = 0u32;
    while !AP_WORK_DONE.load(Ordering::Acquire) {
        core::hint::spin_loop();
        spins += 1;
        if spins >= AP_COMMAND_SPIN_LIMIT {
            return Err(SmpError::ApCommandTimeout);
        }
    }
    let decisions = AUTH_DECISIONS.load(Ordering::SeqCst);
    let mismatches = AUTH_MISMATCHES.load(Ordering::SeqCst);
    if decisions != SCRIPT_LEN as u32 || mismatches != 0 {
        return Err(SmpError::AuthorityMismatch);
    }
    if memory::stats().allocated != baseline {
        return Err(SmpError::FrameLeak);
    }
    serial_println!(
        "AUXOS_SMP_TLB status=pass old=0x41 new=0x42 remap_observed=1 stale_access=0 shootdowns=2 acks=complete unmapped_quiesced=1 frames_reclaimed=1"
    );
    serial_println!(
        "AUXOS_SMP_AUTH status=pass decisions={} mismatches=0 model=auxos-kernel-smp cores=2",
        decisions
    );
    Ok(())
}

fn execute_ap_auth_step(index: usize) -> Result<bool, SmpError> {
    Ok(ap_worker_command(AP_CMD_AUTH, index as u64)? == 1)
}

/// Run the SMP multicore scheduling, TLB shootdown, process-exit interleaving, and model
/// comparison verification after the VM supervisor has finalized.
pub(crate) fn selftest() -> Result<(), SmpError> {
    if cpu_count() < 2 || online_count() < 2 {
        return Ok(());
    }
    let baseline = memory::stats().allocated;
    let _ = run_multicore_scheduling_phase(baseline)?;
    run_tlb_and_authority_interleave(baseline)?;
    serial_println!(
        "AUXOS_SMP_SELFTEST status=pass cores=2 interleave=revoke,map,transfer,exit model_match=1 no_stale_access=1 frame_leak=0"
    );
    Ok(())
}
