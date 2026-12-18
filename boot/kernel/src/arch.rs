//! x86-64 GDT, TSS (with dedicated IST1 double-fault stack), IDT exception vectors, and CPUID.

use core::arch::{asm, global_asm};
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::serial::{self, EXIT_EXCEPTION_PANIC};
use crate::serial_println;

/// Set once boot enables CR4.SMAP; gates the `clac` on kernel entry so non-SMAP CPUs
/// never execute an unsupported instruction.
static SMAP_ACTIVE: AtomicBool = AtomicBool::new(false);

const KERNEL_CS: u16 = 0x08;
const KERNEL_DS: u16 = 0x10;
const TSS_SELECTOR: u16 = 0x18;
/// Ring-3 64-bit user code selector (GDT index 5, RPL=3).
pub(crate) const USER_CS: u16 = 0x28 | 3;
/// Ring-3 user data/stack selector (GDT index 6, RPL=3).
pub(crate) const USER_DS: u16 = 0x30 | 3;
const DOUBLE_FAULT_IST_INDEX: u8 = 1;
const VECTOR_BREAKPOINT: u64 = 3;
const VECTOR_DOUBLE_FAULT: usize = 8;
/// Local APIC periodic timer interrupt vector.
pub(crate) const VECTOR_TIMER: u64 = 32;
/// Cross-core reschedule wakeup IPI vector.
pub(crate) const VECTOR_RESCHEDULE: u64 = 33;
/// Cross-core TLB shootdown IPI vector.
pub(crate) const VECTOR_TLB_SHOOTDOWN: u64 = 34;
/// Software syscall interrupt vector (`int 0x80`), DPL=3.
pub(crate) const VECTOR_SYSCALL: u64 = 128;
const VECTOR_SPURIOUS: usize = 255;
/// Maximum supported physical/logical CPUs.
pub(crate) const MAX_CPUS: usize = 4;

/// Static 16 KiB stack in `.bss` bound to TSS IST1 so `#DF` (vector 8) switches onto a
/// clean stack independent of the interrupted RSP. (Hardware stack-guard page unmapping
/// takes effect once `VM` replaces UEFI identity page tables.)
#[repr(C, align(16))]
struct IstStack([u8; 16384]);

#[repr(C, packed(4))]
struct Tss {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

const _: () = assert!(size_of::<Tss>() == 104);

const fn empty_tss() -> Tss {
    Tss {
        reserved0: 0,
        rsp: [0; 3],
        reserved1: 0,
        ist: [0; 7],
        reserved2: 0,
        reserved3: 0,
        iomap_base: size_of::<Tss>() as u16,
    }
}

static mut DOUBLE_FAULT_STACKS: [IstStack; MAX_CPUS] = [const { IstStack([0; 16384]) }; MAX_CPUS];
static mut TSSS: [Tss; MAX_CPUS] = [const { empty_tss() }; MAX_CPUS];

#[repr(C, align(16))]
struct Gdt([u64; 7]);

const GDT_TEMPLATE: [u64; 7] = [
    0x0000_0000_0000_0000, // 0x00: null descriptor
    0x00AF_9A00_0000_FFFF, // 0x08: 64-bit kernel code (DPL 0, L=1, P=1)
    0x00CF_9200_0000_FFFF, // 0x10: kernel data (DPL 0, P=1)
    0x0000_0000_0000_0000, // 0x18: 64-bit TSS low qword (populated at init)
    0x0000_0000_0000_0000, // 0x20: 64-bit TSS high qword (populated at init)
    0x00AF_FA00_0000_FFFF, // 0x28: 64-bit user code (DPL 3, L=1, P=1)
    0x00CF_F200_0000_FFFF, // 0x30: user data (DPL 3, P=1)
];

static mut GDTS: [Gdt; MAX_CPUS] = [const { Gdt(GDT_TEMPLATE) }; MAX_CPUS];

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<IdtEntry>() == 16);

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    const fn interrupt_gate(handler_addr: u64, ist: u8) -> Self {
        Self {
            offset_low: (handler_addr & 0xFFFF) as u16,
            selector: KERNEL_CS,
            ist,
            type_attr: 0x8E, // Present, DPL=0, 64-bit interrupt gate
            offset_mid: ((handler_addr >> 16) & 0xFFFF) as u16,
            offset_high: ((handler_addr >> 32) & 0xFFFF_FFFF) as u32,
            reserved: 0,
        }
    }

    const fn user_interrupt_gate(handler_addr: u64) -> Self {
        Self {
            offset_low: (handler_addr & 0xFFFF) as u16,
            selector: KERNEL_CS,
            ist: 0,
            type_attr: 0xEE, // Present, DPL=3, 64-bit interrupt gate (syscall)
            offset_mid: ((handler_addr >> 16) & 0xFFFF) as u16,
            offset_high: ((handler_addr >> 32) & 0xFFFF_FFFF) as u32,
            reserved: 0,
        }
    }
}

#[repr(C, align(16))]
struct Idt([IdtEntry; 256]);

static mut IDT: Idt = Idt([IdtEntry::missing(); 256]);

static BREAKPOINT_HITS: AtomicU64 = AtomicU64::new(0);

/// Saved CPU register frame constructed by `auxos_exception_common`.
#[repr(C)]
pub(crate) struct ExceptionFrame {
    pub(crate) r15: u64,
    pub(crate) r14: u64,
    pub(crate) r13: u64,
    pub(crate) r12: u64,
    pub(crate) r11: u64,
    pub(crate) r10: u64,
    pub(crate) r9: u64,
    pub(crate) r8: u64,
    pub(crate) rdi: u64,
    pub(crate) rsi: u64,
    pub(crate) rbp: u64,
    pub(crate) rbx: u64,
    pub(crate) rdx: u64,
    pub(crate) rcx: u64,
    pub(crate) rax: u64,
    pub(crate) vector: u64,
    pub(crate) error_code: u64,
    pub(crate) rip: u64,
    pub(crate) cs: u64,
    pub(crate) rflags: u64,
    pub(crate) rsp: u64,
    pub(crate) ss: u64,
}

// SAFETY: Defines 32 x86-64 architectural exception entry stubs (`0..32`) and a `.rodata`
// dispatch table (`AUXOS_EXC_STUBS`). On entry, the CPU aligns RSP to 16 bytes before
// pushing the 5-qword interrupt frame (and error code for error-code vectors). Each stub
// normalizes the frame to (error_code, vector) plus 15 GPRs (22 qwords = 176 bytes,
// 16-byte aligned before `call auxos_exception_dispatch`), clears DF per SysV AMD64 ABI,
// and restores all registers before `iretq`. `.pushsection`/`.popsection` restores section state.
global_asm!(
    r#"
.pushsection .text, "ax"

.macro AUXOS_EXC_NOERR vec
.global auxos_exc_\vec
auxos_exc_\vec:
    push 0
    push \vec
    jmp auxos_exception_common
.endm

.macro AUXOS_EXC_ERR vec
.global auxos_exc_\vec
auxos_exc_\vec:
    push \vec
    jmp auxos_exception_common
.endm

AUXOS_EXC_NOERR 0
AUXOS_EXC_NOERR 1
AUXOS_EXC_NOERR 2
AUXOS_EXC_NOERR 3
AUXOS_EXC_NOERR 4
AUXOS_EXC_NOERR 5
AUXOS_EXC_NOERR 6
AUXOS_EXC_NOERR 7
AUXOS_EXC_ERR   8
AUXOS_EXC_NOERR 9
AUXOS_EXC_ERR   10
AUXOS_EXC_ERR   11
AUXOS_EXC_ERR   12
AUXOS_EXC_ERR   13
AUXOS_EXC_ERR   14
AUXOS_EXC_NOERR 15
AUXOS_EXC_NOERR 16
AUXOS_EXC_ERR   17
AUXOS_EXC_NOERR 18
AUXOS_EXC_NOERR 19
AUXOS_EXC_NOERR 20
AUXOS_EXC_ERR   21
AUXOS_EXC_NOERR 22
AUXOS_EXC_NOERR 23
AUXOS_EXC_NOERR 24
AUXOS_EXC_NOERR 25
AUXOS_EXC_NOERR 26
AUXOS_EXC_NOERR 27
AUXOS_EXC_NOERR 28
AUXOS_EXC_ERR   29
AUXOS_EXC_ERR   30
AUXOS_EXC_NOERR 31
AUXOS_EXC_NOERR 32
AUXOS_EXC_NOERR 33
AUXOS_EXC_NOERR 34
AUXOS_EXC_NOERR 128

.global auxos_spurious_irq
auxos_spurious_irq:
    iretq

auxos_exception_common:
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    cld
    call auxos_exception_dispatch
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq

.popsection

.pushsection .rodata
.align 8
.global AUXOS_EXC_STUBS
AUXOS_EXC_STUBS:
    .quad auxos_exc_0,  auxos_exc_1,  auxos_exc_2,  auxos_exc_3
    .quad auxos_exc_4,  auxos_exc_5,  auxos_exc_6,  auxos_exc_7
    .quad auxos_exc_8,  auxos_exc_9,  auxos_exc_10, auxos_exc_11
    .quad auxos_exc_12, auxos_exc_13, auxos_exc_14, auxos_exc_15
    .quad auxos_exc_16, auxos_exc_17, auxos_exc_18, auxos_exc_19
    .quad auxos_exc_20, auxos_exc_21, auxos_exc_22, auxos_exc_23
    .quad auxos_exc_24, auxos_exc_25, auxos_exc_26, auxos_exc_27
    .quad auxos_exc_28, auxos_exc_29, auxos_exc_30, auxos_exc_31
    .popsection

.pushsection .rodata
.align 8
.global AUXOS_EXTRA_STUBS
AUXOS_EXTRA_STUBS:
    .quad auxos_exc_32, auxos_exc_128, auxos_spurious_irq, auxos_exc_33, auxos_exc_34
.popsection
"#
);

// SAFETY: `AUXOS_EXC_STUBS` is defined in `.rodata` by the `global_asm!` block above as an
// 8-byte-aligned static array of 32 non-null code addresses (`auxos_exc_0..auxos_exc_31`).
// `AUXOS_EXTRA_STUBS` holds five non-null code addresses for vectors 32, 128, 255, 33, 34.
unsafe extern "C" {
    static AUXOS_EXC_STUBS: [u64; 32];
    static AUXOS_EXTRA_STUBS: [u64; 5];
}

fn read_cr2() -> u64 {
    let cr2: u64;
    // SAFETY: Reading CR2 in Ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "divide_error",
        1 => "debug",
        2 => "non_maskable_interrupt",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound_range_exceeded",
        6 => "invalid_opcode",
        7 => "device_not_available",
        8 => "double_fault",
        10 => "invalid_tss",
        11 => "segment_not_present",
        12 => "stack_segment_fault",
        13 => "general_protection_fault",
        14 => "page_fault",
        16 => "x87_floating_point",
        17 => "alignment_check",
        18 => "machine_check",
        19 => "simd_floating_point",
        20 => "virtualization",
        21 => "control_protection",
        _ => "reserved_exception",
    }
}

/// Clear EFLAGS.AC on every kernel entry when SMAP is active, so a Ring-3 task cannot
/// leave AC set across a trap and disable SMAP for kernel accesses.
#[inline(never)]
fn clear_user_access_on_entry() {
    if SMAP_ACTIVE.load(Ordering::Relaxed) {
        // SAFETY: `SMAP_ACTIVE` is only set after boot enabled CR4.SMAP, so CLAC is a
        // supported instruction here. It clears AC before any user pointer is touched.
        unsafe {
            asm!("clac", options(nostack));
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn auxos_exception_dispatch(frame: &mut ExceptionFrame) {
    clear_user_access_on_entry();
    if frame.vector == VECTOR_TIMER {
        let from_user = (frame.cs & 3) == 3;
        crate::sched::on_timer(from_user);
        return;
    }
    if frame.vector == VECTOR_RESCHEDULE {
        crate::timer::eoi();
        return;
    }
    if frame.vector == VECTOR_TLB_SHOOTDOWN {
        crate::smp::handle_tlb_ipi();
        return;
    }
    if frame.vector == VECTOR_SYSCALL {
        crate::syscall::dispatch(frame);
        return;
    }
    if frame.vector == VECTOR_BREAKPOINT {
        let _ = BREAKPOINT_HITS.fetch_add(1, Ordering::SeqCst);
        return;
    }

    let cr2 = read_cr2();
    if (frame.cs & 3) == 3 {
        crate::sched::handle_user_fault(frame.vector, frame.error_code, cr2);
    }

    serial_println!(
        "AUXOS_PANIC reason={} vec={} rip={:#018x} cs={:#06x} rflags={:#018x} rsp={:#018x} err={:#x} cr2={:#018x}",
        exception_name(frame.vector),
        frame.vector,
        frame.rip,
        frame.cs,
        frame.rflags,
        frame.rsp,
        frame.error_code,
        cr2
    );
    serial::exit_machine(EXIT_EXCEPTION_PANIC);
}

/// Populate per-CPU GDT/TSS descriptors and IST1 double-fault stack for `cpu`.
fn prepare_cpu_tables(cpu: usize) {
    // SAFETY: Caller passes a valid CPU index below MAX_CPUS during bring-up before that CPU
    // uses its tables; raw pointers avoid creating aliased mutable references.
    unsafe {
        let df_stack_top =
            (&raw const DOUBLE_FAULT_STACKS[cpu].0 as usize + size_of::<IstStack>()) as u64;
        let tss_ptr = core::ptr::addr_of_mut!(TSSS[cpu]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*tss_ptr).ist[0]), df_stack_top);
        let tss_addr = tss_ptr as u64;
        let tss_limit = (size_of::<Tss>() - 1) as u64;
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let tss_high = tss_addr >> 32;
        let gdt_ptr = core::ptr::addr_of_mut!(GDTS[cpu]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*gdt_ptr).0[3]), tss_low);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*gdt_ptr).0[4]), tss_high);
    }
}

/// Load the current CPU's GDT/TSS from its prepared tables.
///
/// # Safety
/// Must run in Ring 0 with interrupts disabled; `cpu < MAX_CPUS` and the tables are prepared.
unsafe fn load_cpu_gdt_tss(cpu: usize) {
    let gdtr = DescriptorTablePointer {
        limit: (size_of::<Gdt>() - 1) as u16,
        // SAFETY: `cpu` is in range and GDTS lives for 'static.
        base: unsafe { core::ptr::addr_of!(GDTS[cpu]) as u64 },
    };
    // SAFETY: Ring 0 + IF=0 with per-CPU GDT/TSS prepared; TSS descriptor selector 0x18 is
    // valid in the loaded table and the far return reloads CS with a 64-bit code selector.
    unsafe {
        asm!(
            "lgdt [{gdtr}]",
            "mov ax, {ds}",
            "mov ds, ax",
            "mov es, ax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ss, ax",
            "push {cs}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "ltr {tss:x}",
            gdtr = in(reg) &gdtr,
            ds = const KERNEL_DS,
            cs = const KERNEL_CS as u64,
            tss = in(reg) TSS_SELECTOR,
            out("rax") _,
            options(preserves_flags),
        );
    }
}

/// Load the shared 256-entry IDT on the current CPU.
///
/// # Safety
/// Must run in Ring 0 with interrupts disabled after IDT initialization.
unsafe fn load_idt() {
    let idtr = DescriptorTablePointer {
        limit: (size_of::<Idt>() - 1) as u16,
        base: core::ptr::addr_of!(IDT) as u64,
    };
    // SAFETY: Ring 0 + IF=0; `idtr` points to the initialized static IDT.
    unsafe {
        asm!(
            "lidt [{idtr}]",
            idtr = in(reg) &idtr,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Initialize the 64-bit GDT, TSS (with IST1 `#DF` stack), and 256-entry IDT for the BSP.
///
/// # Safety
/// Must be called exactly once during single-core early kernel boot with interrupts disabled.
pub(crate) unsafe fn init_gdt_and_idt() {
    prepare_cpu_tables(0);
    // SAFETY: Ring 0 early boot with interrupts masked; tables are static and prepared.
    unsafe {
        load_cpu_gdt_tss(0);
        for (vec, &stub) in AUXOS_EXC_STUBS.iter().enumerate() {
            let ist = if vec == VECTOR_DOUBLE_FAULT {
                DOUBLE_FAULT_IST_INDEX
            } else {
                0
            };
            IDT.0[vec] = IdtEntry::interrupt_gate(stub, ist);
        }
        let extra = core::ptr::read_volatile(&raw const AUXOS_EXTRA_STUBS);
        IDT.0[VECTOR_TIMER as usize] = IdtEntry::interrupt_gate(extra[0], 0);
        IDT.0[VECTOR_SYSCALL as usize] = IdtEntry::user_interrupt_gate(extra[1]);
        IDT.0[VECTOR_SPURIOUS] = IdtEntry::interrupt_gate(extra[2], 0);
        IDT.0[VECTOR_RESCHEDULE as usize] = IdtEntry::interrupt_gate(extra[3], 0);
        IDT.0[VECTOR_TLB_SHOOTDOWN as usize] = IdtEntry::interrupt_gate(extra[4], 0);
        load_idt();
    }
}

/// Prepare and load per-CPU GDT/TSS and the shared IDT for an application processor.
///
/// # Safety
/// Called from the AP bootstrap in Ring 0 with interrupts disabled; `cpu` is below MAX_CPUS.
pub(crate) unsafe fn init_ap_cpu(cpu: usize) {
    prepare_cpu_tables(cpu);
    // SAFETY: Per-CPU tables prepared above; shared IDT installed by the BSP beforehand.
    unsafe {
        load_cpu_gdt_tss(cpu);
        load_idt();
    }
}

/// Update the per-CPU TSS Ring-0 stack pointer used when the CPU enters the kernel from Ring 3.
///
/// # Safety
/// Must be called with interrupts disabled on the target CPU while TSS memory is static.
pub(crate) unsafe fn set_kernel_stack(cpu: usize, top: u64) {
    // SAFETY: Caller guarantees interrupts-disabled execution for the owning CPU; TSS lives
    // statically and is only updated at thread-switch boundaries.
    unsafe {
        let tss_ptr = core::ptr::addr_of_mut!(TSSS[cpu]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*tss_ptr).rsp[0]), top);
    }
}

/// Enable EFER.NXE so page-table NX bits are architecturally valid.
pub(crate) fn enable_nxe() {
    const MSR_EFER: u32 = 0xC000_0080;
    let mut low: u32;
    let mut high: u32;
    // SAFETY: RDMSR of IA32_EFER in Ring 0 is side-effect free for this read.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") MSR_EFER,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    low |= 1 << 11;
    // SAFETY: WRMSR writes the valid EFER value preserving the upper dword read above.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") MSR_EFER,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Enable CR0.WP plus SMEP/SMAP when supported by the CPU.
pub(crate) fn enable_write_protect_and_user_protections(smep: bool, smap: bool) {
    let mut cr0: u64;
    // SAFETY: Reading CR0 in Ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
    }
    cr0 |= 1 << 16;
    // SAFETY: Writing CR0 with WP set preserves all other bits just read.
    unsafe {
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
    }
    if !smep && !smap {
        return;
    }
    let mut cr4: u64;
    // SAFETY: Reading CR4 in Ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    if smep {
        cr4 |= 1 << 20;
    }
    if smap {
        cr4 |= 1 << 21;
    }
    // SAFETY: Writing CR4 with only SMEP/SMAP features reported by CPUID preserves others.
    unsafe {
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    if smap {
        SMAP_ACTIVE.store(true, Ordering::Release);
    }
}

/// Execute a controlled `#BP` (`int3`) trap to verify live IDT dispatch and `iretq` recovery.
pub(crate) fn run_breakpoint_selftest() -> u64 {
    let before = BREAKPOINT_HITS.load(Ordering::SeqCst);
    // SAFETY: IDT vector 3 (`#BP`) is installed by `init_gdt_and_idt`, pushes an interrupt
    // frame onto the kernel stack, increments `BREAKPOINT_HITS` in memory, and returns via
    // `iretq`. Default asm options (neither `nomem` nor `nostack`) preserve both effects.
    unsafe {
        asm!("int3");
    }
    BREAKPOINT_HITS.load(Ordering::SeqCst) - before
}

pub(crate) struct CpuInfo {
    pub(crate) vendor: [u8; 12],
    pub(crate) family: u32,
    pub(crate) model: u32,
    pub(crate) stepping: u32,
    pub(crate) smep: bool,
    pub(crate) smap: bool,
    pub(crate) nx: bool,
    #[cfg_attr(not(feature = "vm-preview"), allow(dead_code))]
    pub(crate) rdrand: bool,
}

impl CpuInfo {
    pub(crate) fn vendor_str(&self) -> &str {
        core::str::from_utf8(&self.vendor).unwrap_or("unknown")
    }
}

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID is always supported on x86-64; rbx is preserved around the instruction
    // because LLVM reserves rbx in some codegen modes.
    unsafe {
        asm!(
            "mov {tmp:r}, rbx",
            "cpuid",
            "xchg {tmp:r}, rbx",
            inout("eax") leaf => eax,
            tmp = out(reg) ebx,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Read the CPU's initial local APIC ID from CPUID leaf 1.
pub(crate) fn initial_apic_id() -> u32 {
    let (_, ebx, _, _) = cpuid(1, 0);
    ebx >> 24
}

pub(crate) fn read_cpu_info() -> CpuInfo {
    let (max_basic, ebx, ecx, edx) = cpuid(0, 0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&ecx.to_le_bytes());

    let (family, model, stepping, rdrand) = if max_basic >= 1 {
        let (sig, _, feat_ecx, _) = cpuid(1, 0);
        let base_family = (sig >> 8) & 0xF;
        let ext_family = (sig >> 20) & 0xFF;
        let base_model = (sig >> 4) & 0xF;
        let ext_model = (sig >> 16) & 0xF;
        let family = if base_family == 0xF {
            base_family + ext_family
        } else {
            base_family
        };
        let model = if base_family == 0x6 || base_family == 0xF {
            (ext_model << 4) | base_model
        } else {
            base_model
        };
        (family, model, sig & 0xF, feat_ecx & (1 << 30) != 0)
    } else {
        (0, 0, 0, false)
    };

    let (smep, smap) = if max_basic >= 7 {
        let (_, feat_ebx, _, _) = cpuid(7, 0);
        ((feat_ebx & (1 << 7)) != 0, (feat_ebx & (1 << 20)) != 0)
    } else {
        (false, false)
    };

    let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
    let nx = if max_ext >= 0x8000_0001 {
        let (_, _, _, ext_edx) = cpuid(0x8000_0001, 0);
        (ext_edx & (1 << 20)) != 0
    } else {
        false
    };

    CpuInfo {
        vendor,
        family,
        model,
        stepping,
        smep,
        smap,
        nx,
        rdrand,
    }
}

/// Report whether CPUID leaf 1 advertises support for `RDRAND` (ECX bit 30).
#[cfg_attr(not(feature = "vm-preview"), allow(dead_code))]
pub(crate) fn rdrand_supported() -> bool {
    read_cpu_info().rdrand
}
