//! AuxOS Release 0 freestanding x86-64 boot kernel with VM bring-up.

#![no_std]
#![no_main]

mod arch;
#[cfg(feature = "vm-preview")]
mod auxfs_ro;
#[cfg(feature = "vm-preview")]
mod block;
mod cap_table;
mod caps;
#[cfg(feature = "vm-preview")]
mod fb;
#[cfg(feature = "vm-preview")]
mod input;
mod ipc;
mod layout;
mod memory;
#[cfg(feature = "vm-preview")]
mod mouse;
#[cfg(feature = "vm-preview")]
#[allow(dead_code)]
mod net;
mod paging;
#[cfg(any(
    feature = "port-runtime",
    feature = "surface-runtime",
    feature = "vm-preview"
))]
mod port_user;
mod process;
#[cfg(feature = "vm-preview")]
mod rng;
mod sched;
mod serial;
mod smp;
mod sync;
mod syscall;
mod timer;
mod uaccess;
mod user_blob;
mod vm;

use core::arch::global_asm;
use core::fmt;
use core::panic::PanicInfo;

use auxos_boot_handoff::sha256::Sha256;
use auxos_boot_handoff::{BootHandoff, HandoffError};
use layout::kernel_layout;
#[cfg(not(feature = "vm-preview"))]
use serial::EXIT_OK;
use serial::{EXIT_EXCEPTION_PANIC, EXIT_HANDOFF_REJECTED, EXIT_RUST_PANIC, EXIT_VM_FAILED};

// SAFETY: Entry point `_start` runs in 64-bit Ring 0 after UEFI `ExitBootServices` with
// `rdi = handoff_ptr`. It masks interrupts, clears DF, establishes the 16-byte-aligned
// 64 KiB kernel boot stack (`__stack_top`), zeroes `[__bss_start, __bss_end)`, and calls
// `kernel_main(handoff_ptr)`. `.pushsection`/`.popsection` preserves assembler section state.
global_asm!(
    r#"
.pushsection .text.boot, "ax"
.global _start
_start:
    cli
    cld
    mov r12, rdi

    lea rsp, [rip + __stack_top]
    and rsp, -16

    lea rdi, [rip + __bss_start]
    lea rcx, [rip + __bss_end]
    sub rcx, rdi
    xor eax, eax
    rep stosb

    mov rdi, r12
    call kernel_main
    ud2
.popsection
"#
);

struct HexDigest<'a>(&'a [u8; 32]);

impl fmt::Display for HexDigest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn reject_handoff(err: HandoffError, handoff_ptr: *const BootHandoff) -> ! {
    serial_println!(
        "AUXOS_HANDOFF_REJECTED reason={} handoff_ptr={:#018x}",
        err.as_code(),
        handoff_ptr as u64
    );
    serial::exit_machine(EXIT_HANDOFF_REJECTED);
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main(handoff_ptr: *const BootHandoff) -> ! {
    serial::init();
    #[cfg(feature = "vm-preview")]
    {
        input::init();
        match mouse::init() {
            Ok(()) => serial_println!("AUXOS_VM_MOUSE status=present"),
            Err(reason) => serial_println!("AUXOS_VM_MOUSE status=unavailable reason={reason}"),
        }
    }

    // Install GDT/TSS/IDT before touching handoff memory so any unexpected fault reports
    // a structured `AUXOS_PANIC` frame rather than triple-faulting.
    // SAFETY: Single-core entry with interrupts disabled and dedicated kernel stack active.
    unsafe {
        arch::init_gdt_and_idt();
    }

    let layout = kernel_layout();

    // Validate the UEFI handoff header, placement disjointness from `[kernel_start, kernel_end)`,
    // checksums, memory map, and `KernelAndModules` coverage strictly before trusting map entries.
    // SAFETY: UEFI identity-maps low physical memory; `validate_raw` checks null, alignment,
    // kernel-span disjointness, and SHA-256 header checksum before dereferencing `memory_map_ptr`.
    let (handoff, regions, summary) =
        match unsafe { auxos_boot_handoff::validate_raw(handoff_ptr, layout.start, layout.end) } {
            Ok(validated) => validated,
            Err(err) => reject_handoff(err, handoff_ptr),
        };

    // Independently hash live in-memory immutable kernel segments (`.text` + `.rodata`) and
    // verify against the loader's `kernel_loaded_sha256` measurement.
    let rx_ro_start = layout.text_start as usize;
    let rx_ro_end = layout.rodata_end as usize;
    // SAFETY: `linker.ld` places `.text` and `.rodata` contiguously as immutable loaded
    // segments (`rx_ro_start <= rx_ro_end`), mapped readable for `'static` kernel lifetime.
    let loaded_rx_ro =
        unsafe { core::slice::from_raw_parts(rx_ro_start as *const u8, rx_ro_end - rx_ro_start) };
    if Sha256::digest(loaded_rx_ro) != handoff.kernel_loaded_sha256 {
        reject_handoff(HandoffError::MeasurementMismatch, handoff_ptr);
    }

    // Verify the 4 KiB stack guard page remained untouched during early boot.
    let guard_start = layout.stack_guard_start as usize;
    let guard_end = layout.stack_guard_end as usize;
    // SAFETY: `linker.ld` reserves a zero-initialized 4 KiB `.stack` guard page at
    // `[__stack_guard_start, __stack_guard_end)`, readable in Ring 0 identity mapping.
    let guard_bytes =
        unsafe { core::slice::from_raw_parts(guard_start as *const u8, guard_end - guard_start) };
    if guard_bytes.iter().any(|&b| b != 0) {
        serial_println!("AUXOS_PANIC reason=stack_guard_corrupted rip=0x0 err=0x0");
        serial::exit_machine(EXIT_RUST_PANIC);
    }

    let bp_hits = arch::run_breakpoint_selftest();
    if bp_hits != 1 {
        serial_println!("AUXOS_PANIC reason=idt_selftest_failed rip=0x0 err=0x0 bp_hits={bp_hits}");
        serial::exit_machine(EXIT_EXCEPTION_PANIC);
    }

    if cfg!(feature = "test-fatal-exception") {
        // SAFETY: Opt-in test-only feature intentionally executes `ud2` to verify `#UD`
        // (vector 6) exception reporting in live QEMU. Never enabled in production builds.
        unsafe {
            core::arch::asm!("ud2");
        }
    }

    let cpu = arch::read_cpu_info();
    let fb_fmt = match handoff.framebuffer.pixel_format() {
        Ok(fmt) => fmt,
        Err(err) => reject_handoff(err, handoff_ptr),
    };

    serial_println!(
        "AUXOS_BOOT_RECORD version={} arch=x86_64 abi={}",
        handoff.abi_version,
        handoff.abi_version
    );
    serial_println!(
        "AUXOS_MACHINE arch=x86_64 vendor={} family={} model={} stepping={} smep={} smap={} nx={}",
        cpu.vendor_str(),
        cpu.family,
        cpu.model,
        cpu.stepping,
        u8::from(cpu.smep),
        u8::from(cpu.smap),
        u8::from(cpu.nx),
    );
    serial_println!(
        "AUXOS_KERNEL_LAYOUT start={:#018x} text={:#018x}..{:#018x} rodata={:#018x}..{:#018x} data={:#018x}..{:#018x} bss={:#018x}..{:#018x} stack_guard={:#018x}..{:#018x} stack={:#018x}..{:#018x} end={:#018x}",
        layout.start,
        layout.text_start,
        layout.text_end,
        layout.rodata_start,
        layout.rodata_end,
        layout.data_start,
        layout.data_end,
        layout.bss_start,
        layout.bss_end,
        layout.stack_guard_start,
        layout.stack_guard_end,
        layout.stack_bottom,
        layout.stack_top,
        layout.end,
    );
    serial_println!(
        "AUXOS_HANDOFF abi={} flags={:#010x} rsdp={:#018x} kernel_phys={:#018x}..{:#018x} fb_base={:#018x} fb_size={:#x} fb_w={} fb_h={} fb_stride={} fb_fmt={}",
        handoff.abi_version,
        handoff.flags,
        handoff.rsdp_addr,
        handoff.kernel_phys_base,
        handoff.kernel_phys_base + handoff.kernel_phys_size,
        handoff.framebuffer.base,
        handoff.framebuffer.size,
        handoff.framebuffer.width,
        handoff.framebuffer.height,
        handoff.framebuffer.stride_pixels,
        fb_fmt.as_str(),
    );
    serial_println!(
        "AUXOS_MEASUREMENT kernel_sha256={} kernel_loaded_sha256={} boot_measurement={} mmap_sha256={}",
        HexDigest(&handoff.kernel_sha256),
        HexDigest(&handoff.kernel_loaded_sha256),
        HexDigest(&handoff.boot_measurement),
        HexDigest(&handoff.memory_map_checksum),
    );
    serial_println!(
        "AUXOS_MEMORY_SUMMARY regions={} usable_regions={} total_bytes={} usable_bytes={} acpi_bytes={} reserved_bytes={} kernel_bytes={} fb_bytes={} boot_reclaim_bytes={}",
        summary.region_count,
        summary.usable_regions,
        summary.total_bytes,
        summary.usable_bytes,
        summary.acpi_reclaimable_bytes,
        summary.reserved_bytes,
        summary.kernel_and_modules_bytes,
        summary.framebuffer_bytes,
        summary.bootloader_reclaimable_bytes,
    );

    for (index, region) in regions.iter().enumerate() {
        let kind = match region.kind() {
            Ok(k) => k,
            Err(err) => reject_handoff(err, handoff_ptr),
        };
        serial_println!(
            "AUXOS_MEMORY_REGION index={} base={:#018x} len={:#x} kind={}",
            index,
            region.base,
            region.length,
            kind.as_str(),
        );
    }

    serial_println!("AUXOS_IDT_SELFTEST status=pass bp_hits={bp_hits}");

    #[cfg(feature = "vm-preview")]
    if let Err(reason) = fb::init(handoff.framebuffer) {
        serial_println!("AUXOS_VM_PREVIEW_FAIL reason={reason}");
        serial::exit_machine(EXIT_VM_FAILED);
    }

    if let Err(reason) = vm::run(&layout, &cpu, regions, handoff.rsdp_addr) {
        serial_println!("AUXOS_VM_FAIL reason={reason}");
        serial::exit_machine(EXIT_VM_FAILED);
    }

    #[cfg(feature = "vm-preview")]
    {
        if let Err(reason) = fb::clear() {
            serial_println!("AUXOS_VM_PREVIEW_FAIL reason={reason}");
            serial::exit_machine(EXIT_VM_FAILED);
        }
        match block::init() {
            Ok(()) => serial_println!(
                "AUXOS_VM_STORAGE status=present sectors={}",
                block::sector_count()
            ),
            Err(reason) => serial_println!("AUXOS_VM_STORAGE status=absent reason={reason}"),
        }
        rng::init();
        let net_result = net::init();
        net::log_status(net_result);
    }

    serial_println!("AUXOS_BOOT_READY status=ok");

    #[cfg(feature = "vm-preview")]
    {
        if !cap_table::selftest() {
            serial_println!("AUXOS_VM_CAPS status=fail");
            serial::exit_machine(EXIT_VM_FAILED);
        }
        serial_println!("AUXOS_VM_CAPS status=pass handles=7 selftest=ok");
        serial_println!("AUXOS_VM_PREVIEW status=booting mode=interactive");
        if let Err(reason) = sched::run_vm_preview(crate::port_user::vm_elf()) {
            serial_println!("AUXOS_VM_PREVIEW_FAIL reason={reason}");
            serial::exit_machine(EXIT_VM_FAILED);
        }
        serial::halt_forever();
    }
    #[cfg(not(feature = "vm-preview"))]
    {
        serial::exit_machine(EXIT_OK);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    if let Some(loc) = info.location() {
        serial_println!(
            "AUXOS_PANIC reason=rust_panic rip=0x0 err=0x0 file={} line={}",
            loc.file(),
            loc.line(),
        );
    } else {
        serial_println!("AUXOS_PANIC reason=rust_panic rip=0x0 err=0x0");
    }
    serial::exit_machine(EXIT_RUST_PANIC);
}
