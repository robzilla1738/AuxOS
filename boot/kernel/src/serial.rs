//! x86-64 COM1 (16550 UART) serial output and Release 0 QEMU `isa-debug-exit` control.

use core::arch::asm;
use core::fmt::{self, Write};

const COM1_BASE: u16 = 0x03F8;
const ISA_DEBUG_EXIT_PORT: u16 = 0x00F4;

/// QEMU `isa-debug-exit` codes. QEMU exits the host process with `(code << 1) | 1`.
#[cfg(not(feature = "vm-preview"))]
pub(crate) const EXIT_OK: u32 = 0x10; // host exit 33
pub(crate) const EXIT_HANDOFF_REJECTED: u32 = 0x11; // host exit 35
pub(crate) const EXIT_EXCEPTION_PANIC: u32 = 0x12; // host exit 37
pub(crate) const EXIT_RUST_PANIC: u32 = 0x13; // host exit 39
pub(crate) const EXIT_VM_FAILED: u32 = 0x15; // host exit 43

/// Write a single byte to an x86-64 I/O port.
///
/// # Safety
/// Caller must run in Ring 0 with exclusive access to `port`, and writing `value`
/// to `port` must be valid for the attached device.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: Caller guarantees Ring 0 exclusivity and valid device semantics for `port`.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Read a single byte from an x86-64 I/O port.
///
/// # Safety
/// Caller must run in Ring 0 with exclusive access to `port`, and reading `port`
/// must not cause unintended hardware state corruption.
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Caller guarantees Ring 0 exclusivity and valid device read semantics for `port`.
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Initialize COM1 (`0x3F8..=0x3FD`) to 115200 baud, 8N1, FIFO enabled, interrupts disabled.
pub(crate) fn init() {
    // SAFETY: Single-core Ring 0 early boot owns COM1 (`0x3F8..=0x3FC`) exclusively;
    // standard 16550 UART programming sequence for 115200 8N1 with interrupts masked.
    unsafe {
        outb(COM1_BASE + 1, 0x00); // Disable UART interrupts
        outb(COM1_BASE + 3, 0x80); // Enable DLAB to configure baud divisor
        outb(COM1_BASE, 0x01); // Divisor low byte = 1 (115200 baud)
        outb(COM1_BASE + 1, 0x00); // Divisor high byte = 0
        outb(COM1_BASE + 3, 0x03); // 8 bits, no parity, 1 stop bit; clear DLAB
        outb(COM1_BASE + 2, 0xC7); // Enable & clear 14-byte FIFO
        outb(COM1_BASE + 4, 0x0B); // Modem control: DTR | RTS | OUT2
    }
}

fn write_byte(byte: u8) {
    // SAFETY: Single-core Ring 0 boot owns COM1 exclusively; LSR (`+5`) bit 5 indicates
    // Transmitter Holding Register Empty before writing data register (`+0`).
    unsafe {
        while (inb(COM1_BASE + 5) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        outb(COM1_BASE, byte);
    }
}

struct Com1;

impl Write for Com1 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            write_byte(byte);
        }
        Ok(())
    }
}

pub(crate) fn write_fmt(args: fmt::Arguments<'_>) {
    // `Com1::write_str` is infallible (polled UART I/O never fails), so `write_fmt`
    // cannot return `Err` unless a custom `Display` impl fails internally.
    let _ = Com1.write_fmt(args);
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::serial::write_fmt(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! serial_println {
    () => {
        $crate::serial_print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::serial::write_fmt(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}

/// Signal the Release 0 QEMU `isa-debug-exit` device (`0xF4`), then halt permanently.
///
/// Note: port `0xF4` is specific to the QEMU Release 0 virtual machine definition;
/// physical boards replace this path with ACPI/platform shutdown in `METAL`/`POWER`.
pub(crate) fn exit_machine(code: u32) -> ! {
    // SAFETY: Ring 0 write to QEMU `isa-debug-exit` virtual I/O port `0xF4` (4-byte iosize)
    // as configured in `boot/qemu/machine.json`, followed immediately by `cli; hlt`.
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") ISA_DEBUG_EXIT_PORT,
            in("eax") code,
            options(nomem, nostack, preserves_flags)
        );
    }
    halt_forever()
}

pub(crate) fn halt_forever() -> ! {
    loop {
        // SAFETY: Ring 0 halt loop with interrupts masked; never returns.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}
