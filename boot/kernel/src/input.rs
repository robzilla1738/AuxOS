//! Minimal polled PS/2 (i8042) keyboard input for the VM desktop preview.
//!
//! Keys are translated from scancode set 1 into ASCII or small special codes. This is a
//! virtual-machine developer-preview input path, not the physical SURFACE input router.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::SpinLock;

const DATA_PORT: u16 = 0x60;
const STATUS_PORT: u16 = 0x64;
const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
const STATUS_AUX_DATA: u8 = 1 << 5;

pub(crate) const KEY_UP: u32 = 0x101;
pub(crate) const KEY_DOWN: u32 = 0x102;
pub(crate) const KEY_LEFT: u32 = 0x103;
pub(crate) const KEY_RIGHT: u32 = 0x104;
const KEY_NONE: u32 = 0;

#[derive(Debug, Clone, Copy)]
struct KeyState {
    shift: bool,
    extended: bool,
    pressed: [bool; 128],
}

static KEYS: SpinLock<KeyState> = SpinLock::new(KeyState {
    shift: false,
    extended: false,
    pressed: [false; 128],
});
static INITIALIZED: AtomicBool = AtomicBool::new(false);

// SAFETY: Ring-0 caller owns the legacy i8042 ports and uses the standard 16550-style
// status handshakes below. `port` is always one of the fixed controller ports above.
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Ring 0 port read with exclusive ownership of the i8042 controller.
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

// SAFETY: Ring-0 caller owns the legacy i8042 ports and writes only defined commands/data.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: Ring 0 port write to the i8042 controller with a caller-chosen command byte.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

fn wait_input_clear() -> bool {
    let mut spins = 0u32;
    while spins < 100_000 {
        // SAFETY: Single-core boot owns the i8042 status port.
        let status = unsafe { inb(STATUS_PORT) };
        if status & STATUS_INPUT_FULL == 0 {
            return true;
        }
        spins += 1;
    }
    false
}

fn wait_system_output() -> bool {
    let mut spins = 0u32;
    while spins < 100_000 {
        // SAFETY: Single-core boot owns the i8042 status port.
        let status = unsafe { inb(STATUS_PORT) };
        if status & STATUS_OUTPUT_FULL != 0 {
            if status & crate::mouse::STATUS_AUX_DATA != 0 {
                // Drain stray auxiliary bytes so they are never mistaken for the controller
                // configuration byte.
                // SAFETY: Output buffer is full and holds auxiliary data.
                let _ = unsafe { inb(DATA_PORT) };
            } else {
                return true;
            }
        }
        spins += 1;
    }
    false
}

fn flush_output() {
    let mut count = 0u32;
    while count < 64 {
        // SAFETY: Single-core boot owns the i8042 status port.
        let status = unsafe { inb(STATUS_PORT) };
        if status & STATUS_OUTPUT_FULL == 0 {
            break;
        }
        // SAFETY: Output buffer is full; drain the byte to clear the controller.
        let _ = unsafe { inb(DATA_PORT) };
        count += 1;
    }
}

/// Best-effort PS/2 controller enable and scan-code translation setup.
pub(crate) fn init() {
    if INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    flush_output();
    if !wait_input_clear() {
        return;
    }
    // SAFETY: Ring-0 boot with i8042 input buffer empty; request command-byte read.
    unsafe { outb(STATUS_PORT, 0x20) };
    if !wait_system_output() {
        return;
    }
    // SAFETY: Status output bit is set; read the controller command byte.
    let mut config = unsafe { inb(DATA_PORT) };
    // Enable keyboard clock (clear bit 4), keep polled mode by clearing IRQ1/IRQ12
    // enable bits 0..1, hold bit 3 (status read), and enable translation so the keyboard
    // reports scan-code set 1 make/break bytes.
    config &= !0x13;
    config |= 0x40;
    if !wait_input_clear() {
        return;
    }
    // SAFETY: Input buffer clear; send command-byte write command.
    unsafe { outb(STATUS_PORT, 0x60) };
    if !wait_input_clear() {
        return;
    }
    // SAFETY: Input buffer clear; write updated controller configuration byte.
    unsafe { outb(DATA_PORT, config) };
    if !wait_input_clear() {
        return;
    }
    // SAFETY: Enable keyboard scanning (0xF4) after controller configuration.
    unsafe { outb(DATA_PORT, 0xF4) };
    INITIALIZED.store(true, Ordering::Release);
}

fn shifted_ascii(code: u8, shift: bool) -> Option<u8> {
    let base = match code {
        0x02 => b'1',
        0x03 => b'2',
        0x04 => b'3',
        0x05 => b'4',
        0x06 => b'5',
        0x07 => b'6',
        0x08 => b'7',
        0x09 => b'8',
        0x0A => b'9',
        0x0B => b'0',
        0x0C => b'-',
        0x0D => b'=',
        0x10 => b'q',
        0x11 => b'w',
        0x12 => b'e',
        0x13 => b'r',
        0x14 => b't',
        0x15 => b'y',
        0x16 => b'u',
        0x17 => b'i',
        0x18 => b'o',
        0x19 => b'p',
        0x1A => b'[',
        0x1B => b']',
        0x1E => b'a',
        0x1F => b's',
        0x20 => b'd',
        0x21 => b'f',
        0x22 => b'g',
        0x23 => b'h',
        0x24 => b'j',
        0x25 => b'k',
        0x26 => b'l',
        0x27 => b';',
        0x28 => b'\'',
        0x29 => b'`',
        0x2B => b'\\',
        0x2C => b'z',
        0x2D => b'x',
        0x2E => b'c',
        0x2F => b'v',
        0x30 => b'b',
        0x31 => b'n',
        0x32 => b'm',
        0x33 => b',',
        0x34 => b'.',
        0x35 => b'/',
        _ => return None,
    };
    if !shift {
        return Some(base);
    }
    let shifted = match base {
        b'1' => b'!',
        b'2' => b'@',
        b'3' => b'#',
        b'4' => b'$',
        b'5' => b'%',
        b'6' => b'^',
        b'7' => b'&',
        b'8' => b'*',
        b'9' => b'(',
        b'0' => b')',
        b'-' => b'_',
        b'=' => b'+',
        b'[' => b'{',
        b']' => b'}',
        b';' => b':',
        b'\'' => b'"',
        b'`' => b'~',
        b'\\' => b'|',
        b',' => b'<',
        b'.' => b'>',
        b'/' => b'?',
        b'a'..=b'z' => base.to_ascii_uppercase(),
        _ => base,
    };
    Some(shifted)
}

fn translate(code: u8, extended: bool, shift: bool) -> u32 {
    if extended {
        return match code {
            0x48 => KEY_UP,
            0x50 => KEY_DOWN,
            0x4B => KEY_LEFT,
            0x4D => KEY_RIGHT,
            0x1C => 0x0D,
            _ => KEY_NONE,
        };
    }
    match code {
        0x01 => 0x1B,
        0x0E => 0x08,
        0x0F => 0x09,
        0x1C => 0x0D,
        0x39 => b' ' as u32,
        0x3B..=0x42 => 0x201 + u32::from(code - 0x3B),
        _ => shifted_ascii(code, shift).map_or(KEY_NONE, |byte| byte as u32),
    }
}

/// Return the next pressed key code, or `None` if the keyboard queue is empty.
pub(crate) fn poll_key() -> Option<u32> {
    let mut state = KEYS.lock();
    let mut polls = 0u32;
    while polls < 32 {
        polls += 1;
        // SAFETY: Poll the i8042 status port from Ring 0.
        let status = unsafe { inb(STATUS_PORT) };
        if status & STATUS_OUTPUT_FULL == 0 {
            break;
        }
        if status & STATUS_AUX_DATA != 0 {
            // Leave mouse bytes queued for the dedicated mouse poller.
            break;
        }
        // SAFETY: Output bit set and AUX clear; read one keyboard byte from the data port.
        let byte = unsafe { inb(DATA_PORT) };
        if byte == 0xE0 {
            state.extended = true;
            continue;
        }
        if byte == 0xE1 {
            state.extended = false;
            continue;
        }
        let released = byte & 0x80 != 0;
        let code = byte & 0x7F;
        let extended = state.extended;
        state.extended = false;
        if released {
            state.pressed[code as usize] = false;
            if !extended && matches!(code, 0x2A | 0x36) {
                state.shift = false;
            }
            continue;
        }
        if state.pressed[code as usize] {
            continue;
        }
        state.pressed[code as usize] = true;
        if !extended && matches!(code, 0x2A | 0x36) {
            state.shift = true;
            continue;
        }
        let translated = translate(code, extended, state.shift);
        if translated != KEY_NONE {
            return Some(translated);
        }
    }
    None
}
