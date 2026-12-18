//! Minimal polled PS/2 (i8042) auxiliary mouse driver for the VM desktop preview.
//!
//! The controller is programmed through the legacy command/data ports after keyboard
//! setup and polled cooperatively with [`crate::input`]. This is a virtual-machine
//! developer-preview input path, not the physical SURFACE input router. It assumes
//! the UEFI firmware or hypervisor left the PS/2 controller in legacy mode with an
//! auxiliary device attached (UTM requires a Force PS/2 controller).

use crate::sync::SpinLock;

const DATA_PORT: u16 = 0x60;
const STATUS_PORT: u16 = 0x64;
const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
pub(crate) const STATUS_AUX_DATA: u8 = 1 << 5;

const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_AUX_PREFIX: u8 = 0xD4;
const MOUSE_SET_DEFAULTS: u8 = 0xF6;
const MOUSE_ENABLE_REPORTING: u8 = 0xF4;
const MOUSE_ACK: u8 = 0xFA;

const SPIN_LIMIT: u32 = 100_000;
const MAX_POLL_BYTES: u32 = 32;
const MAX_FLUSH_BYTES: u32 = 64;
const MAX_SKIPPED_BYTES: u32 = 16;

/// One decoded PS/2 mouse event.
///
/// `dx` and `dy` are relative movement in screen coordinates: positive `dx` moves
/// right and positive `dy` moves down. `buttons` bit 0 is left, bit 1 is right, and
/// bit 2 is middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MouseEvent {
    pub dx: i16,
    pub dy: i16,
    pub buttons: u8,
}

#[derive(Debug)]
struct MouseState {
    packet: [u8; 3],
    len: u8,
}

static STATE: SpinLock<MouseState> = SpinLock::new(MouseState {
    packet: [0; 3],
    len: 0,
});

fn status_port() -> u8 {
    let value: u8;
    // SAFETY: Ring-0 caller owns the legacy i8042 status port (`0x64`); the read has
    // no memory side effects and preserves flags.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") STATUS_PORT,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn read_data() -> u8 {
    let value: u8;
    // SAFETY: Ring 0 reads the i8042 data port (`0x60`) only after observing the
    // controller output-buffer-full status bit.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") DATA_PORT,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

fn write_port(port: u16, value: u8) {
    // SAFETY: Ring-0 callers own the legacy i8042 ports and pass only the fixed
    // controller ports and command/data bytes defined in this module.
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
    while spins < SPIN_LIMIT {
        if status_port() & STATUS_INPUT_FULL == 0 {
            return true;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    false
}

fn wait_output_full() -> bool {
    let mut spins = 0u32;
    while spins < SPIN_LIMIT {
        if status_port() & STATUS_OUTPUT_FULL != 0 {
            return true;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    false
}

fn write_checked(port: u16, value: u8) -> Result<(), &'static str> {
    if !wait_input_clear() {
        return Err("i8042 input timeout");
    }
    write_port(port, value);
    Ok(())
}

fn flush_output() {
    let mut count = 0u32;
    while count < MAX_FLUSH_BYTES {
        let status = status_port();
        if status & STATUS_OUTPUT_FULL == 0 {
            break;
        }
        let _ = read_data();
        count += 1;
    }
}

fn expect_ack() -> Result<(), &'static str> {
    let mut skipped = 0u32;
    while skipped < MAX_SKIPPED_BYTES {
        if !wait_output_full() {
            return Err("i8042 mouse acknowledgement timeout");
        }
        if read_data() == MOUSE_ACK {
            return Ok(());
        }
        skipped += 1;
    }
    Err("i8042 mouse acknowledgement timeout")
}

fn send_mouse_command(command: u8) -> Result<(), &'static str> {
    write_checked(STATUS_PORT, CMD_AUX_PREFIX)?;
    write_checked(DATA_PORT, command)?;
    expect_ack()
}

/// Enable the auxiliary PS/2 port clock, configure translation, and turn on mouse
/// streaming with default 3-byte packets.
///
/// Call after [`crate::input::init`]. Re-initializing an already enabled controller
/// is harmless: the command byte is updated in place and `0xF6`/`0xF4` are re-sent.
pub(crate) fn init() -> Result<(), &'static str> {
    let mut state = STATE.lock();

    flush_output();

    write_checked(STATUS_PORT, CMD_READ_CONFIG)?;
    let mut config = loop {
        if !wait_output_full() {
            return Err("i8042 command byte timeout");
        }
        let status = status_port();
        let byte = read_data();
        if status & STATUS_AUX_DATA == 0 {
            break byte;
        }
        // Discard stray auxiliary bytes so they are never mistaken for the config byte.
    };
    // Bits 4 and 5 disable the keyboard and auxiliary clocks when set; clear both so
    // the keyboard clock stays enabled and the mouse clock is enabled. Clear IRQ enable
    // bits 0..1 (polled mode) and set bit 6 for scan-code translation on the keyboard.
    config &= !0x33;
    config |= 0x40;

    write_checked(STATUS_PORT, CMD_WRITE_CONFIG)?;
    write_checked(DATA_PORT, config)?;

    // Drain any bytes the controller may have latched while the clocks were toggled.
    flush_output();

    send_mouse_command(MOUSE_SET_DEFAULTS)?;
    send_mouse_command(MOUSE_ENABLE_REPORTING)?;

    state.packet = [0; 3];
    state.len = 0;
    Ok(())
}

fn decode_packet(packet: [u8; 3]) -> MouseEvent {
    let flags = packet[0];
    // PS/2 movement is 9-bit two's complement: byte 0 bits 4 and 5 are the X and Y
    // sign bits, while overflow bits 6 and 7 are ignored.
    let raw_dx = i16::from(packet[1]) - ((i16::from(flags) & 0x10) << 4);
    let raw_dy = i16::from(packet[2]) - ((i16::from(flags) & 0x20) << 3);
    MouseEvent {
        dx: raw_dx,
        // PS/2 Y grows upward; negate so positive dy moves the pointer down.
        dy: -raw_dy,
        buttons: flags & 0x07,
    }
}

/// Drain pending auxiliary bytes and return the next decoded mouse event, if any.
///
/// Partial 3-byte packets are retained in static state across calls. Bytes from the
/// keyboard port are left untouched for [`crate::input::poll_key`].
pub(crate) fn poll() -> Option<MouseEvent> {
    let mut state = STATE.lock();
    let mut drained = 0u32;

    while drained < MAX_POLL_BYTES {
        let status = status_port();
        if status & STATUS_OUTPUT_FULL == 0 {
            break;
        }
        if status & STATUS_AUX_DATA == 0 {
            // Leave keyboard bytes queued for the keyboard poller.
            break;
        }
        let byte = read_data();
        drained += 1;

        match state.len {
            0 => {
                if byte & 0x08 == 0 {
                    // Invalid first byte; discard it and resynchronize on bit 3.
                    continue;
                }
                state.packet[0] = byte;
                state.len = 1;
            }
            1 => {
                state.packet[1] = byte;
                state.len = 2;
            }
            _ => {
                state.packet[2] = byte;
                state.len = 0;
                return Some(decode_packet(state.packet));
            }
        }
    }

    None
}
