//! Bounded, deterministic display/input IPC protocol for the AuxOS VM preview.
//!
//! This module defines the V2 separation boundary between the display/input
//! service endpoints and the system-owned compositor. Pixels never travel in
//! these messages: `PresentFrame` carries metadata only and references shared
//! memory. The system-owned protected approval band (`y >= 372`, the bottom
//! 28 px of the approved 640x400 logical viewport) is never writable by
//! untrusted app frames and never focusable as an app window.
//!
//! The codec is `no_std` + `alloc`, contains no unsafe code, uses no panics,
//! `unwrap`, or `expect`, and allocates at most [`MAX_MESSAGE_LEN`] bytes per
//! encoded message.
//!
//! # Wire format
//!
//! All integers are little-endian.
//!
//! Fixed 16-byte header:
//! - magic: `b"AUXDSP1\0"` (8 bytes)
//! - version: `u8` (currently 1)
//! - msg type: `u8` (`1` PresentFrame, `2` FrameAck, `3` InputEvent, `4` FocusChange)
//! - payload length: `u16`
//! - crc32: `u32` IEEE CRC-32 over `magic || version || msg_type || payload_len || payload`
//!
//! Payload by message type:
//! - PresentFrame (11 or 19 bytes):
//!   `width: u32, height: u32, hash_tag: u8 (0 = none, 1 = some),`
//!   `[region_bounds_hash: u64 if hash_tag == 1],`
//!   `untrusted: u8 (0/1), covers_protected_band: u8 (0/1)`
//! - FrameAck (8 bytes): `presented_seq: u64`
//! - InputEvent (10 to 15 bytes):
//!   `seq: u64, kind_tag: u8, kind_body, trusted_source: u8 (0 = HardwareTrusted, 1 = SyntheticRejected)`
//!   - kind `1` Key: `code: u32, pressed: u8 (0/1)` (6 bytes)
//!   - kind `2` PointerMove: `dx: i16, dy: i16` (5 bytes)
//!   - kind `3` PointerButton: `buttons: u8` (2 bytes)
//! - FocusChange (5 bytes): `window_id: u32, protected_band_focused: u8 (0/1)`

use alloc::vec::Vec;

/// Protocol frame magic.
pub const MAGIC: &[u8; 8] = b"AUXDSP1\0";
/// Current wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Message type for [`DisplayMessage::PresentFrame`].
pub const MSG_PRESENT_FRAME: u8 = 1;
/// Message type for [`DisplayMessage::FrameAck`].
pub const MSG_FRAME_ACK: u8 = 2;
/// Message type for [`DisplayMessage::InputEvent`].
pub const MSG_INPUT_EVENT: u8 = 3;
/// Message type for [`DisplayMessage::FocusChange`].
pub const MSG_FOCUS_CHANGE: u8 = 4;

const OFFSET_MAGIC: usize = 0;
const OFFSET_VERSION: usize = 8;
const OFFSET_MSG_TYPE: usize = 9;
const OFFSET_PAYLOAD_LEN: usize = 10;
const OFFSET_CRC: usize = 12;
/// Fixed framing header length: magic + version + msg type + length + crc32.
pub const HEADER_LEN: usize = 16;
/// Maximum payload size across every message type (PresentFrame with a hash).
pub const MAX_PAYLOAD_LEN: usize = 19;
/// Maximum total encoded message size.
pub const MAX_MESSAGE_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN;

/// Approved logical viewport width in pixels.
pub const APPROVED_VIEWPORT_WIDTH: u32 = 640;
/// Approved logical viewport height in pixels.
pub const APPROVED_VIEWPORT_HEIGHT: u32 = 400;
/// First y coordinate of the system-owned protected approval band (`y >= 372`).
pub const PROTECTED_BAND_Y: u32 = 372;
/// Height in pixels of the protected approval band (`y = 372..400`).
pub const PROTECTED_BAND_HEIGHT: u32 = APPROVED_VIEWPORT_HEIGHT - PROTECTED_BAND_Y;

/// Highest accepted key code (HID usage page range).
pub const MAX_KEY_CODE: u32 = 0xFFFF;
/// Maximum absolute horizontal pointer delta accepted per event.
pub const MAX_POINTER_DELTA_X: i16 = APPROVED_VIEWPORT_WIDTH as i16;
/// Maximum absolute vertical pointer delta accepted per event.
pub const MAX_POINTER_DELTA_Y: i16 = APPROVED_VIEWPORT_HEIGHT as i16;

/// Returns true when `y` lies in the system-owned protected approval band.
pub const fn is_protected_band_y(y: u32) -> bool {
    y >= PROTECTED_BAND_Y
}

/// Failure returned by encode, decode, validation, or sequence tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input is shorter than the fixed framing header.
    Truncated,
    /// Input is larger than any valid framed message.
    MessageTooLarge,
    /// Header magic did not match [`MAGIC`].
    BadMagic,
    /// Header version is not [`PROTOCOL_VERSION`].
    UnsupportedVersion(u8),
    /// Header message type is not one of the four defined values.
    UnknownMessageType(u8),
    /// Declared payload length exceeds [`MAX_PAYLOAD_LEN`].
    PayloadTooLarge,
    /// Payload is shorter than the header-declared length.
    TruncatedPayload,
    /// Framed message has bytes past the declared payload, or payload fields left bytes unread.
    TrailingBytes,
    /// Payload ended before a required field could be read.
    LengthMismatch,
    /// CRC-32 checksum did not match the framed bytes.
    ChecksumMismatch,
    /// A boolean wire byte was not `0` or `1`.
    InvalidBool(u8),
    /// An optional-field presence tag was not `0` or `1`.
    InvalidOptionTag(u8),
    /// An input event kind tag was not `1`, `2`, or `3`.
    InvalidInputKind(u8),
    /// An input source tag was not `0` or `1`.
    InvalidInputSource(u8),
    /// PresentFrame dimensions are not the approved 640x400 viewport.
    InvalidViewport,
    /// PresentFrame is marked as untrusted content.
    UntrustedFrame,
    /// PresentFrame claims to cover the system-owned protected approval band.
    FrameCoversProtectedBand,
    /// InputEvent is tagged as synthetic and may not cross an approval-ready stream.
    SyntheticInputRejected,
    /// Key code is zero or above [`MAX_KEY_CODE`].
    KeyCodeOutOfBounds,
    /// Pointer delta is outside the approved viewport bounds.
    PointerDeltaOutOfBounds,
    /// FocusChange attempts to focus the system-owned protected band.
    ProtectedBandFocusRejected,
    /// InputEvent sequence did not strictly increase.
    NonMonotonicSequence { seq: u64, last: u64 },
}

/// Display frame metadata. Pixel data stays in shared memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentFrame {
    /// Logical viewport width; must equal [`APPROVED_VIEWPORT_WIDTH`].
    pub width: u32,
    /// Logical viewport height; must equal [`APPROVED_VIEWPORT_HEIGHT`].
    pub height: u32,
    /// Optional hash of the frame's region bounds.
    pub region_bounds_hash: Option<u64>,
    /// Untrusted app content is never presentable and is rejected.
    pub untrusted: bool,
    /// A frame covering the protected approval band is rejected.
    pub covers_protected_band: bool,
}

impl PresentFrame {
    /// Check viewport, trust, and protected-band invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.width != APPROVED_VIEWPORT_WIDTH || self.height != APPROVED_VIEWPORT_HEIGHT {
            return Err(ProtocolError::InvalidViewport);
        }
        if self.untrusted {
            return Err(ProtocolError::UntrustedFrame);
        }
        if self.covers_protected_band {
            return Err(ProtocolError::FrameCoversProtectedBand);
        }
        Ok(())
    }
}

/// Acknowledges presentation of a frame sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAck {
    /// Sequence number of the frame that was presented.
    pub presented_seq: u64,
}

/// Hardware or synthetic input provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSource {
    /// Input originated from the hardware input path.
    HardwareTrusted,
    /// Synthetic/scripted input; rejected from approval-ready streams.
    SyntheticRejected,
}

impl InputSource {
    /// Only hardware-trusted input may cross into an approval-ready stream.
    pub const fn is_hardware_trusted(self) -> bool {
        matches!(self, InputSource::HardwareTrusted)
    }
}

/// Bounded input event payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEventKind {
    /// Key press or release.
    Key {
        /// Key code in `1..=MAX_KEY_CODE`.
        code: u32,
        /// True when pressed, false when released.
        pressed: bool,
    },
    /// Relative pointer movement bounded by the approved viewport.
    PointerMove {
        /// Horizontal delta in `-MAX_POINTER_DELTA_X..=MAX_POINTER_DELTA_X`.
        dx: i16,
        /// Vertical delta in `-MAX_POINTER_DELTA_Y..=MAX_POINTER_DELTA_Y`.
        dy: i16,
    },
    /// Pointer button state bitmask.
    PointerButton {
        /// Button state bits.
        buttons: u8,
    },
}

/// Input event with sequence number and provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEvent {
    /// Event sequence number; strictly increasing per [`InputEventStream`].
    pub seq: u64,
    /// Key, pointer move, or pointer button payload.
    pub kind: InputEventKind,
    /// Provenance tag; only [`InputSource::HardwareTrusted`] is accepted.
    pub trusted_source: InputSource,
}

impl InputEvent {
    /// Validate provenance and field bounds.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !self.trusted_source.is_hardware_trusted() {
            return Err(ProtocolError::SyntheticInputRejected);
        }
        match self.kind {
            InputEventKind::Key { code, .. } => {
                if code == 0 || code > MAX_KEY_CODE {
                    return Err(ProtocolError::KeyCodeOutOfBounds);
                }
            }
            InputEventKind::PointerMove { dx, dy } => {
                if dx < -MAX_POINTER_DELTA_X
                    || dx > MAX_POINTER_DELTA_X
                    || dy < -MAX_POINTER_DELTA_Y
                    || dy > MAX_POINTER_DELTA_Y
                {
                    return Err(ProtocolError::PointerDeltaOutOfBounds);
                }
            }
            InputEventKind::PointerButton { .. } => {}
        }
        Ok(())
    }

    /// True only for validated hardware-trusted events allowed in approval-ready streams.
    pub fn is_approval_ready(&self) -> bool {
        self.trusted_source.is_hardware_trusted() && self.validate().is_ok()
    }
}

/// Bounded state for enforcing strictly monotonic input event sequences.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputEventStream {
    last_seq: Option<u64>,
}

impl InputEventStream {
    /// Create an empty stream with no accepted sequence number yet.
    pub const fn new() -> Self {
        Self { last_seq: None }
    }

    /// Most recently accepted sequence number, if any.
    pub const fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// Validate and accept an event only if its sequence number strictly increases.
    ///
    /// Rejected events leave the stream state unchanged.
    pub fn accept(&mut self, event: &InputEvent) -> Result<(), ProtocolError> {
        event.validate()?;
        if let Some(last) = self.last_seq {
            if event.seq <= last {
                return Err(ProtocolError::NonMonotonicSequence {
                    seq: event.seq,
                    last,
                });
            }
        }
        self.last_seq = Some(event.seq);
        Ok(())
    }
}

/// Focus change request for an app window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusChange {
    /// Target app window identifier.
    pub window_id: u32,
    /// Must be false: the protected approval band is system-owned, not an app window.
    pub protected_band_focused: bool,
}

impl FocusChange {
    /// Reject attempts to focus the protected approval band.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protected_band_focused {
            return Err(ProtocolError::ProtectedBandFocusRejected);
        }
        Ok(())
    }
}

/// One framed display/input protocol message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayMessage {
    /// Frame metadata referencing shared-memory pixels.
    PresentFrame(PresentFrame),
    /// Frame presentation acknowledgement.
    FrameAck(FrameAck),
    /// Input event from the input service.
    InputEvent(InputEvent),
    /// App window focus change.
    FocusChange(FocusChange),
}

impl DisplayMessage {
    /// Message type tag written in the wire header.
    pub const fn message_type(&self) -> u8 {
        match self {
            DisplayMessage::PresentFrame(_) => MSG_PRESENT_FRAME,
            DisplayMessage::FrameAck(_) => MSG_FRAME_ACK,
            DisplayMessage::InputEvent(_) => MSG_INPUT_EVENT,
            DisplayMessage::FocusChange(_) => MSG_FOCUS_CHANGE,
        }
    }

    /// Enforce all message invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            DisplayMessage::PresentFrame(frame) => frame.validate(),
            DisplayMessage::FrameAck(_) => Ok(()),
            DisplayMessage::InputEvent(event) => event.validate(),
            DisplayMessage::FocusChange(focus) => focus.validate(),
        }
    }

    /// True only for a validated hardware-trusted input event crossing into an approval-ready stream.
    pub fn is_approval_ready(&self) -> bool {
        match self {
            DisplayMessage::InputEvent(event) => event.is_approval_ready(),
            DisplayMessage::PresentFrame(_)
            | DisplayMessage::FrameAck(_)
            | DisplayMessage::FocusChange(_) => false,
        }
    }

    /// Encode and frame this message after validation.
    ///
    /// Returns an error and no bytes when validation fails. Success allocates
    /// at most [`MAX_MESSAGE_LEN`] bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let payload = encode_payload(self);
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::MessageTooLarge);
        }
        let payload_len =
            u16::try_from(payload.len()).map_err(|_| ProtocolError::MessageTooLarge)?;
        let total_capacity = HEADER_LEN
            .checked_add(payload.len())
            .ok_or(ProtocolError::MessageTooLarge)?;
        let mut out = Vec::with_capacity(total_capacity);
        out.extend_from_slice(MAGIC);
        out.push(PROTOCOL_VERSION);
        out.push(self.message_type());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&payload);
        let header_prefix = out
            .get(..OFFSET_CRC)
            .ok_or(ProtocolError::Truncated)?;
        let crc = crc32_parts(header_prefix, &payload);
        if let Some(crc_slot) = out.get_mut(OFFSET_CRC..HEADER_LEN) {
            crc_slot.copy_from_slice(&crc.to_le_bytes());
        } else {
            return Err(ProtocolError::Truncated);
        }
        Ok(out)
    }

    /// Strictly decode and validate one framed message.
    ///
    /// Rejects bad magic/version/type, oversized or truncated frames, trailing
    /// bytes, bad checksums, malformed field tags/booleans, and every failed
    /// [`DisplayMessage::validate`] invariant without panicking.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::Truncated);
        }
        if bytes.len() > MAX_MESSAGE_LEN {
            return Err(ProtocolError::MessageTooLarge);
        }
        if bytes.get(OFFSET_MAGIC..MAGIC.len()) != Some(&MAGIC[..]) {
            return Err(ProtocolError::BadMagic);
        }
        let version = *bytes
            .get(OFFSET_VERSION)
            .ok_or(ProtocolError::Truncated)?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let msg_type = *bytes
            .get(OFFSET_MSG_TYPE)
            .ok_or(ProtocolError::Truncated)?;
        match msg_type {
            MSG_PRESENT_FRAME | MSG_FRAME_ACK | MSG_INPUT_EVENT | MSG_FOCUS_CHANGE => {}
            other => return Err(ProtocolError::UnknownMessageType(other)),
        }
        let len_bytes = bytes
            .get(OFFSET_PAYLOAD_LEN..OFFSET_CRC)
            .ok_or(ProtocolError::Truncated)?;
        let declared_len = match len_bytes {
            [lo, hi] => u16::from_le_bytes([*lo, *hi]) as usize,
            _ => return Err(ProtocolError::Truncated),
        };
        if declared_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge);
        }
        let total_len = HEADER_LEN
            .checked_add(declared_len)
            .ok_or(ProtocolError::MessageTooLarge)?;
        if bytes.len() < total_len {
            return Err(ProtocolError::TruncatedPayload);
        }
        if bytes.len() > total_len {
            return Err(ProtocolError::TrailingBytes);
        }
        let crc_bytes = bytes
            .get(OFFSET_CRC..HEADER_LEN)
            .ok_or(ProtocolError::Truncated)?;
        let stored_crc = match crc_bytes {
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => return Err(ProtocolError::Truncated),
        };
        let payload = bytes
            .get(HEADER_LEN..total_len)
            .ok_or(ProtocolError::TruncatedPayload)?;
        let computed_crc = crc32_parts(
            bytes
                .get(..OFFSET_CRC)
                .ok_or(ProtocolError::Truncated)?,
            payload,
        );
        if computed_crc != stored_crc {
            return Err(ProtocolError::ChecksumMismatch);
        }
        let message = match msg_type {
            MSG_PRESENT_FRAME => DisplayMessage::PresentFrame(parse_present_frame(payload)?),
            MSG_FRAME_ACK => DisplayMessage::FrameAck(parse_frame_ack(payload)?),
            MSG_INPUT_EVENT => DisplayMessage::InputEvent(parse_input_event(payload)?),
            MSG_FOCUS_CHANGE => DisplayMessage::FocusChange(parse_focus_change(payload)?),
            _ => return Err(ProtocolError::UnknownMessageType(msg_type)),
        };
        message.validate()?;
        Ok(message)
    }
}

fn encode_payload(message: &DisplayMessage) -> Vec<u8> {
    let mut payload = Vec::with_capacity(MAX_PAYLOAD_LEN);
    match message {
        DisplayMessage::PresentFrame(frame) => {
            payload.extend_from_slice(&frame.width.to_le_bytes());
            payload.extend_from_slice(&frame.height.to_le_bytes());
            match frame.region_bounds_hash {
                Some(hash) => {
                    payload.push(1);
                    payload.extend_from_slice(&hash.to_le_bytes());
                }
                None => payload.push(0),
            }
            payload.push(u8::from(frame.untrusted));
            payload.push(u8::from(frame.covers_protected_band));
        }
        DisplayMessage::FrameAck(ack) => {
            payload.extend_from_slice(&ack.presented_seq.to_le_bytes());
        }
        DisplayMessage::InputEvent(event) => {
            payload.extend_from_slice(&event.seq.to_le_bytes());
            match event.kind {
                InputEventKind::Key { code, pressed } => {
                    payload.push(1);
                    payload.extend_from_slice(&code.to_le_bytes());
                    payload.push(u8::from(pressed));
                }
                InputEventKind::PointerMove { dx, dy } => {
                    payload.push(2);
                    payload.extend_from_slice(&dx.to_le_bytes());
                    payload.extend_from_slice(&dy.to_le_bytes());
                }
                InputEventKind::PointerButton { buttons } => {
                    payload.push(3);
                    payload.push(buttons);
                }
            }
            payload.push(match event.trusted_source {
                InputSource::HardwareTrusted => 0,
                InputSource::SyntheticRejected => 1,
            });
        }
        DisplayMessage::FocusChange(focus) => {
            payload.extend_from_slice(&focus.window_id.to_le_bytes());
            payload.push(u8::from(focus.protected_band_focused));
        }
    }
    payload
}

fn parse_present_frame(payload: &[u8]) -> Result<PresentFrame, ProtocolError> {
    let mut pos = 0usize;
    let width = read_u32(payload, &mut pos)?;
    let height = read_u32(payload, &mut pos)?;
    let hash_tag = read_u8(payload, &mut pos)?;
    let region_bounds_hash = match hash_tag {
        0 => None,
        1 => Some(read_u64(payload, &mut pos)?),
        other => return Err(ProtocolError::InvalidOptionTag(other)),
    };
    let untrusted = read_bool(payload, &mut pos)?;
    let covers_protected_band = read_bool(payload, &mut pos)?;
    if pos != payload.len() {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(PresentFrame {
        width,
        height,
        region_bounds_hash,
        untrusted,
        covers_protected_band,
    })
}

fn parse_frame_ack(payload: &[u8]) -> Result<FrameAck, ProtocolError> {
    let mut pos = 0usize;
    let presented_seq = read_u64(payload, &mut pos)?;
    if pos != payload.len() {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(FrameAck { presented_seq })
}

fn parse_input_event(payload: &[u8]) -> Result<InputEvent, ProtocolError> {
    let mut pos = 0usize;
    let seq = read_u64(payload, &mut pos)?;
    let kind_tag = read_u8(payload, &mut pos)?;
    let kind = match kind_tag {
        1 => {
            let code = read_u32(payload, &mut pos)?;
            let pressed = read_bool(payload, &mut pos)?;
            InputEventKind::Key { code, pressed }
        }
        2 => {
            let dx = read_i16(payload, &mut pos)?;
            let dy = read_i16(payload, &mut pos)?;
            InputEventKind::PointerMove { dx, dy }
        }
        3 => {
            let buttons = read_u8(payload, &mut pos)?;
            InputEventKind::PointerButton { buttons }
        }
        other => return Err(ProtocolError::InvalidInputKind(other)),
    };
    let source_tag = read_u8(payload, &mut pos)?;
    let trusted_source = match source_tag {
        0 => InputSource::HardwareTrusted,
        1 => InputSource::SyntheticRejected,
        other => return Err(ProtocolError::InvalidInputSource(other)),
    };
    if pos != payload.len() {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(InputEvent {
        seq,
        kind,
        trusted_source,
    })
}

fn parse_focus_change(payload: &[u8]) -> Result<FocusChange, ProtocolError> {
    let mut pos = 0usize;
    let window_id = read_u32(payload, &mut pos)?;
    let protected_band_focused = read_bool(payload, &mut pos)?;
    if pos != payload.len() {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(FocusChange {
        window_id,
        protected_band_focused,
    })
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Result<u8, ProtocolError> {
    let raw = read_array::<1>(bytes, pos)?;
    Ok(raw[0])
}

fn read_bool(bytes: &[u8], pos: &mut usize) -> Result<bool, ProtocolError> {
    match read_u8(bytes, pos)? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(ProtocolError::InvalidBool(other)),
    }
}

fn read_i16(bytes: &[u8], pos: &mut usize) -> Result<i16, ProtocolError> {
    Ok(i16::from_le_bytes(read_array::<2>(bytes, pos)?))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, ProtocolError> {
    Ok(u32::from_le_bytes(read_array::<4>(bytes, pos)?))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, ProtocolError> {
    Ok(u64::from_le_bytes(read_array::<8>(bytes, pos)?))
}

fn read_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Result<[u8; N], ProtocolError> {
    let end = pos
        .checked_add(N)
        .ok_or(ProtocolError::LengthMismatch)?;
    let slice = bytes
        .get(*pos..end)
        .ok_or(ProtocolError::LengthMismatch)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    *pos = end;
    Ok(out)
}

fn crc32_parts(prefix: &[u8], payload: &[u8]) -> u32 {
    const TABLE: [u32; 256] = build_crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in prefix.iter().chain(payload.iter()) {
        let idx = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
    }
    crc ^ 0xFFFF_FFFF
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_frame(hash: Option<u64>) -> PresentFrame {
        PresentFrame {
            width: APPROVED_VIEWPORT_WIDTH,
            height: APPROVED_VIEWPORT_HEIGHT,
            region_bounds_hash: hash,
            untrusted: false,
            covers_protected_band: false,
        }
    }

    fn key_event(seq: u64, code: u32, pressed: bool) -> InputEvent {
        InputEvent {
            seq,
            kind: InputEventKind::Key { code, pressed },
            trusted_source: InputSource::HardwareTrusted,
        }
    }

    fn raw_frame(msg_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u16;
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(PROTOCOL_VERSION);
        out.push(msg_type);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(payload);
        let crc = crc32_parts(&out[..OFFSET_CRC], payload);
        out[OFFSET_CRC..HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
        out
    }

    fn refresh_crc(bytes: &mut [u8]) {
        if bytes.len() >= HEADER_LEN {
            let crc = crc32_parts(&bytes[..OFFSET_CRC], &bytes[HEADER_LEN..]);
            bytes[OFFSET_CRC..HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
        }
    }

    fn present_payload(
        width: u32,
        height: u32,
        hash: Option<u64>,
        untrusted: bool,
        covers: bool,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&width.to_le_bytes());
        payload.extend_from_slice(&height.to_le_bytes());
        match hash {
            Some(value) => {
                payload.push(1);
                payload.extend_from_slice(&value.to_le_bytes());
            }
            None => payload.push(0),
        }
        payload.push(u8::from(untrusted));
        payload.push(u8::from(covers));
        payload
    }

    #[test]
    fn constants_match_preview_contract() {
        assert_eq!(MAGIC, b"AUXDSP1\0");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(APPROVED_VIEWPORT_WIDTH, 640);
        assert_eq!(APPROVED_VIEWPORT_HEIGHT, 400);
        assert_eq!(PROTECTED_BAND_Y, 372);
        assert_eq!(PROTECTED_BAND_HEIGHT, 28);
        assert_eq!(PROTECTED_BAND_Y + PROTECTED_BAND_HEIGHT, 400);
        assert!(!is_protected_band_y(371));
        assert!(is_protected_band_y(372));
        assert!(is_protected_band_y(399));
        assert_eq!(HEADER_LEN, 16);
        assert_eq!(MAX_MESSAGE_LEN, 35);
    }

    #[test]
    fn round_trips_every_message_variant() {
        let messages = [
            DisplayMessage::PresentFrame(valid_frame(None)),
            DisplayMessage::PresentFrame(valid_frame(Some(0x0102_0304_0506_0708))),
            DisplayMessage::FrameAck(FrameAck {
                presented_seq: 0xFEDC_BA98_7654_3210,
            }),
            DisplayMessage::InputEvent(key_event(7, 0x201, true)),
            DisplayMessage::InputEvent(key_event(8, 0x1B, false)),
            DisplayMessage::InputEvent(InputEvent {
                seq: 9,
                kind: InputEventKind::PointerMove { dx: -640, dy: 400 },
                trusted_source: InputSource::HardwareTrusted,
            }),
            DisplayMessage::InputEvent(InputEvent {
                seq: 10,
                kind: InputEventKind::PointerButton { buttons: 0b101 },
                trusted_source: InputSource::HardwareTrusted,
            }),
            DisplayMessage::FocusChange(FocusChange {
                window_id: 0xDEAD_BEEF,
                protected_band_focused: false,
            }),
        ];
        let expected_lengths = [27usize, 35, 24, 31, 31, 30, 27, 21];
        for (message, expected_len) in messages.iter().zip(expected_lengths) {
            let encoded = match message.encode() {
                Ok(bytes) => bytes,
                Err(err) => {
                    assert_eq!(err, ProtocolError::ChecksumMismatch);
                    Vec::new()
                }
            };
            assert_eq!(encoded.len(), expected_len);
            assert!(encoded.len() <= MAX_MESSAGE_LEN);
            assert_eq!(&encoded[..8], &MAGIC[..]);
            assert_eq!(encoded[8], PROTOCOL_VERSION);
            assert_eq!(encoded[9], message.message_type());
            let payload_len = u16::from_le_bytes([encoded[10], encoded[11]]) as usize;
            assert_eq!(payload_len, expected_len - HEADER_LEN);
            assert_eq!(DisplayMessage::decode(&encoded), Ok(*message));
        }
    }

    #[test]
    fn validates_present_frame_invariants() {
        let base = valid_frame(None);
        assert_eq!(DisplayMessage::PresentFrame(base).validate(), Ok(()));

        let mut untrusted = base;
        untrusted.untrusted = true;
        assert_eq!(
            DisplayMessage::PresentFrame(untrusted).validate(),
            Err(ProtocolError::UntrustedFrame)
        );
        assert!(DisplayMessage::PresentFrame(untrusted).encode().is_err());

        let mut covers = base;
        covers.covers_protected_band = true;
        assert_eq!(
            DisplayMessage::PresentFrame(covers).validate(),
            Err(ProtocolError::FrameCoversProtectedBand)
        );
        assert!(DisplayMessage::PresentFrame(covers).encode().is_err());

        for (width, height) in [
            (0, 400),
            (639, 400),
            (641, 400),
            (640, 0),
            (640, 399),
            (640, 401),
            (u32::MAX, u32::MAX),
        ] {
            let mut bad = base;
            bad.width = width;
            bad.height = height;
            assert_eq!(
                DisplayMessage::PresentFrame(bad).validate(),
                Err(ProtocolError::InvalidViewport)
            );
            assert!(DisplayMessage::PresentFrame(bad).encode().is_err());
        }

        // Valid CRC but invalid declared invariants must also fail decode.
        let payload = present_payload(640, 400, None, true, false);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Err(ProtocolError::UntrustedFrame)
        );
        let payload = present_payload(640, 400, None, false, true);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Err(ProtocolError::FrameCoversProtectedBand)
        );
        let payload = present_payload(639, 400, None, false, false);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Err(ProtocolError::InvalidViewport)
        );
    }

    #[test]
    fn validates_input_event_bounds_and_provenance() {
        assert_eq!(
            DisplayMessage::InputEvent(key_event(1, 1, true)).validate(),
            Ok(())
        );
        assert_eq!(
            DisplayMessage::InputEvent(key_event(1, MAX_KEY_CODE, false)).validate(),
            Ok(())
        );
        for code in [0, MAX_KEY_CODE + 1, u32::MAX] {
            assert_eq!(
                DisplayMessage::InputEvent(key_event(1, code, true)).validate(),
                Err(ProtocolError::KeyCodeOutOfBounds)
            );
            assert!(DisplayMessage::InputEvent(key_event(1, code, true))
                .encode()
                .is_err());
        }

        let valid_moves = [
            (0, 0),
            (MAX_POINTER_DELTA_X, MAX_POINTER_DELTA_Y),
            (-MAX_POINTER_DELTA_X, -MAX_POINTER_DELTA_Y),
            (1, -1),
        ];
        for (dx, dy) in valid_moves {
            let event = InputEvent {
                seq: 1,
                kind: InputEventKind::PointerMove { dx, dy },
                trusted_source: InputSource::HardwareTrusted,
            };
            assert_eq!(DisplayMessage::InputEvent(event).validate(), Ok(()));
            assert!(DisplayMessage::InputEvent(event).encode().is_ok());
        }
        let invalid_moves = [
            (MAX_POINTER_DELTA_X + 1, 0),
            (-MAX_POINTER_DELTA_X - 1, 0),
            (0, MAX_POINTER_DELTA_Y + 1),
            (0, -MAX_POINTER_DELTA_Y - 1),
            (i16::MAX, i16::MIN),
        ];
        for (dx, dy) in invalid_moves {
            let event = InputEvent {
                seq: 1,
                kind: InputEventKind::PointerMove { dx, dy },
                trusted_source: InputSource::HardwareTrusted,
            };
            assert_eq!(
                DisplayMessage::InputEvent(event).validate(),
                Err(ProtocolError::PointerDeltaOutOfBounds)
            );
            assert!(DisplayMessage::InputEvent(event).encode().is_err());
        }

        let synthetic = InputEvent {
            seq: 1,
            kind: InputEventKind::PointerButton { buttons: 1 },
            trusted_source: InputSource::SyntheticRejected,
        };
        assert_eq!(
            DisplayMessage::InputEvent(synthetic).validate(),
            Err(ProtocolError::SyntheticInputRejected)
        );
        assert!(DisplayMessage::InputEvent(synthetic).encode().is_err());
        assert!(!synthetic.is_approval_ready());
        assert!(!DisplayMessage::InputEvent(synthetic).is_approval_ready());
        assert!(key_event(1, 0x41, true).is_approval_ready());
        assert!(DisplayMessage::InputEvent(key_event(1, 0x41, true)).is_approval_ready());
        assert!(!DisplayMessage::FrameAck(FrameAck { presented_seq: 1 }).is_approval_ready());

        // Hand-framed synthetic source must be rejected on decode.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.push(3);
        payload.push(1);
        payload.push(1);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_INPUT_EVENT, &payload)),
            Err(ProtocolError::SyntheticInputRejected)
        );
    }

    #[test]
    fn enforces_monotonic_input_sequences() {
        let mut stream = InputEventStream::new();
        assert_eq!(stream.last_seq(), None);
        assert_eq!(stream.accept(&key_event(0, 1, true)), Ok(()));
        assert_eq!(stream.last_seq(), Some(0));
        assert_eq!(stream.accept(&key_event(2, 1, false)), Ok(()));
        assert_eq!(
            stream.accept(&key_event(2, 1, true)),
            Err(ProtocolError::NonMonotonicSequence { seq: 2, last: 2 })
        );
        assert_eq!(
            stream.accept(&key_event(1, 1, true)),
            Err(ProtocolError::NonMonotonicSequence { seq: 1, last: 2 })
        );
        assert_eq!(stream.last_seq(), Some(2));

        let synthetic = InputEvent {
            seq: 3,
            kind: InputEventKind::Key {
                code: 1,
                pressed: true,
            },
            trusted_source: InputSource::SyntheticRejected,
        };
        assert_eq!(
            stream.accept(&synthetic),
            Err(ProtocolError::SyntheticInputRejected)
        );
        assert_eq!(stream.last_seq(), Some(2));

        assert_eq!(stream.accept(&key_event(u64::MAX, 1, true)), Ok(()));
        assert_eq!(stream.last_seq(), Some(u64::MAX));
        assert_eq!(
            stream.accept(&key_event(u64::MAX, 1, true)),
            Err(ProtocolError::NonMonotonicSequence {
                seq: u64::MAX,
                last: u64::MAX
            })
        );

        let mut fresh = InputEventStream::default();
        assert_eq!(fresh.accept(&synthetic), Err(ProtocolError::SyntheticInputRejected));
        assert_eq!(fresh.last_seq(), None);
    }

    #[test]
    fn validates_focus_change() {
        let ok = FocusChange {
            window_id: 7,
            protected_band_focused: false,
        };
        assert_eq!(DisplayMessage::FocusChange(ok).validate(), Ok(()));
        let bad = FocusChange {
            window_id: 7,
            protected_band_focused: true,
        };
        assert_eq!(
            DisplayMessage::FocusChange(bad).validate(),
            Err(ProtocolError::ProtectedBandFocusRejected)
        );
        assert!(DisplayMessage::FocusChange(bad).encode().is_err());

        let mut payload = Vec::new();
        payload.extend_from_slice(&7u32.to_le_bytes());
        payload.push(1);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_FOCUS_CHANGE, &payload)),
            Err(ProtocolError::ProtectedBandFocusRejected)
        );
    }

    #[test]
    fn strict_decode_rejects_framing_errors() {
        let valid = match DisplayMessage::FrameAck(FrameAck { presented_seq: 42 }).encode() {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        assert!(DisplayMessage::decode(&[]).is_err());
        assert!(DisplayMessage::decode(&valid[..HEADER_LEN - 1]).is_err());
        assert!(DisplayMessage::decode(&valid[..valid.len() - 1]).is_err());

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            DisplayMessage::decode(&bad_magic),
            Err(ProtocolError::BadMagic)
        );

        let mut bad_version = valid.clone();
        bad_version[OFFSET_VERSION] = 2;
        refresh_crc(&mut bad_version);
        assert_eq!(
            DisplayMessage::decode(&bad_version),
            Err(ProtocolError::UnsupportedVersion(2))
        );

        let mut bad_type = valid.clone();
        bad_type[OFFSET_MSG_TYPE] = 9;
        refresh_crc(&mut bad_type);
        assert_eq!(
            DisplayMessage::decode(&bad_type),
            Err(ProtocolError::UnknownMessageType(9))
        );

        let mut oversized_decl = valid.clone();
        oversized_decl[OFFSET_PAYLOAD_LEN..OFFSET_CRC]
            .copy_from_slice(&((MAX_PAYLOAD_LEN as u16) + 1).to_le_bytes());
        refresh_crc(&mut oversized_decl);
        assert_eq!(
            DisplayMessage::decode(&oversized_decl),
            Err(ProtocolError::PayloadTooLarge)
        );

        let mut short_decl = valid.clone();
        short_decl[OFFSET_PAYLOAD_LEN..OFFSET_CRC].copy_from_slice(&4u16.to_le_bytes());
        refresh_crc(&mut short_decl);
        assert_eq!(
            DisplayMessage::decode(&short_decl),
            Err(ProtocolError::TrailingBytes)
        );

        let mut long_decl = valid.clone();
        long_decl[OFFSET_PAYLOAD_LEN..OFFSET_CRC].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            DisplayMessage::decode(&long_decl),
            Err(ProtocolError::TruncatedPayload)
        );

        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            DisplayMessage::decode(&trailing),
            Err(ProtocolError::TrailingBytes)
        );

        let mut bad_payload_crc = valid.clone();
        bad_payload_crc[HEADER_LEN] ^= 0x55;
        assert_eq!(
            DisplayMessage::decode(&bad_payload_crc),
            Err(ProtocolError::ChecksumMismatch)
        );

        let mut bad_header_crc = valid.clone();
        bad_header_crc[OFFSET_CRC] ^= 1;
        assert_eq!(
            DisplayMessage::decode(&bad_header_crc),
            Err(ProtocolError::ChecksumMismatch)
        );

        let huge = alloc::vec![0u8; MAX_MESSAGE_LEN + 1];
        assert_eq!(
            DisplayMessage::decode(&huge),
            Err(ProtocolError::MessageTooLarge)
        );
    }

    #[test]
    fn strict_decode_rejects_malformed_fields() {
        // Invalid option tag.
        let mut payload = Vec::new();
        payload.extend_from_slice(&640u32.to_le_bytes());
        payload.extend_from_slice(&400u32.to_le_bytes());
        payload.push(2);
        payload.extend_from_slice(&[0u8; 2]);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Err(ProtocolError::InvalidOptionTag(2))
        );

        // Invalid boolean in present frame.
        let mut payload = present_payload(640, 400, None, false, false);
        if let Some(byte) = payload.last_mut() {
            *byte = 2;
        }
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Err(ProtocolError::InvalidBool(2))
        );

        // PresentFrame with an optional region hash round-trips.
        let payload = present_payload(640, 400, Some(5), false, false);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_PRESENT_FRAME, &payload)),
            Ok(DisplayMessage::PresentFrame(valid_frame(Some(5))))
        );

        // Trailing payload byte on FrameAck.
        let mut ack_payload = Vec::new();
        ack_payload.extend_from_slice(&5u64.to_le_bytes());
        ack_payload.push(0);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_FRAME_ACK, &ack_payload)),
            Err(ProtocolError::TrailingBytes)
        );

        // Unknown input kind tag.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.push(4);
        payload.push(0);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_INPUT_EVENT, &payload)),
            Err(ProtocolError::InvalidInputKind(4))
        );

        // Unknown input source tag.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.push(3);
        payload.push(1);
        payload.push(2);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_INPUT_EVENT, &payload)),
            Err(ProtocolError::InvalidInputSource(2))
        );

        // Invalid boolean in key event.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.push(1);
        payload.extend_from_slice(&0x41u32.to_le_bytes());
        payload.push(2);
        payload.push(0);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_INPUT_EVENT, &payload)),
            Err(ProtocolError::InvalidBool(2))
        );

        // Truncated payload fields.
        let payload = [0u8; 3];
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_FRAME_ACK, &payload)),
            Err(ProtocolError::LengthMismatch)
        );

        // Invalid boolean in focus change.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(2);
        assert_eq!(
            DisplayMessage::decode(&raw_frame(MSG_FOCUS_CHANGE, &payload)),
            Err(ProtocolError::InvalidBool(2))
        );
    }

    #[test]
    fn decode_never_panics_on_arbitrary_input() {
        for len in 0..=(MAX_MESSAGE_LEN + 4) {
            let mut bytes = Vec::with_capacity(len);
            for i in 0..len {
                bytes.push((i.wrapping_mul(37).wrapping_add(len) & 0xFF) as u8);
            }
            let _ = DisplayMessage::decode(&bytes);
        }
        let mut state = 0x1234_5678u32;
        for len in 0..=(MAX_MESSAGE_LEN + 2) {
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                bytes.push((state >> 24) as u8);
            }
            let _ = DisplayMessage::decode(&bytes);
        }
    }
}
