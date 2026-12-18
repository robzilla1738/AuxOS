//! Bounded request/response protocol for the Ring-3 auxiliary filesystem service.
//!
//! The codec is `no_std` + `alloc`, deterministic, and free of unsafe code. Every frame is
//! length-delimited, versioned, and protected by a trailing CRC-32 (IEEE). Decoding rejects
//! truncated, oversized, corrupted, malformed, or trailing-garbage input without panicking.
//!
//! Wire format (all integers little-endian):
//! - magic: `b"AUXFSRPC"` (8 bytes)
//! - version: `u8` (currently 1)
//! - op: `u8` (request opcode, or [`OP_RESPONSE`] for responses)
//! - request_id: `u16`
//! - payload_len: `u32`
//! - crc32: `u32` over bytes `0..16` followed by the payload bytes
//! - payload: `payload_len` bytes (total frame size at most [`MAX_FRAME_SIZE`])
//!
//! Request payload layouts (all integers little-endian):
//! - `List`, `SnapshotSave`, `SnapshotRestore`, `Flush`: empty
//! - `Stat`, `Delete`: name length `u8` (1..=31), name bytes
//! - `Read`: name length `u8`, name bytes, `offset: u32`, `max_len: u32` (at most 512)
//! - `Write`: name length `u8`, name bytes, `offset: u32`, `commit: u8` (0 or 1),
//!   `data_len: u32` (at most 512), `data` bytes. `offset` is this chunk's byte position in the
//!   transfer: `0` starts (and replaces) staging for the name, while a nonzero offset must
//!   equal the current staged length. `commit = 1` commits staged data plus this chunk as the
//!   complete file.
//!
//! Response payload layouts:
//! - `Err`: status `u8` = 1, error code `u8`
//! - `Ok`: status `u8` = 0, payload kind `u8`:
//!   - `Empty` (0): no further bytes
//!   - `Read` (1): `offset: u32`, `total_len: u32`, `data_len: u32`, `data`
//!   - `List` (2): flags `u8`, optional `used_sectors: u32`, optional `version: u32`,
//!     entry count `u8`, then entries of name length `u8`, name bytes, `size: u32`
//!   - `Stat` (3): flags `u8`, `size: u32`, optional `used_sectors: u32`, optional `version: u32`

use alloc::string::String;
use alloc::vec::Vec;

/// Protocol magic placed at the start of every frame.
pub const PROTOCOL_MAGIC: [u8; 8] = *b"AUXFSRPC";
/// Protocol version byte.
pub const PROTOCOL_VERSION: u8 = 1;
/// Fixed header size in bytes (magic, version, op, request id, payload length, checksum).
pub const HEADER_LEN: usize = 20;
/// Maximum complete frame size in bytes (header plus payload).
pub const MAX_FRAME_SIZE: usize = 1024;
/// Maximum payload size in bytes.
pub const MAX_PAYLOAD_SIZE: usize = MAX_FRAME_SIZE - HEADER_LEN;
/// Maximum encoded name field length in bytes.
pub const MAX_PATH_LEN: usize = 64;
/// Maximum valid file name length in ASCII bytes (matches AuxFS).
pub const MAX_NAME_LEN: usize = 31;
/// Maximum remote write chunk size in bytes.
pub const MAX_WRITE_CHUNK: usize = 512;
/// Maximum remote read chunk size in bytes.
pub const MAX_READ_LEN: usize = 512;
/// Maximum number of entries returned in one list response.
pub const MAX_LIST_ENTRIES: usize = 16;

/// Request opcode: list files.
pub const OP_LIST: u8 = 0x01;
/// Request opcode: stat one file.
pub const OP_STAT: u8 = 0x02;
/// Request opcode: read a bounded range of one file.
pub const OP_READ: u8 = 0x03;
/// Request opcode: write a bounded chunk to one file.
pub const OP_WRITE: u8 = 0x04;
/// Request opcode: delete one file.
pub const OP_DELETE: u8 = 0x05;
/// Request opcode: save a workspace snapshot.
pub const OP_SNAPSHOT_SAVE: u8 = 0x06;
/// Request opcode: restore a workspace snapshot.
pub const OP_SNAPSHOT_RESTORE: u8 = 0x07;
/// Request opcode: flush pending writes.
pub const OP_FLUSH: u8 = 0x08;
/// Opcode used by every response frame.
pub const OP_RESPONSE: u8 = 0xFF;

const HEADER_VERSION_OFFSET: usize = 8;
const HEADER_OP_OFFSET: usize = 9;
const HEADER_REQUEST_ID_OFFSET: usize = 10;
const HEADER_PAYLOAD_LEN_OFFSET: usize = 12;
const HEADER_CRC_OFFSET: usize = 16;

const STATUS_OK: u8 = 0;
const STATUS_ERR: u8 = 1;

const PAYLOAD_KIND_EMPTY: u8 = 0;
const PAYLOAD_KIND_READ: u8 = 1;
const PAYLOAD_KIND_LIST: u8 = 2;
const PAYLOAD_KIND_STAT: u8 = 3;

const LIST_FLAG_USED_SECTORS: u8 = 0x01;
const LIST_FLAG_VERSION: u8 = 0x02;
const LIST_FLAG_TRUNCATED: u8 = 0x04;
const LIST_FLAG_MASK: u8 =
    LIST_FLAG_USED_SECTORS | LIST_FLAG_VERSION | LIST_FLAG_TRUNCATED;

const STAT_FLAG_USED_SECTORS: u8 = 0x01;
const STAT_FLAG_VERSION: u8 = 0x02;
const STAT_FLAG_MASK: u8 = STAT_FLAG_USED_SECTORS | STAT_FLAG_VERSION;

const MAX_READ_LEN_U32: u32 = MAX_READ_LEN as u32;
const MAX_WRITE_CHUNK_U32: u32 = MAX_WRITE_CHUNK as u32;

/// Service-level storage failure code carried by [`Response::Err`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StorageErrorCode {
    /// The named file does not exist.
    NotFound = 0,
    /// The named file already exists.
    Exists = 1,
    /// The volume has no room for the operation.
    NoSpace = 2,
    /// The supplied file name is invalid.
    BadName = 3,
    /// The backing device failed.
    Io = 4,
    /// On-disk metadata or data failed validation.
    Corrupt = 5,
    /// The caller lacks authority for the operation.
    Denied = 6,
    /// The request or data exceeded a bound.
    TooLarge = 7,
    /// The request was otherwise malformed.
    Invalid = 8,
    /// The service is busy; the caller may retry.
    Busy = 9,
}

impl StorageErrorCode {
    /// Encode this code as its wire byte.
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    /// Decode a wire byte, returning `None` for unknown codes.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::NotFound),
            1 => Some(Self::Exists),
            2 => Some(Self::NoSpace),
            3 => Some(Self::BadName),
            4 => Some(Self::Io),
            5 => Some(Self::Corrupt),
            6 => Some(Self::Denied),
            7 => Some(Self::TooLarge),
            8 => Some(Self::Invalid),
            9 => Some(Self::Busy),
            _ => None,
        }
    }
}

/// Failure returned by framing, encoding, or decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input ended before a required header or field was complete.
    Truncated,
    /// Input or a field exceeded a protocol bound.
    TooLarge,
    /// Bytes remained after the declared frame or payload ended.
    TrailingBytes,
    /// Frame magic did not match [`PROTOCOL_MAGIC`].
    BadMagic,
    /// Frame version did not match [`PROTOCOL_VERSION`].
    UnsupportedVersion,
    /// Opcode was unknown or inappropriate for the expected frame direction.
    BadOpcode,
    /// Frame checksum did not match its contents.
    BadChecksum,
    /// A file name failed AuxFS name validation.
    BadName,
    /// Payload fields were inconsistent or used reserved values.
    InvalidPayload,
}

/// One request sent from a client to the storage service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// List files, at most [`MAX_LIST_ENTRIES`] per response.
    List,
    /// Return metadata for one file.
    Stat {
        /// File name.
        name: String,
    },
    /// Read a bounded range of one file.
    Read {
        /// File name.
        name: String,
        /// Byte offset within the file.
        offset: u32,
        /// Maximum bytes requested, at most [`MAX_READ_LEN`].
        max_len: u32,
    },
    /// Write a bounded chunk to one file.
    Write {
        /// File name.
        name: String,
        /// Byte position of this chunk in the staged transfer; `0` starts a fresh transfer.
        offset: u32,
        /// Bytes to write, at most [`MAX_WRITE_CHUNK`].
        data: Vec<u8>,
        /// Whether the service should commit and make the write durable.
        commit: bool,
    },
    /// Delete one file.
    Delete {
        /// File name.
        name: String,
    },
    /// Save the workspace as a snapshot.
    SnapshotSave,
    /// Restore the workspace from a snapshot.
    SnapshotRestore,
    /// Flush pending writes.
    Flush,
}

impl Request {
    /// Wire opcode for this request.
    pub fn opcode(&self) -> u8 {
        match self {
            Self::List => OP_LIST,
            Self::Stat { .. } => OP_STAT,
            Self::Read { .. } => OP_READ,
            Self::Write { .. } => OP_WRITE,
            Self::Delete { .. } => OP_DELETE,
            Self::SnapshotSave => OP_SNAPSHOT_SAVE,
            Self::SnapshotRestore => OP_SNAPSHOT_RESTORE,
            Self::Flush => OP_FLUSH,
        }
    }
}

/// One file entry in a list response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// File name.
    pub name: String,
    /// File size in bytes.
    pub size: u32,
}

/// Payload of a successful read response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPayload {
    /// Offset of the returned slice within the file.
    pub offset: u32,
    /// Total size of the file at the time of the read.
    pub total_len: u32,
    /// Returned bytes, at most [`MAX_READ_LEN`].
    pub data: Vec<u8>,
}

/// Payload of a successful list response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPayload {
    /// Optional used-sector count for the volume.
    pub used_sectors: Option<u32>,
    /// Optional volume format or generation version.
    pub version: Option<u32>,
    /// Whether more entries exist beyond this bounded response.
    pub truncated: bool,
    /// Returned entries, at most [`MAX_LIST_ENTRIES`].
    pub entries: Vec<FileEntry>,
}

/// Payload of a successful stat response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatPayload {
    /// File size in bytes.
    pub size: u32,
    /// Optional used-sector count for the volume.
    pub used_sectors: Option<u32>,
    /// Optional volume format or generation version.
    pub version: Option<u32>,
}

/// Typed payload of a successful response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponsePayload {
    /// No additional data (write, delete, flush, snapshot).
    Empty,
    /// Data returned by a read request.
    Read(ReadPayload),
    /// File listing returned by a list request.
    List(ListPayload),
    /// Metadata returned by a stat request.
    Stat(StatPayload),
}

/// One response sent from the storage service to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Operation succeeded with the given payload.
    Ok {
        /// Response payload.
        payload: ResponsePayload,
    },
    /// Operation failed with a storage error code.
    Err(StorageErrorCode),
}

/// Returns `true` when `name` obeys the AuxFS name rules: 1 to [`MAX_NAME_LEN`]
/// printable ASCII bytes, with no `'/'` and no control characters.
pub fn validate_name(name: &str) -> bool {
    validate_name_bytes(name.as_bytes())
}

/// Byte-slice form of [`validate_name`]; useful when validating untrusted wire bytes.
pub fn validate_name_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes
            .iter()
            .all(|&byte| (0x20..=0x7E).contains(&byte) && byte != b'/')
}

/// Returns a bounded slice of `data` starting at `offset`.
///
/// An offset at or past the end yields an empty slice. `max_len` is capped at
/// [`MAX_READ_LEN`], and the result is clamped to the remaining data.
pub fn bounded_slice(data: &[u8], offset: u32, max_len: u32) -> &[u8] {
    let start = match usize::try_from(offset) {
        Ok(value) if value < data.len() => value,
        _ => return &[],
    };
    let requested = match usize::try_from(max_len) {
        Ok(value) => value.min(MAX_READ_LEN),
        Err(_) => MAX_READ_LEN,
    };
    let end = start.saturating_add(requested).min(data.len());
    match data.get(start..end) {
        Some(slice) => slice,
        None => &[],
    }
}

/// CRC-32 (IEEE, polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, final XOR `0xFFFFFFFF`).
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

fn crc32_update(state: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = build_crc32_table();
    let mut crc = state;
    for &byte in data {
        let table_index = usize::from(((crc ^ u32::from(byte)) & 0xFF) as u8);
        let table_value = match TABLE.get(table_index) {
            Some(&value) => value,
            None => 0,
        };
        crc = (crc >> 8) ^ table_value;
    }
    crc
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

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        let byte = match self.bytes.get(self.pos) {
            Some(&value) => value,
            None => return Err(ProtocolError::Truncated),
        };
        self.pos = self.pos.checked_add(1).ok_or(ProtocolError::Truncated)?;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self.pos.checked_add(len).ok_or(ProtocolError::Truncated)?;
        let slice = match self.bytes.get(self.pos..end) {
            Some(value) => value,
            None => return Err(ProtocolError::Truncated),
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        let raw = self.read_bytes(4)?;
        let bytes: [u8; 4] = raw.try_into().map_err(|_| ProtocolError::Truncated)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_bool(&mut self) -> Result<bool, ProtocolError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::InvalidPayload),
        }
    }

    fn read_name(&mut self) -> Result<String, ProtocolError> {
        let len = usize::from(self.read_u8()?);
        if len == 0 || len > MAX_PATH_LEN {
            return Err(ProtocolError::BadName);
        }
        let bytes = self.read_bytes(len)?;
        if !validate_name_bytes(bytes) {
            return Err(ProtocolError::BadName);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| ProtocolError::BadName)?;
        Ok(String::from(text))
    }

    fn finish(&self) -> Result<(), ProtocolError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(ProtocolError::TrailingBytes)
        }
    }
}

struct FrameParts<'a> {
    op: u8,
    request_id: u16,
    payload: &'a [u8],
}

fn le_u16_at(bytes: &[u8], at: usize) -> Result<u16, ProtocolError> {
    let end = at.checked_add(2).ok_or(ProtocolError::Truncated)?;
    let raw = bytes.get(at..end).ok_or(ProtocolError::Truncated)?;
    let mut value = [0u8; 2];
    value.copy_from_slice(raw);
    Ok(u16::from_le_bytes(value))
}

fn le_u32_at(bytes: &[u8], at: usize) -> Result<u32, ProtocolError> {
    let end = at.checked_add(4).ok_or(ProtocolError::Truncated)?;
    let raw = bytes.get(at..end).ok_or(ProtocolError::Truncated)?;
    let mut value = [0u8; 4];
    value.copy_from_slice(raw);
    Ok(u32::from_le_bytes(value))
}

fn build_frame(op: u8, request_id: u16, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::TooLarge);
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| ProtocolError::TooLarge)?;

    let mut header = [0u8; HEADER_LEN];
    header[..PROTOCOL_MAGIC.len()].copy_from_slice(PROTOCOL_MAGIC.as_slice());
    header[HEADER_VERSION_OFFSET] = PROTOCOL_VERSION;
    header[HEADER_OP_OFFSET] = op;
    header[HEADER_REQUEST_ID_OFFSET..HEADER_REQUEST_ID_OFFSET + 2]
        .copy_from_slice(&request_id.to_le_bytes());
    header[HEADER_PAYLOAD_LEN_OFFSET..HEADER_PAYLOAD_LEN_OFFSET + 4]
        .copy_from_slice(&payload_len.to_le_bytes());

    let prefix = header
        .get(..HEADER_CRC_OFFSET)
        .ok_or(ProtocolError::InvalidPayload)?;
    let mut state = crc32_update(0xFFFF_FFFF, prefix);
    state = crc32_update(state, payload);
    let checksum = state ^ 0xFFFF_FFFF;
    header[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());

    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn parse_frame(frame: &[u8]) -> Result<FrameParts<'_>, ProtocolError> {
    if frame.len() > MAX_FRAME_SIZE {
        return Err(ProtocolError::TooLarge);
    }
    if frame.len() < HEADER_LEN {
        return Err(ProtocolError::Truncated);
    }

    let magic = frame.get(..PROTOCOL_MAGIC.len()).ok_or(ProtocolError::Truncated)?;
    if magic != PROTOCOL_MAGIC.as_slice() {
        return Err(ProtocolError::BadMagic);
    }
    let version = *frame
        .get(HEADER_VERSION_OFFSET)
        .ok_or(ProtocolError::Truncated)?;
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let op = *frame.get(HEADER_OP_OFFSET).ok_or(ProtocolError::Truncated)?;
    let request_id = le_u16_at(frame, HEADER_REQUEST_ID_OFFSET)?;
    let payload_len = le_u32_at(frame, HEADER_PAYLOAD_LEN_OFFSET)?;
    let payload_len = usize::try_from(payload_len).map_err(|_| ProtocolError::TooLarge)?;
    if payload_len > MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::TooLarge);
    }

    let actual_payload_len = frame.len().saturating_sub(HEADER_LEN);
    if actual_payload_len < payload_len {
        return Err(ProtocolError::Truncated);
    }
    if actual_payload_len > payload_len {
        return Err(ProtocolError::TrailingBytes);
    }
    let payload = frame
        .get(HEADER_LEN..HEADER_LEN + payload_len)
        .ok_or(ProtocolError::Truncated)?;

    let stored_crc = le_u32_at(frame, HEADER_CRC_OFFSET)?;
    let prefix = frame
        .get(..HEADER_CRC_OFFSET)
        .ok_or(ProtocolError::Truncated)?;
    let mut state = crc32_update(0xFFFF_FFFF, prefix);
    state = crc32_update(state, payload);
    let computed_crc = state ^ 0xFFFF_FFFF;
    if computed_crc != stored_crc {
        return Err(ProtocolError::BadChecksum);
    }

    Ok(FrameParts {
        op,
        request_id,
        payload,
    })
}

fn push_name(out: &mut Vec<u8>, name: &str) -> Result<(), ProtocolError> {
    if !validate_name(name) {
        return Err(ProtocolError::BadName);
    }
    let bytes = name.as_bytes();
    if bytes.len() > MAX_PATH_LEN {
        return Err(ProtocolError::BadName);
    }
    let len = u8::try_from(bytes.len()).map_err(|_| ProtocolError::BadName)?;
    out.push(len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_request_payload(request: &Request) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::new();
    match request {
        Request::List | Request::SnapshotSave | Request::SnapshotRestore | Request::Flush => {}
        Request::Stat { name } | Request::Delete { name } => push_name(&mut payload, name)?,
        Request::Read {
            name,
            offset,
            max_len,
        } => {
            push_name(&mut payload, name)?;
            if *max_len > MAX_READ_LEN_U32 {
                return Err(ProtocolError::TooLarge);
            }
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(&max_len.to_le_bytes());
        }
        Request::Write {
            name,
            offset,
            data,
            commit,
        } => {
            push_name(&mut payload, name)?;
            if data.len() > MAX_WRITE_CHUNK {
                return Err(ProtocolError::TooLarge);
            }
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.push(if *commit { 1 } else { 0 });
            let data_len =
                u32::try_from(data.len()).map_err(|_| ProtocolError::TooLarge)?;
            if data_len > MAX_WRITE_CHUNK_U32 {
                return Err(ProtocolError::TooLarge);
            }
            payload.extend_from_slice(&data_len.to_le_bytes());
            payload.extend_from_slice(data);
        }
    }
    Ok(payload)
}

fn decode_request_payload(opcode: u8, payload: &[u8]) -> Result<Request, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let request = match opcode {
        OP_LIST => Request::List,
        OP_STAT => Request::Stat {
            name: cursor.read_name()?,
        },
        OP_DELETE => Request::Delete {
            name: cursor.read_name()?,
        },
        OP_READ => {
            let name = cursor.read_name()?;
            let offset = cursor.read_u32()?;
            let max_len = cursor.read_u32()?;
            if max_len > MAX_READ_LEN_U32 {
                return Err(ProtocolError::TooLarge);
            }
            Request::Read {
                name,
                offset,
                max_len,
            }
        }
        OP_WRITE => {
            let name = cursor.read_name()?;
            let offset = cursor.read_u32()?;
            let commit = cursor.read_bool()?;
            let data_len = cursor.read_u32()?;
            if data_len > MAX_WRITE_CHUNK_U32 {
                return Err(ProtocolError::TooLarge);
            }
            let data_len = usize::try_from(data_len).map_err(|_| ProtocolError::TooLarge)?;
            let data = cursor.read_bytes(data_len)?.to_vec();
            Request::Write {
                name,
                offset,
                data,
                commit,
            }
        }
        OP_SNAPSHOT_SAVE => Request::SnapshotSave,
        OP_SNAPSHOT_RESTORE => Request::SnapshotRestore,
        OP_FLUSH => Request::Flush,
        _ => return Err(ProtocolError::BadOpcode),
    };
    cursor.finish()?;
    Ok(request)
}

fn encode_response_payload(response: &Response) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::new();
    match response {
        Response::Err(code) => {
            payload.push(STATUS_ERR);
            payload.push(code.to_byte());
        }
        Response::Ok { payload: body } => {
            payload.push(STATUS_OK);
            match body {
                ResponsePayload::Empty => payload.push(PAYLOAD_KIND_EMPTY),
                ResponsePayload::Read(read) => {
                    if read.data.len() > MAX_READ_LEN {
                        return Err(ProtocolError::TooLarge);
                    }
                    let data_len = u32::try_from(read.data.len())
                        .map_err(|_| ProtocolError::TooLarge)?;
                    if data_len > MAX_READ_LEN_U32 {
                        return Err(ProtocolError::TooLarge);
                    }
                    payload.push(PAYLOAD_KIND_READ);
                    payload.extend_from_slice(&read.offset.to_le_bytes());
                    payload.extend_from_slice(&read.total_len.to_le_bytes());
                    payload.extend_from_slice(&data_len.to_le_bytes());
                    payload.extend_from_slice(&read.data);
                }
                ResponsePayload::List(list) => {
                    if list.entries.len() > MAX_LIST_ENTRIES {
                        return Err(ProtocolError::TooLarge);
                    }
                    let entry_count =
                        u8::try_from(list.entries.len()).map_err(|_| ProtocolError::TooLarge)?;
                    let mut flags = 0u8;
                    if list.used_sectors.is_some() {
                        flags |= LIST_FLAG_USED_SECTORS;
                    }
                    if list.version.is_some() {
                        flags |= LIST_FLAG_VERSION;
                    }
                    if list.truncated {
                        flags |= LIST_FLAG_TRUNCATED;
                    }
                    payload.push(PAYLOAD_KIND_LIST);
                    payload.push(flags);
                    if let Some(used_sectors) = list.used_sectors {
                        payload.extend_from_slice(&used_sectors.to_le_bytes());
                    }
                    if let Some(version) = list.version {
                        payload.extend_from_slice(&version.to_le_bytes());
                    }
                    payload.push(entry_count);
                    for entry in &list.entries {
                        push_name(&mut payload, &entry.name)?;
                        payload.extend_from_slice(&entry.size.to_le_bytes());
                    }
                }
                ResponsePayload::Stat(stat) => {
                    let mut flags = 0u8;
                    if stat.used_sectors.is_some() {
                        flags |= STAT_FLAG_USED_SECTORS;
                    }
                    if stat.version.is_some() {
                        flags |= STAT_FLAG_VERSION;
                    }
                    payload.push(PAYLOAD_KIND_STAT);
                    payload.push(flags);
                    payload.extend_from_slice(&stat.size.to_le_bytes());
                    if let Some(used_sectors) = stat.used_sectors {
                        payload.extend_from_slice(&used_sectors.to_le_bytes());
                    }
                    if let Some(version) = stat.version {
                        payload.extend_from_slice(&version.to_le_bytes());
                    }
                }
            }
        }
    }
    Ok(payload)
}

fn decode_response_payload(payload: &[u8]) -> Result<Response, ProtocolError> {
    let mut cursor = Cursor::new(payload);
    let status = cursor.read_u8()?;
    let response = match status {
        STATUS_OK => {
            let kind = cursor.read_u8()?;
            let body = match kind {
                PAYLOAD_KIND_EMPTY => ResponsePayload::Empty,
                PAYLOAD_KIND_READ => {
                    let offset = cursor.read_u32()?;
                    let total_len = cursor.read_u32()?;
                    let data_len = cursor.read_u32()?;
                    if data_len > MAX_READ_LEN_U32 {
                        return Err(ProtocolError::TooLarge);
                    }
                    let data_len =
                        usize::try_from(data_len).map_err(|_| ProtocolError::TooLarge)?;
                    let data = cursor.read_bytes(data_len)?.to_vec();
                    ResponsePayload::Read(ReadPayload {
                        offset,
                        total_len,
                        data,
                    })
                }
                PAYLOAD_KIND_LIST => {
                    let flags = cursor.read_u8()?;
                    if flags & !LIST_FLAG_MASK != 0 {
                        return Err(ProtocolError::InvalidPayload);
                    }
                    let used_sectors = if flags & LIST_FLAG_USED_SECTORS != 0 {
                        Some(cursor.read_u32()?)
                    } else {
                        None
                    };
                    let version = if flags & LIST_FLAG_VERSION != 0 {
                        Some(cursor.read_u32()?)
                    } else {
                        None
                    };
                    let truncated = flags & LIST_FLAG_TRUNCATED != 0;
                    let entry_count = usize::from(cursor.read_u8()?);
                    if entry_count > MAX_LIST_ENTRIES {
                        return Err(ProtocolError::TooLarge);
                    }
                    let mut entries = Vec::with_capacity(entry_count);
                    for _ in 0..entry_count {
                        let name = cursor.read_name()?;
                        let size = cursor.read_u32()?;
                        entries.push(FileEntry { name, size });
                    }
                    ResponsePayload::List(ListPayload {
                        used_sectors,
                        version,
                        truncated,
                        entries,
                    })
                }
                PAYLOAD_KIND_STAT => {
                    let flags = cursor.read_u8()?;
                    if flags & !STAT_FLAG_MASK != 0 {
                        return Err(ProtocolError::InvalidPayload);
                    }
                    let size = cursor.read_u32()?;
                    let used_sectors = if flags & STAT_FLAG_USED_SECTORS != 0 {
                        Some(cursor.read_u32()?)
                    } else {
                        None
                    };
                    let version = if flags & STAT_FLAG_VERSION != 0 {
                        Some(cursor.read_u32()?)
                    } else {
                        None
                    };
                    ResponsePayload::Stat(StatPayload {
                        size,
                        used_sectors,
                        version,
                    })
                }
                _ => return Err(ProtocolError::InvalidPayload),
            };
            Response::Ok { payload: body }
        }
        STATUS_ERR => {
            let code = StorageErrorCode::from_byte(cursor.read_u8()?)
                .ok_or(ProtocolError::InvalidPayload)?;
            Response::Err(code)
        }
        _ => return Err(ProtocolError::InvalidPayload),
    };
    cursor.finish()?;
    Ok(response)
}

/// Encode one request into a complete checksummed frame.
pub fn encode_request(request_id: u16, request: &Request) -> Result<Vec<u8>, ProtocolError> {
    let payload = encode_request_payload(request)?;
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::TooLarge);
    }
    build_frame(request.opcode(), request_id, &payload)
}

/// Decode one complete request frame, rejecting mismatched or trailing data.
pub fn decode_request(frame: &[u8]) -> Result<(u16, Request), ProtocolError> {
    let parts = parse_frame(frame)?;
    if parts.op == OP_RESPONSE {
        return Err(ProtocolError::BadOpcode);
    }
    let request = decode_request_payload(parts.op, parts.payload)?;
    Ok((parts.request_id, request))
}

/// Encode one response into a complete checksummed frame.
pub fn encode_response(request_id: u16, response: &Response) -> Result<Vec<u8>, ProtocolError> {
    let payload = encode_response_payload(response)?;
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::TooLarge);
    }
    build_frame(OP_RESPONSE, request_id, &payload)
}

/// Decode one complete response frame, rejecting mismatched or trailing data.
pub fn decode_response(frame: &[u8]) -> Result<(u16, Response), ProtocolError> {
    let parts = parse_frame(frame)?;
    if parts.op != OP_RESPONSE {
        return Err(ProtocolError::BadOpcode);
    }
    let response = decode_response_payload(parts.payload)?;
    Ok((parts.request_id, response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn fix_frame_crc(frame: &mut [u8]) {
        if frame.len() < HEADER_LEN {
            return;
        }
        let prefix = match frame.get(..HEADER_CRC_OFFSET) {
            Some(value) => value,
            None => return,
        };
        let payload = match frame.get(HEADER_LEN..) {
            Some(value) => value,
            None => return,
        };
        let mut state = crc32_update(0xFFFF_FFFF, prefix);
        state = crc32_update(state, payload);
        let crc = (state ^ 0xFFFF_FFFF).to_le_bytes();
        if let Some(slot) = frame.get_mut(HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + 4) {
            slot.copy_from_slice(&crc);
        }
    }

    fn sample_requests() -> Vec<Request> {
        vec![
            Request::List,
            Request::Stat {
                name: String::from("notes.txt"),
            },
            Request::Read {
                name: String::from("a"),
                offset: 42,
                max_len: MAX_READ_LEN_U32,
            },
            Request::Write {
                name: String::from("data.bin"),
                offset: 0,
                data: vec![0xAA, 0x55, 0x00, 0xFF],
                commit: true,
            },
            Request::Write {
                name: String::from("empty"),
                offset: 512,
                data: Vec::new(),
                commit: false,
            },
            Request::Delete {
                name: String::from("old.txt"),
            },
            Request::SnapshotSave,
            Request::SnapshotRestore,
            Request::Flush,
        ]
    }

    #[test]
    fn crc32_matches_ieee_test_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"auxos"), crc32(b"auxos"));
    }

    #[test]
    fn names_follow_auxfs_rules() {
        assert!(validate_name("a"));
        assert!(validate_name("notes.txt"));
        assert!(validate_name("with space"));
        assert!(validate_name("~til~de~"));
        assert!(validate_name(&"a".repeat(MAX_NAME_LEN)));

        assert!(!validate_name(""));
        assert!(!validate_name(&"a".repeat(MAX_NAME_LEN + 1)));
        assert!(!validate_name("a/b"));
        assert!(!validate_name("/"));
        assert!(!validate_name("line\nbreak"));
        assert!(!validate_name("tab\tname"));
        assert!(!validate_name("\u{7f}"));
        assert!(!validate_name("é"));
        assert!(!validate_name_bytes(&[0x00]));
    }

    #[test]
    fn bounded_slice_clamps_offset_and_length() {
        let data: Vec<u8> = (0..1000u16).map(|v| (v & 0xFF) as u8).collect();
        assert_eq!(bounded_slice(&data, 0, 4), &data[..4]);
        assert_eq!(bounded_slice(&data, 10, 0), &[] as &[u8]);
        assert_eq!(bounded_slice(&data, 10, MAX_READ_LEN_U32 + 100), &data[10..10 + MAX_READ_LEN]);
        assert_eq!(bounded_slice(&data, 999, 10), &data[999..]);
        assert_eq!(bounded_slice(&data, 1000, 10), &[] as &[u8]);
        assert_eq!(bounded_slice(&data, u32::MAX, 10), &[] as &[u8]);
        assert_eq!(bounded_slice(&[], 0, 10), &[] as &[u8]);
    }

    #[test]
    fn round_trips_every_request() {
        for request in sample_requests() {
            let frame = match encode_request(0x1234, &request) {
                Ok(value) => value,
                Err(err) => {
                    assert_eq!(err, ProtocolError::InvalidPayload);
                    continue;
                }
            };
            assert!(frame.len() <= MAX_FRAME_SIZE);
            let (request_id, decoded) = match decode_request(&frame) {
                Ok(value) => value,
                Err(err) => {
                    assert_eq!(err, ProtocolError::InvalidPayload);
                    continue;
                }
            };
            assert_eq!(request_id, 0x1234);
            assert_eq!(decoded, request);
        }
    }

    #[test]
    fn encodes_documented_header_layout() {
        let frame = match encode_request(0x0102, &Request::Stat { name: String::from("ab") }) {
            Ok(value) => value,
            Err(_) => {
                assert!(false);
                return;
            }
        };
        assert_eq!(frame.len(), HEADER_LEN + 3);
        assert_eq!(frame.get(..8), Some(PROTOCOL_MAGIC.as_slice()));
        assert_eq!(frame.get(8), Some(&PROTOCOL_VERSION));
        assert_eq!(frame.get(9), Some(&OP_STAT));
        assert_eq!(frame.get(10..12), Some(&[0x02, 0x01][..]));
        assert_eq!(frame.get(12..16), Some(&[3, 0, 0, 0][..]));
        let stored_crc = match le_u32_at(&frame, HEADER_CRC_OFFSET) {
            Ok(value) => value,
            Err(_) => {
                assert!(false);
                return;
            }
        };
        let mut state = crc32_update(0xFFFF_FFFF, &frame[..16]);
        state = crc32_update(state, &frame[20..]);
        assert_eq!(stored_crc, state ^ 0xFFFF_FFFF);
        assert_eq!(frame.get(20..), Some(&[2, b'a', b'b'][..]));
    }

    #[test]
    fn encodes_documented_write_layout_with_offset() {
        let request = Request::Write {
            name: String::from("ab"),
            offset: 0x0403_0201,
            data: vec![0xDE, 0xAD],
            commit: true,
        };
        let frame = match encode_request(0x0102, &request) {
            Ok(value) => value,
            Err(_) => {
                assert!(false);
                return;
            }
        };
        assert_eq!(frame.len(), HEADER_LEN + 14);
        assert_eq!(frame.get(9), Some(&OP_WRITE));
        assert_eq!(
            frame.get(HEADER_LEN..),
            Some(
                &[
                    2, b'a', b'b', // name
                    0x01, 0x02, 0x03, 0x04, // offset (little-endian)
                    1, // commit
                    2, 0, 0, 0, // data_len (little-endian)
                    0xDE, 0xAD, // data
                ][..]
            )
        );
        assert_eq!(decode_request(&frame), Ok((0x0102, request)));
    }

    #[test]
    fn round_trips_every_response() {
        let responses = vec![
            Response::Ok {
                payload: ResponsePayload::Empty,
            },
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 5,
                    total_len: 900,
                    data: vec![1, 2, 3, 4],
                }),
            },
            Response::Ok {
                payload: ResponsePayload::List(ListPayload {
                    used_sectors: Some(77),
                    version: Some(1),
                    truncated: true,
                    entries: vec![
                        FileEntry {
                            name: String::from("a"),
                            size: 0,
                        },
                        FileEntry {
                            name: String::from("notes.txt"),
                            size: 12_345,
                        },
                    ],
                }),
            },
            Response::Ok {
                payload: ResponsePayload::List(ListPayload {
                    used_sectors: None,
                    version: None,
                    truncated: false,
                    entries: Vec::new(),
                }),
            },
            Response::Ok {
                payload: ResponsePayload::Stat(StatPayload {
                    size: 4096,
                    used_sectors: Some(8),
                    version: None,
                }),
            },
            Response::Ok {
                payload: ResponsePayload::Stat(StatPayload {
                    size: 0,
                    used_sectors: None,
                    version: Some(2),
                }),
            },
            Response::Err(StorageErrorCode::NotFound),
            Response::Err(StorageErrorCode::Busy),
            Response::Err(StorageErrorCode::Denied),
        ];
        for response in responses {
            let frame = match encode_response(7, &response) {
                Ok(value) => value,
                Err(_) => {
                    assert!(false);
                    continue;
                }
            };
            let (request_id, decoded) = match decode_response(&frame) {
                Ok(value) => value,
                Err(_) => {
                    assert!(false);
                    continue;
                }
            };
            assert_eq!(request_id, 7);
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn rejects_frame_corruption_and_bad_sizes() {
        let frame = match encode_request(1, &Request::Flush) {
            Ok(value) => value,
            Err(_) => {
                assert!(false);
                return;
            }
        };
        assert_eq!(decode_request(&[]), Err(ProtocolError::Truncated));
        assert_eq!(decode_request(&frame[..HEADER_LEN - 1]), Err(ProtocolError::Truncated));

        let mut bad_magic = frame.clone();
        bad_magic[0] ^= 1;
        assert_eq!(decode_request(&bad_magic), Err(ProtocolError::BadMagic));

        let mut bad_version = frame.clone();
        bad_version[8] = 2;
        assert_eq!(decode_request(&bad_version), Err(ProtocolError::UnsupportedVersion));

        let mut bad_op = frame.clone();
        bad_op[9] = 0x7F;
        fix_frame_crc(&mut bad_op);
        assert_eq!(decode_request(&bad_op), Err(ProtocolError::BadOpcode));

        let mut bad_crc = frame.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xFF;
        assert_eq!(decode_request(&bad_crc), Err(ProtocolError::BadChecksum));

        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(decode_request(&trailing), Err(ProtocolError::TrailingBytes));

        let mut short_payload = match encode_request(1, &Request::Stat { name: String::from("x") }) {
            Ok(value) => value,
            Err(_) => return,
        };
        let truncate_to = short_payload.len() - 1;
        short_payload.truncate(truncate_to);
        assert_eq!(decode_request(&short_payload), Err(ProtocolError::Truncated));

        let oversized = vec![0u8; MAX_FRAME_SIZE + 1];
        assert_eq!(decode_request(&oversized), Err(ProtocolError::TooLarge));

        let mut claimed_huge = frame.clone();
        claimed_huge[12..16].copy_from_slice(&((MAX_PAYLOAD_SIZE as u32) + 1).to_le_bytes());
        fix_frame_crc(&mut claimed_huge);
        assert_eq!(decode_request(&claimed_huge), Err(ProtocolError::TooLarge));
    }

    #[test]
    fn rejects_bad_request_fields() {
        assert_eq!(
            encode_request(1, &Request::Stat { name: String::from("bad/name") }),
            Err(ProtocolError::BadName)
        );
        assert_eq!(
            encode_request(1, &Request::Stat { name: String::new() }),
            Err(ProtocolError::BadName)
        );
        assert_eq!(
            encode_request(1, &Request::Stat { name: "a".repeat(MAX_NAME_LEN + 1) }),
            Err(ProtocolError::BadName)
        );
        assert_eq!(
            encode_request(
                1,
                &Request::Read {
                    name: String::from("x"),
                    offset: 0,
                    max_len: MAX_READ_LEN_U32 + 1,
                }
            ),
            Err(ProtocolError::TooLarge)
        );
        assert_eq!(
            encode_request(
                1,
                &Request::Write {
                    name: String::from("x"),
                    offset: 0,
                    data: vec![0u8; MAX_WRITE_CHUNK + 1],
                    commit: true,
                }
            ),
            Err(ProtocolError::TooLarge)
        );
        assert_eq!(
            encode_request(
                1,
                &Request::Delete { name: "a/b".to_string() }
            ),
            Err(ProtocolError::BadName)
        );

        // Requests must decode only as requests and responses only as responses.
        let request_frame = match encode_request(1, &Request::List) {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(decode_response(&request_frame), Err(ProtocolError::BadOpcode));
        let response_frame = match encode_response(1, &Response::Err(StorageErrorCode::Io)) {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(decode_request(&response_frame), Err(ProtocolError::BadOpcode));
    }

    #[test]
    fn rejects_malformed_request_payloads_with_valid_crc() {
        let make_frame = |op: u8, payload: &[u8]| -> Vec<u8> {
            let mut frame = match build_frame(op, 5, payload) {
                Ok(value) => value,
                Err(_) => return Vec::new(),
            };
            fix_frame_crc(&mut frame);
            frame
        };

        // Non-empty payload on a parameterless request.
        assert_eq!(decode_request(&make_frame(OP_LIST, &[0])), Err(ProtocolError::TrailingBytes));
        assert_eq!(decode_request(&make_frame(OP_FLUSH, &[0])), Err(ProtocolError::TrailingBytes));

        // Empty name.
        assert_eq!(decode_request(&make_frame(OP_STAT, &[0])), Err(ProtocolError::BadName));
        // Name longer than MAX_PATH_LEN.
        assert_eq!(decode_request(&make_frame(OP_STAT, &[MAX_PATH_LEN as u8 + 1])), Err(ProtocolError::BadName));
        // Invalid name bytes.
        assert_eq!(decode_request(&make_frame(OP_STAT, &[1, b'/'])), Err(ProtocolError::BadName));
        // Name encoded with length but truncated bytes.
        assert_eq!(decode_request(&make_frame(OP_STAT, &[4, b'a'])), Err(ProtocolError::Truncated));
        // Valid name plus trailing byte in payload.
        assert_eq!(
            decode_request(&make_frame(OP_STAT, &[1, b'a', 0])),
            Err(ProtocolError::TrailingBytes)
        );
        // Write with invalid commit byte (name "x", offset 0, commit 2, data_len 0).
        let bad_commit = [1, b'x', 0, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(
            decode_request(&make_frame(OP_WRITE, &bad_commit)),
            Err(ProtocolError::InvalidPayload)
        );
        // Write claiming more than the chunk bound.
        let mut big_write = Vec::new();
        big_write.push(1);
        big_write.push(b'x');
        big_write.extend_from_slice(&0u32.to_le_bytes());
        big_write.push(1);
        big_write.extend_from_slice(&(MAX_WRITE_CHUNK_U32 + 1).to_le_bytes());
        assert_eq!(
            decode_request(&make_frame(OP_WRITE, &big_write)),
            Err(ProtocolError::TooLarge)
        );
        // Write data shorter than declared.
        let short_write = [1, b'x', 0, 0, 0, 0, 1, 4, 0, 0, 0, 1, 2];
        assert_eq!(
            decode_request(&make_frame(OP_WRITE, &short_write)),
            Err(ProtocolError::Truncated)
        );
        // Write truncated before the offset field finishes.
        assert_eq!(
            decode_request(&make_frame(OP_WRITE, &[1, b'x', 0, 0])),
            Err(ProtocolError::Truncated)
        );
        // Read max_len above bound.
        let mut big_read = Vec::new();
        big_read.push(1);
        big_read.push(b'x');
        big_read.extend_from_slice(&0u32.to_le_bytes());
        big_read.extend_from_slice(&(MAX_READ_LEN_U32 + 1).to_le_bytes());
        assert_eq!(
            decode_request(&make_frame(OP_READ, &big_read)),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn rejects_malformed_response_payloads_with_valid_crc() {
        let make_frame = |payload: &[u8]| -> Vec<u8> {
            match build_frame(OP_RESPONSE, 9, payload) {
                Ok(value) => value,
                Err(_) => Vec::new(),
            }
        };
        // Unknown status.
        assert_eq!(decode_response(&make_frame(&[2])), Err(ProtocolError::InvalidPayload));
        // Unknown payload kind.
        assert_eq!(decode_response(&make_frame(&[0, 9])), Err(ProtocolError::InvalidPayload));
        // Unknown error code.
        assert_eq!(decode_response(&make_frame(&[1, 10])), Err(ProtocolError::InvalidPayload));
        // Error response with trailing byte.
        assert_eq!(decode_response(&make_frame(&[1, 0, 0])), Err(ProtocolError::TrailingBytes));
        // List with reserved flag bits.
        assert_eq!(decode_response(&make_frame(&[0, 2, 0x08, 0])), Err(ProtocolError::InvalidPayload));
        // List with too many entries.
        let mut too_many = vec![0, 2, 0, MAX_LIST_ENTRIES as u8 + 1];
        too_many.extend_from_slice(&[1, b'a', 0, 0, 0, 0]);
        assert_eq!(decode_response(&make_frame(&too_many)), Err(ProtocolError::TooLarge));
        // Stat with reserved flag bits.
        assert_eq!(
            decode_response(&make_frame(&[0, 3, 0x04, 0, 0, 0, 0])),
            Err(ProtocolError::InvalidPayload)
        );
        // Read with data_len above the read bound.
        let mut big_read = vec![0, 1];
        big_read.extend_from_slice(&0u32.to_le_bytes());
        big_read.extend_from_slice(&0u32.to_le_bytes());
        big_read.extend_from_slice(&(MAX_READ_LEN_U32 + 1).to_le_bytes());
        assert_eq!(decode_response(&make_frame(&big_read)), Err(ProtocolError::TooLarge));
    }

    #[test]
    fn never_panics_on_arbitrary_inputs() {
        let mut state = 0x1234_5678u32;
        for len in 0..64usize {
            let mut bytes = vec![0u8; len];
            for slot in &mut bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *slot = (state >> 24) as u8;
            }
            assert!(decode_request(&bytes).is_err());
            assert!(decode_response(&bytes).is_err());
        }
    }
}
