//! Serialization for VM preview workspace snapshots.
//!
//! Independent of the filesystem: a snapshot is a compact byte blob containing
//! the preview files and a tick counter, protected by a trailing CRC-32.
//! The codec is `no_std` + `alloc`, contains no unsafe code, and rejects any
//! malformed, oversized, truncated, or trailing-garbage input without panicking.
//!
//! Layout (all integers little-endian):
//! - magic: `b"AUXSNAP1"` (8 bytes)
//! - version: `u8` (currently 1)
//! - ticks: `u64`
//! - file count: `u32`
//! - repeated count times:
//!   - name length: `u16`, ASCII name bytes
//!   - data length: `u32`, data bytes
//! - CRC-32 (IEEE) over every preceding byte: `u32`

use alloc::string::String;
use alloc::vec::Vec;

const MAGIC: &[u8; 8] = b"AUXSNAP1";
const VERSION: u8 = 1;

/// Maximum number of files stored in one snapshot.
pub(crate) const MAX_FILES: usize = 64;
/// Maximum file name length in ASCII bytes.
pub(crate) const MAX_NAME_LEN: usize = 31;
/// Maximum size of a single file's data in bytes.
pub(crate) const MAX_FILE_DATA: usize = 16 * 1024;
/// Maximum combined size of all file data in bytes.
pub(crate) const MAX_TOTAL_DATA: usize = 256 * 1024;

const HEADER_LEN: usize = MAGIC.len() + 1 + 8 + 4;
const CHECKSUM_LEN: usize = 4;
const MIN_LEN: usize = HEADER_LEN + CHECKSUM_LEN;
const MAX_ENTRY_OVERHEAD: usize = 2 + MAX_NAME_LEN + 4;
const MAX_SERIALIZED_LEN: usize =
    HEADER_LEN + MAX_FILES * MAX_ENTRY_OVERHEAD + MAX_TOTAL_DATA + CHECKSUM_LEN;

/// One named file inside a workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotFile {
    pub name: String,
    pub data: Vec<u8>,
}

/// Encode `files` and `ticks` into a snapshot blob.
///
/// Returns an empty vector if the inputs violate any bound (invalid file name,
/// too many files, oversized file data, or total data above [`MAX_TOTAL_DATA`]).
/// An empty vector is never a valid snapshot, so callers can detect rejection.
pub(crate) fn serialize(files: &[SnapshotFile], ticks: u64) -> Vec<u8> {
    if files.len() > MAX_FILES {
        return Vec::new();
    }
    let mut total_data = 0usize;
    for file in files {
        if !valid_name(&file.name) || file.data.len() > MAX_FILE_DATA {
            return Vec::new();
        }
        total_data = match total_data.checked_add(file.data.len()) {
            Some(total) if total <= MAX_TOTAL_DATA => total,
            _ => return Vec::new(),
        };
    }

    let mut out = Vec::with_capacity(HEADER_LEN + total_data + CHECKSUM_LEN + files.len() * 8);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&ticks.to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for file in files {
        out.extend_from_slice(&(file.name.len() as u16).to_le_bytes());
        out.extend_from_slice(file.name.as_bytes());
        out.extend_from_slice(&(file.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&file.data);
    }
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decode a snapshot blob produced by [`serialize`].
///
/// Fails on bad magic or version, out-of-bounds fields, invalid names,
/// truncated or trailing bytes, and checksum mismatches.
pub(crate) fn deserialize(bytes: &[u8]) -> Result<(Vec<SnapshotFile>, u64), &'static str> {
    if bytes.len() < MIN_LEN {
        return Err("snapshot too short");
    }
    if bytes.len() > MAX_SERIALIZED_LEN {
        return Err("snapshot too large");
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err("bad snapshot magic");
    }
    let mut pos = MAGIC.len();
    let version = bytes[pos];
    pos += 1;
    if version != VERSION {
        return Err("unsupported snapshot version");
    }
    let ticks = read_u64(bytes, &mut pos)?;
    let count = read_u32(bytes, &mut pos)? as usize;
    if count > MAX_FILES {
        return Err("too many snapshot files");
    }

    let checksum_at = bytes.len() - CHECKSUM_LEN;
    let stored_crc = read_u32_at(bytes, checksum_at)?;
    if crc32(&bytes[..checksum_at]) != stored_crc {
        return Err("snapshot checksum mismatch");
    }

    let mut files = Vec::new();
    let mut total_data = 0usize;
    for _ in 0..count {
        if pos + 2 > checksum_at {
            return Err("truncated snapshot name length");
        }
        let name_len = read_u16(bytes, &mut pos)? as usize;
        if name_len == 0 || name_len > MAX_NAME_LEN {
            return Err("invalid snapshot file name length");
        }
        if pos + name_len > checksum_at {
            return Err("truncated snapshot file name");
        }
        let name_bytes = &bytes[pos..pos + name_len];
        pos += name_len;
        if !valid_name_bytes(name_bytes) {
            return Err("invalid snapshot file name");
        }
        let name = core::str::from_utf8(name_bytes).map_err(|_| "invalid snapshot file name")?;
        if pos + 4 > checksum_at {
            return Err("truncated snapshot data length");
        }
        let data_len = read_u32(bytes, &mut pos)? as usize;
        if data_len > MAX_FILE_DATA {
            return Err("snapshot file data too large");
        }
        total_data = match total_data.checked_add(data_len) {
            Some(total) if total <= MAX_TOTAL_DATA => total,
            _ => return Err("snapshot total data too large"),
        };
        if pos + data_len > checksum_at {
            return Err("truncated snapshot file data");
        }
        let data = bytes[pos..pos + data_len].to_vec();
        pos += data_len;
        files.push(SnapshotFile {
            name: String::from(name),
            data,
        });
    }

    if pos != checksum_at {
        return Err("trailing snapshot bytes");
    }
    Ok((files, ticks))
}

fn valid_name(name: &str) -> bool {
    valid_name_bytes(name.as_bytes())
}

fn valid_name_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Result<u16, &'static str> {
    if bytes.len() < *pos + 2 {
        return Err("truncated snapshot integer");
    }
    let mut buf = [0u8; 2];
    buf.copy_from_slice(&bytes[*pos..*pos + 2]);
    *pos += 2;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, &'static str> {
    if bytes.len() < *pos + 4 {
        return Err("truncated snapshot integer");
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&bytes[*pos..*pos + 4]);
    *pos += 4;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    if bytes.len() < *pos + 8 {
        return Err("truncated snapshot integer");
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_le_bytes(buf))
}

fn read_u32_at(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
    if bytes.len() < at + 4 {
        return Err("truncated snapshot integer");
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&bytes[at..at + 4]);
    Ok(u32::from_le_bytes(buf))
}

fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = build_crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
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

    fn file(name: &str, data: &[u8]) -> SnapshotFile {
        SnapshotFile {
            name: String::from(name),
            data: data.to_vec(),
        }
    }

    fn decode_ok(bytes: &[u8]) -> (Vec<SnapshotFile>, u64) {
        match deserialize(bytes) {
            Ok(value) => value,
            Err(err) => {
                assert_eq!(err, "expected valid snapshot");
                (Vec::new(), 0)
            }
        }
    }

    #[test]
    fn round_trip_empty_and_populated() {
        let empty = serialize(&[], 0);
        let (files, ticks) = decode_ok(&empty);
        assert!(files.is_empty());
        assert_eq!(ticks, 0);

        let input = [
            file("notes.txt", b"hello world\n"),
            file("bin.dat", &[0u8, 1, 2, 255]),
            file("empty", b""),
        ];
        let encoded = serialize(&input, 0x0102_0304_0506_0708);
        let (decoded, ticks) = decode_ok(&encoded);
        assert_eq!(decoded, input);
        assert_eq!(ticks, 0x0102_0304_0506_0708);
    }

    #[test]
    fn rejects_corruption_and_truncation() {
        let input = [file("a", b"payload")];
        let encoded = serialize(&input, 7);

        assert!(deserialize(&[]).is_err());
        assert!(deserialize(&encoded[..encoded.len() - 1]).is_err());
        assert!(deserialize(&encoded[..10]).is_err());

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert!(deserialize(&bad_magic).is_err());

        let mut bad_version = encoded.clone();
        bad_version[MAGIC.len()] = 2;
        assert!(deserialize(&bad_version).is_err());

        let mut bad_payload = encoded.clone();
        bad_payload[MAGIC.len() + 1 + 8 + 4] ^= 0x55;
        assert!(deserialize(&bad_payload).is_err());

        let mut bad_crc = encoded.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 1;
        assert!(deserialize(&bad_crc).is_err());

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(deserialize(&trailing).is_err());
    }

    #[test]
    fn enforces_serialize_bounds() {
        assert!(serialize(&[file("", b"x")], 0).is_empty());
        assert!(serialize(&[file("bad\n", b"x")], 0).is_empty());
        assert!(serialize(&[file("é", b"x")], 0).is_empty());
        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert!(serialize(&[file(&long_name, b"x")], 0).is_empty());
        let max_name = "a".repeat(MAX_NAME_LEN);
        assert!(!serialize(&[file(&max_name, b"x")], 0).is_empty());

        let big = alloc::vec![0u8; MAX_FILE_DATA + 1];
        assert!(serialize(&[file("big", &big)], 0).is_empty());
        let max_file = alloc::vec![0u8; MAX_FILE_DATA];
        assert!(!serialize(&[file("max", &max_file)], 0).is_empty());

        let too_many = alloc::vec![file("f", b""); MAX_FILES + 1];
        assert!(serialize(&too_many, 0).is_empty());
        let max_files = alloc::vec![file("f", b""); MAX_FILES];
        assert!(!serialize(&max_files, 0).is_empty());

        let chunk = alloc::vec![0u8; MAX_FILE_DATA];
        let mut over_total = Vec::new();
        for i in 0..(MAX_TOTAL_DATA / MAX_FILE_DATA + 1) {
            let mut f = file("chunk", &chunk);
            f.name = alloc::format!("c{i}");
            over_total.push(f);
        }
        assert!(serialize(&over_total, 0).is_empty());
        over_total.pop();
        assert!(!serialize(&over_total, 0).is_empty());
    }

    fn fix_crc(bytes: &mut [u8]) {
        let payload = bytes.len() - CHECKSUM_LEN;
        let crc = crc32(&bytes[..payload]);
        bytes[payload..].copy_from_slice(&crc.to_le_bytes());
    }

    #[test]
    fn enforces_deserialize_bounds() {
        let encoded = serialize(&[file("x", b"y")], 0);
        assert!(deserialize(&encoded).is_ok());

        // Empty name.
        let mut bad_name = encoded.clone();
        bad_name[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&0u16.to_le_bytes());
        fix_crc(&mut bad_name);
        assert!(deserialize(&bad_name).is_err());

        // Oversized name length.
        let mut big_name = encoded.clone();
        big_name[HEADER_LEN..HEADER_LEN + 2]
            .copy_from_slice(&(MAX_NAME_LEN as u16 + 1).to_le_bytes());
        fix_crc(&mut big_name);
        assert!(deserialize(&big_name).is_err());

        // Non-ASCII name byte.
        let mut non_ascii = encoded.clone();
        non_ascii[HEADER_LEN + 2] = 0x80;
        fix_crc(&mut non_ascii);
        assert!(deserialize(&non_ascii).is_err());

        // Header claiming more files than allowed.
        let mut too_many = encoded.clone();
        too_many[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&(MAX_FILES as u32 + 1).to_le_bytes());
        fix_crc(&mut too_many);
        assert!(deserialize(&too_many).is_err());

        // Oversized declared data length.
        let mut big_data = encoded.clone();
        let data_len_at = HEADER_LEN + 2 + 1;
        big_data[data_len_at..data_len_at + 4]
            .copy_from_slice(&(MAX_FILE_DATA as u32 + 1).to_le_bytes());
        fix_crc(&mut big_data);
        assert!(deserialize(&big_data).is_err());

        // Declared count exceeds the actual entries (truncated).
        let mut short_count = encoded.clone();
        short_count[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&2u32.to_le_bytes());
        fix_crc(&mut short_count);
        assert!(deserialize(&short_count).is_err());

        // Input larger than any valid serialized snapshot.
        let huge = alloc::vec![0u8; MAX_SERIALIZED_LEN + 1];
        assert!(deserialize(&huge).is_err());
    }
}
