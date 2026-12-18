//! Bounded, deterministic snapshot store over a small file-storage trait.
//!
//! Snapshots are encoded with [`crate::vm_snapshot`] and split into
//! generation-tagged chunks: `snap_<name>_<generation>_<idx>.bin` files plus a
//! `snap_<name>.idx` index that records the generation, chunk count, workspace
//! data bytes, codec payload length, CRC-32 of the reassembled payload, and
//! the tick counter. Saves write chunks under a never-used generation, verify
//! them, and commit by writing the index last, so a failed overwrite leaves
//! the previous snapshot intact. Restore validates the index, every chunk's
//! presence and length, the payload checksum, and the decoded snapshot
//! metadata before returning files. No snapshot state is mutated during
//! restore and the layer never panics or uses unsafe code.
//!
//! Index layout (little-endian integers):
//! - magic: `b"AUXSIX1\0"` (8 bytes)
//! - version: `u8` (currently 2)
//! - name length: `u8`, followed by the ASCII snapshot name
//! - chunk count: `u16`
//! - total workspace data bytes: `u32`
//! - codec payload length: `u32`
//! - CRC-32 (IEEE) of the reassembled codec payload: `u32`
//! - ticks: `u64`
//! - chunk generation: `u64`
//! - CRC-32 (IEEE) of every preceding index byte: `u32`

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::vm_snapshot;
pub(crate) use crate::vm_snapshot::SnapshotFile;

/// Size of each stored snapshot chunk in bytes.
pub(crate) const CHUNK_SIZE: usize = 4096;
/// Maximum number of chunks in one stored snapshot.
pub(crate) const MAX_CHUNKS: usize = 64;
/// Maximum snapshot name length in ASCII bytes.
pub(crate) const MAX_NAME_LEN: usize = 24;
/// Maximum serialized snapshot payload accepted by the store.
pub(crate) const MAX_SNAPSHOT_BYTES: usize = CHUNK_SIZE * MAX_CHUNKS;

const INDEX_MAGIC: &[u8; 8] = b"AUXSIX1\0";
const INDEX_VERSION: u8 = 2;
const INDEX_PREFIX_LEN: usize = INDEX_MAGIC.len() + 1 + 1;
const INDEX_TRAILER_LEN: usize = 2 + 4 + 4 + 4 + 8 + 8 + 4;
const INDEX_MIN_LEN: usize = INDEX_PREFIX_LEN + 1 + INDEX_TRAILER_LEN;

/// Workspace files that are internal runtime state and never snapshotted.
const RESERVED_INTERNAL_NAMES: &[&str] = &["auth", "settings.cfg"];

/// File-backed storage surface that the desktop can adapt over AuxFS.
pub(crate) trait SnapshotStorage {
    fn read(&self, name: &str) -> Option<Vec<u8>>;
    fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str>;
    fn delete(&mut self, name: &str) -> Result<(), &'static str>;
    fn list(&self) -> Vec<String>;
}

/// Clear, deterministic failure modes for snapshot store operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreError {
    InvalidName,
    EncodeRejected,
    TooLarge,
    GenerationExhausted,
    Storage(&'static str),
    NotFound,
    MissingIndex,
    CorruptIndex,
    MissingChunk(usize),
    ChunkLengthMismatch(usize),
    ChecksumMismatch,
    TickMismatch,
    MetadataMismatch,
    Decode(&'static str),
}

impl StoreError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid snapshot name",
            Self::EncodeRejected => "snapshot codec rejected files or ticks",
            Self::TooLarge => "snapshot exceeds store chunk bound",
            Self::GenerationExhausted => "snapshot chunk generation exhausted",
            Self::Storage(_) => "snapshot storage operation failed",
            Self::NotFound => "snapshot not found",
            Self::MissingIndex => "snapshot index missing",
            Self::CorruptIndex => "snapshot index corrupt",
            Self::MissingChunk(_) => "snapshot chunk missing",
            Self::ChunkLengthMismatch(_) => "snapshot chunk length mismatch",
            Self::ChecksumMismatch => "snapshot payload checksum mismatch",
            Self::TickMismatch => "snapshot tick mismatch",
            Self::MetadataMismatch => "snapshot metadata mismatch",
            Self::Decode(_) => "snapshot payload decode failed",
        }
    }
}

/// Metadata returned by [`save`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SaveInfo {
    pub name: String,
    /// Serialized snapshot payload length stored across chunks.
    pub bytes: usize,
    pub ticks: u64,
    pub chunks: u32,
}

/// Metadata returned by [`list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotInfo {
    pub name: String,
    /// Serialized snapshot payload length stored across chunks.
    pub bytes: usize,
    pub ticks: u64,
    pub chunks: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IndexRecord {
    chunk_count: u16,
    total_data_bytes: u32,
    codec_len: u32,
    checksum: u32,
    ticks: u64,
    generation: u64,
}

/// Encode workspace `files`, excluding internal and caller-excluded names, and
/// store them as generation-tagged chunks plus an index. A new generation is
/// written and verified before the index is committed last, then old-generation
/// chunks are removed. A failed chunk or index write leaves the prior snapshot
/// intact and restorable.
pub(crate) fn save<S: SnapshotStorage>(
    storage: &mut S,
    name: &str,
    files: &[SnapshotFile],
    ticks: u64,
    exclude: &[&str],
) -> Result<SaveInfo, StoreError> {
    if !valid_snapshot_name(name) {
        return Err(StoreError::InvalidName);
    }

    let mut included = Vec::new();
    let mut total_data = 0usize;
    for file in files {
        if is_excluded(&file.name, exclude) {
            continue;
        }
        if included.len() >= vm_snapshot::MAX_FILES || file.data.len() > vm_snapshot::MAX_FILE_DATA
        {
            return Err(StoreError::EncodeRejected);
        }
        total_data = match total_data.checked_add(file.data.len()) {
            Some(total) if total <= vm_snapshot::MAX_TOTAL_DATA => total,
            _ => return Err(StoreError::EncodeRejected),
        };
        included.push(file.clone());
    }

    let payload = vm_snapshot::serialize(&included, ticks);
    if payload.is_empty() {
        return Err(StoreError::EncodeRejected);
    }
    if payload.len() > MAX_SNAPSHOT_BYTES {
        return Err(StoreError::TooLarge);
    }

    let chunk_count = (payload.len() + CHUNK_SIZE - 1) / CHUNK_SIZE;
    if chunk_count == 0 || chunk_count > MAX_CHUNKS {
        return Err(StoreError::TooLarge);
    }

    let checksum = crc32(&payload);
    let generation = next_generation(storage, name)?;
    let index = encode_index(
        name,
        IndexRecord {
            chunk_count: chunk_count as u16,
            total_data_bytes: total_data as u32,
            codec_len: payload.len() as u32,
            checksum,
            ticks,
            generation,
        },
    )?;

    for idx in 0..chunk_count {
        let start = idx * CHUNK_SIZE;
        let end = payload.len().min(start + CHUNK_SIZE);
        let chunk = &payload[start..end];
        let chunk_name = chunk_file_name(name, generation, idx);
        storage
            .write(&chunk_name, chunk)
            .map_err(StoreError::Storage)?;
        match storage.read(&chunk_name) {
            Some(written) if written == chunk => {}
            _ => return Err(StoreError::Storage("chunk write verification failed")),
        }
    }

    storage
        .write(&index_file_name(name), &index)
        .map_err(StoreError::Storage)?;
    cleanup_old_generations(storage, name, generation, chunk_count);

    Ok(SaveInfo {
        name: String::from(name),
        bytes: payload.len(),
        ticks,
        chunks: chunk_count as u32,
    })
}

/// Restore and validate a snapshot. Returns decoded files and ticks only after
/// the index, chunks, payload checksum, codec, and metadata all agree.
pub(crate) fn restore<S: SnapshotStorage>(
    storage: &S,
    name: &str,
) -> Result<(Vec<SnapshotFile>, u64), StoreError> {
    if !valid_snapshot_name(name) {
        return Err(StoreError::InvalidName);
    }

    let index_bytes = storage
        .read(&index_file_name(name))
        .ok_or(StoreError::MissingIndex)?;
    let record = decode_index(&index_bytes, name)?;

    let codec_len = record.codec_len as usize;
    let chunk_count = record.chunk_count as usize;
    let generation = record.generation;
    let mut payload = Vec::with_capacity(codec_len);
    for idx in 0..chunk_count {
        let chunk = storage
            .read(&chunk_file_name(name, generation, idx))
            .ok_or(StoreError::MissingChunk(idx))?;
        let offset = idx * CHUNK_SIZE;
        let remaining = codec_len.saturating_sub(offset);
        let expected = if remaining > CHUNK_SIZE {
            CHUNK_SIZE
        } else {
            remaining
        };
        if chunk.len() != expected {
            return Err(StoreError::ChunkLengthMismatch(idx));
        }
        payload.extend_from_slice(&chunk);
    }
    if payload.len() != codec_len {
        return Err(StoreError::CorruptIndex);
    }
    if crc32(&payload) != record.checksum {
        return Err(StoreError::ChecksumMismatch);
    }

    let (files, ticks) = vm_snapshot::deserialize(&payload).map_err(StoreError::Decode)?;
    if ticks != record.ticks {
        return Err(StoreError::TickMismatch);
    }
    let mut decoded_total = 0usize;
    for file in &files {
        decoded_total = match decoded_total.checked_add(file.data.len()) {
            Some(total) => total,
            None => return Err(StoreError::MetadataMismatch),
        };
    }
    if decoded_total != record.total_data_bytes as usize {
        return Err(StoreError::MetadataMismatch);
    }
    Ok((files, ticks))
}

/// Delete all generation-tagged chunk files and the index for `name`. Orphan
/// chunks from older generations or failed saves are removed as well.
pub(crate) fn delete<S: SnapshotStorage>(storage: &mut S, name: &str) -> Result<(), StoreError> {
    if !valid_snapshot_name(name) {
        return Err(StoreError::InvalidName);
    }

    let index_name = index_file_name(name);
    let mut targets = Vec::new();
    for file in storage.list() {
        if file == index_name || is_chunk_file_of(&file, name) {
            targets.push(file);
        }
    }
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return Err(StoreError::NotFound);
    }
    for file in targets {
        storage.delete(&file).map_err(StoreError::Storage)?;
    }
    Ok(())
}

/// List saved snapshot metadata ordered by snapshot name.
pub(crate) fn list<S: SnapshotStorage>(storage: &S) -> Result<Vec<SnapshotInfo>, StoreError> {
    let mut names = BTreeSet::new();
    for file in storage.list() {
        if let Some(name) = parse_index_file_name(&file) {
            names.insert(String::from(name));
        }
    }

    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let index_bytes = storage
            .read(&index_file_name(&name))
            .ok_or(StoreError::MissingIndex)?;
        let record = decode_index(&index_bytes, &name)?;
        out.push(SnapshotInfo {
            name,
            bytes: record.codec_len as usize,
            ticks: record.ticks,
            chunks: record.chunk_count as u32,
        });
    }
    Ok(out)
}

fn valid_snapshot_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes
            .iter()
            .all(|&byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn is_excluded(file_name: &str, extra: &[&str]) -> bool {
    file_name.starts_with("snap_")
        || RESERVED_INTERNAL_NAMES.contains(&file_name)
        || extra.iter().any(|excluded| *excluded == file_name)
}

fn index_file_name(name: &str) -> String {
    format!("snap_{name}.idx")
}

fn chunk_file_name(name: &str, generation: u64, idx: usize) -> String {
    format!("snap_{name}_{generation}_{idx}.bin")
}

fn parse_index_file_name(file_name: &str) -> Option<&str> {
    let name = file_name.strip_prefix("snap_")?.strip_suffix(".idx")?;
    if valid_snapshot_name(name) {
        Some(name)
    } else {
        None
    }
}

fn chunk_suffix<'a>(file_name: &'a str, snapshot_name: &str) -> Option<(&'a str, &'a str)> {
    let rest = file_name
        .strip_prefix("snap_")?
        .strip_prefix(snapshot_name)?
        .strip_prefix('_')?
        .strip_suffix(".bin")?;
    let (generation, idx) = rest.split_once('_')?;
    if generation.is_empty()
        || idx.is_empty()
        || idx.contains('_')
        || !generation.bytes().all(|byte| byte.is_ascii_digit())
        || !idx.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((generation, idx))
}

fn is_chunk_file_of(file_name: &str, snapshot_name: &str) -> bool {
    chunk_suffix(file_name, snapshot_name).is_some()
}

fn chunk_identity(file_name: &str, snapshot_name: &str) -> Option<(u64, usize)> {
    let (generation, idx) = chunk_suffix(file_name, snapshot_name)?;
    Some((generation.parse().ok()?, idx.parse().ok()?))
}

fn next_generation<S: SnapshotStorage>(storage: &S, name: &str) -> Result<u64, StoreError> {
    let mut max_generation = 0u64;
    for file in storage.list() {
        if let Some((generation, _idx)) = chunk_identity(&file, name) {
            if generation > max_generation {
                max_generation = generation;
            }
        }
    }
    if let Some(index_bytes) = storage.read(&index_file_name(name)) {
        if let Ok(record) = decode_index(&index_bytes, name) {
            if record.generation > max_generation {
                max_generation = record.generation;
            }
        }
    }
    max_generation
        .checked_add(1)
        .ok_or(StoreError::GenerationExhausted)
}

fn cleanup_old_generations<S: SnapshotStorage>(
    storage: &mut S,
    name: &str,
    generation: u64,
    chunk_count: usize,
) {
    let mut stale = Vec::new();
    for file in storage.list() {
        let Some((generation_part, idx_part)) = chunk_suffix(&file, name) else {
            continue;
        };
        let keep = generation_part.parse::<u64>().ok() == Some(generation)
            && idx_part
                .parse::<usize>()
                .ok()
                .is_some_and(|idx| idx < chunk_count);
        if !keep {
            stale.push(file);
        }
    }
    stale.sort();
    stale.dedup();
    for file in stale {
        let _ = storage.delete(&file);
    }
}

fn encode_index(name: &str, record: IndexRecord) -> Result<Vec<u8>, StoreError> {
    if !valid_snapshot_name(name) {
        return Err(StoreError::InvalidName);
    }
    let mut out = Vec::with_capacity(INDEX_PREFIX_LEN + name.len() + INDEX_TRAILER_LEN);
    out.extend_from_slice(INDEX_MAGIC);
    out.push(INDEX_VERSION);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&record.chunk_count.to_le_bytes());
    out.extend_from_slice(&record.total_data_bytes.to_le_bytes());
    out.extend_from_slice(&record.codec_len.to_le_bytes());
    out.extend_from_slice(&record.checksum.to_le_bytes());
    out.extend_from_slice(&record.ticks.to_le_bytes());
    out.extend_from_slice(&record.generation.to_le_bytes());
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn decode_index(bytes: &[u8], expected_name: &str) -> Result<IndexRecord, StoreError> {
    if bytes.len() < INDEX_MIN_LEN
        || bytes.len() > INDEX_PREFIX_LEN + MAX_NAME_LEN + INDEX_TRAILER_LEN
    {
        return Err(StoreError::CorruptIndex);
    }
    let magic = bytes
        .get(..INDEX_MAGIC.len())
        .ok_or(StoreError::CorruptIndex)?;
    if magic != INDEX_MAGIC {
        return Err(StoreError::CorruptIndex);
    }
    let version = *bytes
        .get(INDEX_MAGIC.len())
        .ok_or(StoreError::CorruptIndex)?;
    if version != INDEX_VERSION {
        return Err(StoreError::CorruptIndex);
    }
    let name_len = *bytes
        .get(INDEX_MAGIC.len() + 1)
        .ok_or(StoreError::CorruptIndex)? as usize;
    if name_len == 0 || name_len > MAX_NAME_LEN {
        return Err(StoreError::CorruptIndex);
    }
    if bytes.len() != INDEX_PREFIX_LEN + name_len + INDEX_TRAILER_LEN {
        return Err(StoreError::CorruptIndex);
    }

    let checksum_at = bytes.len() - 4;
    let stored_crc = read_u32_at(bytes, checksum_at).ok_or(StoreError::CorruptIndex)?;
    if crc32(&bytes[..checksum_at]) != stored_crc {
        return Err(StoreError::CorruptIndex);
    }

    let name_start = INDEX_PREFIX_LEN;
    let name_end = name_start + name_len;
    let name_bytes = bytes
        .get(name_start..name_end)
        .ok_or(StoreError::CorruptIndex)?;
    if name_bytes != expected_name.as_bytes() {
        return Err(StoreError::CorruptIndex);
    }

    let mut pos = name_end;
    let chunk_count = read_u16(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    let total_data_bytes = read_u32(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    let codec_len = read_u32(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    let checksum = read_u32(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    let ticks = read_u64(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    let generation = read_u64(bytes, &mut pos).ok_or(StoreError::CorruptIndex)?;
    if pos != checksum_at {
        return Err(StoreError::CorruptIndex);
    }

    if generation == 0 {
        return Err(StoreError::CorruptIndex);
    }
    let chunk_count_usize = chunk_count as usize;
    if chunk_count_usize == 0 || chunk_count_usize > MAX_CHUNKS {
        return Err(StoreError::CorruptIndex);
    }
    let codec_len_usize = codec_len as usize;
    if codec_len_usize == 0 || codec_len_usize > MAX_SNAPSHOT_BYTES {
        return Err(StoreError::CorruptIndex);
    }
    let expected_chunks = (codec_len_usize + CHUNK_SIZE - 1) / CHUNK_SIZE;
    if chunk_count_usize != expected_chunks {
        return Err(StoreError::CorruptIndex);
    }
    if total_data_bytes as usize > vm_snapshot::MAX_TOTAL_DATA {
        return Err(StoreError::CorruptIndex);
    }

    Ok(IndexRecord {
        chunk_count,
        total_data_bytes,
        codec_len,
        checksum,
        ticks,
        generation,
    })
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let slice = bytes.get(*pos..end)?;
    let mut buf = [0u8; 2];
    buf.copy_from_slice(slice);
    *pos = end;
    Some(u16::from_le_bytes(buf))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = bytes.get(*pos..end)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    *pos = end;
    Some(u32::from_le_bytes(buf))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let slice = bytes.get(*pos..end)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    *pos = end;
    Some(u64::from_le_bytes(buf))
}

fn read_u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let slice = bytes.get(at..end)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Some(u32::from_le_bytes(buf))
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
    use alloc::collections::BTreeMap;
    use alloc::vec;

    #[derive(Debug, Default)]
    struct MemStorage {
        files: BTreeMap<String, Vec<u8>>,
    }

    impl SnapshotStorage for MemStorage {
        fn read(&self, name: &str) -> Option<Vec<u8>> {
            self.files.get(name).cloned()
        }

        fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
            self.files.insert(String::from(name), data.to_vec());
            Ok(())
        }

        fn delete(&mut self, name: &str) -> Result<(), &'static str> {
            self.files.remove(name).map(|_| ()).ok_or("missing file")
        }

        fn list(&self) -> Vec<String> {
            self.files.keys().cloned().collect()
        }
    }

    fn file(name: &str, data: &[u8]) -> SnapshotFile {
        SnapshotFile {
            name: String::from(name),
            data: data.to_vec(),
        }
    }

    #[derive(Debug, Default)]
    struct InterruptStorage {
        inner: MemStorage,
        writes: usize,
        fail_on_write: Option<usize>,
    }

    impl SnapshotStorage for InterruptStorage {
        fn read(&self, name: &str) -> Option<Vec<u8>> {
            self.inner.read(name)
        }

        fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
            self.writes += 1;
            if self.fail_on_write == Some(self.writes) {
                return Err("injected write failure");
            }
            self.inner.write(name, data)
        }

        fn delete(&mut self, name: &str) -> Result<(), &'static str> {
            self.inner.delete(name)
        }

        fn list(&self) -> Vec<String> {
            self.inner.list()
        }
    }

    #[test]
    fn error_descriptions_are_stable() {
        assert_eq!(StoreError::InvalidName.as_str(), "invalid snapshot name");
        assert_eq!(
            StoreError::MissingChunk(2).as_str(),
            "snapshot chunk missing"
        );
        assert_eq!(
            StoreError::Storage("write denied").as_str(),
            "snapshot storage operation failed"
        );
    }

    #[test]
    fn round_trip_chunked_snapshot() {
        let mut storage = MemStorage::default();
        let big = vec![0xA5u8; 9000];
        let input = vec![
            file("notes.md", b"hello snapshot\n"),
            file("big.bin", &big),
            file("empty.txt", b""),
        ];
        let ticks = 0x0102_0304_0506_0708;
        let expected_len = vm_snapshot::serialize(&input, ticks).len();
        let saved = save(&mut storage, "work-1", &input, ticks, &[]);
        assert_eq!(
            saved,
            Ok(SaveInfo {
                name: String::from("work-1"),
                bytes: expected_len,
                ticks,
                chunks: 3,
            })
        );
        assert!(storage.files.contains_key("snap_work-1.idx"));
        assert!(storage.files.contains_key("snap_work-1_1_0.bin"));
        assert!(storage.files.contains_key("snap_work-1_1_1.bin"));
        assert!(storage.files.contains_key("snap_work-1_1_2.bin"));
        assert_eq!(restore(&storage, "work-1"), Ok((input.clone(), ticks)));
        assert_eq!(
            list(&storage),
            Ok(vec![SnapshotInfo {
                name: String::from("work-1"),
                bytes: expected_len,
                ticks,
                chunks: 3,
            }])
        );
    }

    #[test]
    fn rejects_corrupt_chunk() {
        let mut storage = MemStorage::default();
        let input = vec![file("a.txt", b"payload that fits")];
        assert!(save(&mut storage, "alpha", &input, 42, &[]).is_ok());
        if let Some(chunk) = storage.files.get_mut("snap_alpha_1_0.bin") {
            if let Some(byte) = chunk.get_mut(0) {
                *byte ^= 0x40;
            }
        }
        assert_eq!(
            restore(&storage, "alpha"),
            Err(StoreError::ChecksumMismatch)
        );
    }

    #[test]
    fn rejects_missing_and_truncated_chunk() {
        let mut storage = MemStorage::default();
        let big = vec![7u8; 5000];
        let input = vec![file("big.bin", &big)];
        assert!(save(&mut storage, "beta", &input, 9, &[]).is_ok());

        if let Some(chunk) = storage.files.get_mut("snap_beta_1_1.bin") {
            let _ = chunk.pop();
        }
        assert_eq!(
            restore(&storage, "beta"),
            Err(StoreError::ChunkLengthMismatch(1))
        );

        let _ = storage.files.remove("snap_beta_1_1.bin");
        assert_eq!(restore(&storage, "beta"), Err(StoreError::MissingChunk(1)));
    }

    #[test]
    fn rejects_index_tamper_and_metadata_mismatch() {
        let mut storage = MemStorage::default();
        let input = vec![file("a.txt", b"abc")];
        assert!(save(&mut storage, "gamma", &input, 5, &[]).is_ok());

        let original = match storage.files.get("snap_gamma.idx") {
            Some(bytes) => bytes.clone(),
            None => Vec::new(),
        };
        if let Some(index) = storage.files.get_mut("snap_gamma.idx") {
            if let Some(byte) = index.get_mut(INDEX_PREFIX_LEN + "gamma".len() + 8) {
                *byte ^= 1;
            }
        }
        assert_eq!(restore(&storage, "gamma"), Err(StoreError::CorruptIndex));
        assert_eq!(list(&storage), Err(StoreError::CorruptIndex));
        if let Some(index) = storage.files.get_mut("snap_gamma.idx") {
            *index = original;
        }
        assert!(restore(&storage, "gamma").is_ok());

        // Rewrite a well-formed index with the wrong tick counter.
        let payload = vm_snapshot::serialize(&input, 5);
        let checksum = crc32(&payload);
        let tampered = encode_index(
            "gamma",
            IndexRecord {
                chunk_count: 1,
                total_data_bytes: 10,
                codec_len: payload.len() as u32,
                checksum,
                ticks: 6,
                generation: 1,
            },
        );
        storage.files.remove("snap_gamma.idx");
        if let Ok(index_bytes) = tampered {
            storage
                .files
                .insert(String::from("snap_gamma.idx"), index_bytes);
        }
        assert_eq!(restore(&storage, "gamma"), Err(StoreError::TickMismatch));

        let mismatched = encode_index(
            "gamma",
            IndexRecord {
                chunk_count: 1,
                total_data_bytes: 99,
                codec_len: payload.len() as u32,
                checksum,
                ticks: 5,
                generation: 1,
            },
        );
        if let Ok(index_bytes) = mismatched {
            storage
                .files
                .insert(String::from("snap_gamma.idx"), index_bytes);
        }
        assert_eq!(
            restore(&storage, "gamma"),
            Err(StoreError::MetadataMismatch)
        );

        // Swapping index content from another snapshot name fails name binding.
        storage.files.insert(
            String::from("snap_gamma.idx"),
            match encode_index(
                "delta",
                IndexRecord {
                    chunk_count: 1,
                    total_data_bytes: 3,
                    codec_len: payload.len() as u32,
                    checksum,
                    ticks: 5,
                    generation: 1,
                },
            ) {
                Ok(bytes) => bytes,
                Err(_) => Vec::new(),
            },
        );
        assert_eq!(restore(&storage, "gamma"), Err(StoreError::CorruptIndex));
    }

    #[test]
    fn enforces_chunk_limit_and_oversized_data() {
        let mut storage = MemStorage::default();
        let oversized = file("too-big.bin", &vec![1u8; vm_snapshot::MAX_FILE_DATA + 1]);
        assert_eq!(
            save(&mut storage, "big", &[oversized], 1, &[]),
            Err(StoreError::EncodeRejected)
        );
        assert!(storage.files.is_empty());

        // Sixteen max-size files stay within codec limits but exceed the
        // store's 256 KiB chunk bound once entry overhead is included.
        let mut files = Vec::new();
        for i in 0..16 {
            let name = format!("f{i}");
            files.push(file(&name, &vec![3u8; vm_snapshot::MAX_FILE_DATA]));
        }
        assert_eq!(
            save(&mut storage, "huge", &files, 1, &[]),
            Err(StoreError::TooLarge)
        );
        assert!(storage.files.is_empty());
    }

    #[test]
    fn validates_names() {
        let mut storage = MemStorage::default();
        let input = vec![file("a.txt", b"x")];
        for bad in [
            "",
            "Upper",
            "has space",
            "slash/name",
            "colon:name",
            "unicode-é",
            "leading\n",
        ] {
            assert_eq!(
                save(&mut storage, bad, &input, 1, &[]),
                Err(StoreError::InvalidName)
            );
            assert_eq!(restore(&storage, bad), Err(StoreError::InvalidName));
            assert_eq!(delete(&mut storage, bad), Err(StoreError::InvalidName));
        }
        let too_long = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(
            save(&mut storage, &too_long, &input, 1, &[]),
            Err(StoreError::InvalidName)
        );
        let valid = "a0z._-";
        assert!(save(&mut storage, valid, &input, 1, &[]).is_ok());
        let max_valid = "a".repeat(MAX_NAME_LEN);
        assert!(save(&mut storage, &max_valid, &input, 1, &[]).is_ok());
    }

    #[test]
    fn deletes_chunks_and_index() {
        let mut storage = MemStorage::default();
        let big = vec![9u8; 8000];
        let input = vec![file("big.bin", &big)];
        assert!(save(&mut storage, "gone", &input, 1, &[]).is_ok());
        assert_eq!(storage.files.len(), 3);
        assert!(storage.files.contains_key("snap_gone_1_1.bin"));
        assert_eq!(delete(&mut storage, "gone"), Ok(()));
        assert!(storage.files.is_empty());
        assert_eq!(restore(&storage, "gone"), Err(StoreError::MissingIndex));
        assert_eq!(delete(&mut storage, "gone"), Err(StoreError::NotFound));
    }

    #[test]
    fn lists_metadata_sorted_by_name() {
        let mut storage = MemStorage::default();
        let input = vec![file("a.txt", b"sort me")];
        assert!(save(&mut storage, "zeta", &input, 30, &[]).is_ok());
        assert!(save(&mut storage, "alpha", &input, 10, &[]).is_ok());
        assert!(save(&mut storage, "mid.name", &input, 20, &[]).is_ok());

        let expected_len = vm_snapshot::serialize(&input, 10).len();
        let listed = list(&storage);
        let expected = vec![
            SnapshotInfo {
                name: String::from("alpha"),
                bytes: expected_len,
                ticks: 10,
                chunks: 1,
            },
            SnapshotInfo {
                name: String::from("mid.name"),
                bytes: expected_len,
                ticks: 20,
                chunks: 1,
            },
            SnapshotInfo {
                name: String::from("zeta"),
                bytes: expected_len,
                ticks: 30,
                chunks: 1,
            },
        ];
        assert_eq!(listed, Ok(expected));
    }

    #[test]
    fn excludes_internal_snap_and_caller_names() {
        let mut storage = MemStorage::default();
        let input = vec![
            file("notes.md", b"keep"),
            file("secret.txt", b"exclude"),
            file("auth", b"token"),
            file("settings.cfg", b"theme=light"),
            file("snap_other.idx", b"internal"),
            file("snap_other_0.bin", b"internal"),
            file("snap_notes.md", b"internal"),
        ];
        let saved = save(&mut storage, "kept", &input, 7, &["secret.txt"]);
        assert!(saved.is_ok());
        assert_eq!(
            restore(&storage, "kept"),
            Ok((vec![file("notes.md", b"keep")], 7))
        );
    }

    #[test]
    fn overwrite_removes_stale_chunks() {
        let mut storage = MemStorage::default();
        let big = vec![4u8; 9000];
        assert!(save(&mut storage, "swap", &[file("big", &big)], 1, &[]).is_ok());
        assert!(storage.files.contains_key("snap_swap_1_2.bin"));
        assert!(save(&mut storage, "swap", &[file("a", b"small")], 2, &[]).is_ok());
        assert!(storage.files.contains_key("snap_swap_2_0.bin"));
        assert!(!storage.files.contains_key("snap_swap_1_0.bin"));
        assert!(!storage.files.contains_key("snap_swap_1_1.bin"));
        assert!(!storage.files.contains_key("snap_swap_1_2.bin"));
        assert_eq!(
            restore(&storage, "swap"),
            Ok((vec![file("a", b"small")], 2))
        );
    }

    #[test]
    fn failed_chunk_write_preserves_previous_snapshot() {
        let mut storage = InterruptStorage::default();
        let old_files = vec![file("old.bin", &vec![5u8; 9000])];
        let old_len = vm_snapshot::serialize(&old_files, 10).len();
        assert!(save(&mut storage, "keep", &old_files, 10, &[]).is_ok());
        let old_index = storage.inner.files.get("snap_keep.idx").cloned();
        storage.writes = 0;
        // First new chunk succeeds, second new chunk write fails.
        storage.fail_on_write = Some(2);

        let new_files = vec![file("new.bin", &vec![6u8; 5000])];
        assert_eq!(
            save(&mut storage, "keep", &new_files, 20, &[]),
            Err(StoreError::Storage("injected write failure"))
        );
        assert_eq!(restore(&storage, "keep"), Ok((old_files.clone(), 10)));
        assert_eq!(
            list(&storage),
            Ok(vec![SnapshotInfo {
                name: String::from("keep"),
                bytes: old_len,
                ticks: 10,
                chunks: 3,
            }])
        );
        assert_eq!(storage.inner.files.get("snap_keep.idx"), old_index.as_ref());
        assert!(storage.inner.files.contains_key("snap_keep_2_0.bin"));

        assert_eq!(delete(&mut storage, "keep"), Ok(()));
        assert!(storage.inner.files.is_empty());
    }

    #[test]
    fn failed_index_write_preserves_previous_snapshot() {
        let mut storage = InterruptStorage::default();
        let old_files = vec![file("old.txt", b"old durable data")];
        let old_len = vm_snapshot::serialize(&old_files, 7).len();
        assert!(save(&mut storage, "keep", &old_files, 7, &[]).is_ok());
        let old_index = storage.inner.files.get("snap_keep.idx").cloned();
        storage.writes = 0;
        // The chunk write succeeds and the index write fails.
        storage.fail_on_write = Some(2);

        let new_files = vec![file("new.txt", b"new unreferenced data")];
        assert_eq!(
            save(&mut storage, "keep", &new_files, 8, &[]),
            Err(StoreError::Storage("injected write failure"))
        );
        assert_eq!(restore(&storage, "keep"), Ok((old_files.clone(), 7)));
        assert_eq!(
            list(&storage),
            Ok(vec![SnapshotInfo {
                name: String::from("keep"),
                bytes: old_len,
                ticks: 7,
                chunks: 1,
            }])
        );
        assert_eq!(storage.inner.files.get("snap_keep.idx"), old_index.as_ref());
        assert!(storage.inner.files.contains_key("snap_keep_2_0.bin"));

        // A retry uses a fresh generation and cleans every stale generation.
        storage.fail_on_write = None;
        storage.writes = 0;
        assert!(save(&mut storage, "keep", &new_files, 8, &[]).is_ok());
        assert!(storage.inner.files.contains_key("snap_keep_3_0.bin"));
        assert!(!storage.inner.files.contains_key("snap_keep_1_0.bin"));
        assert!(!storage.inner.files.contains_key("snap_keep_2_0.bin"));
        assert_eq!(restore(&storage, "keep"), Ok((new_files.clone(), 8)));
    }

    #[test]
    fn propagates_storage_errors() {
        #[derive(Debug, Default)]
        struct FailingStorage {
            inner: MemStorage,
            fail_write: bool,
            fail_delete: bool,
        }
        impl SnapshotStorage for FailingStorage {
            fn read(&self, name: &str) -> Option<Vec<u8>> {
                self.inner.read(name)
            }
            fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
                if self.fail_write {
                    return Err("write denied");
                }
                self.inner.write(name, data)
            }
            fn delete(&mut self, name: &str) -> Result<(), &'static str> {
                if self.fail_delete {
                    return Err("delete denied");
                }
                self.inner.delete(name)
            }
            fn list(&self) -> Vec<String> {
                self.inner.list()
            }
        }

        let mut storage = FailingStorage::default();
        let input = vec![file("a", b"b")];
        storage.fail_write = true;
        assert_eq!(
            save(&mut storage, "fail", &input, 1, &[]),
            Err(StoreError::Storage("write denied"))
        );
        storage.fail_write = false;
        assert!(save(&mut storage, "ok", &input, 1, &[]).is_ok());
        storage.fail_delete = true;
        assert_eq!(
            delete(&mut storage, "ok"),
            Err(StoreError::Storage("delete denied"))
        );
    }
}
