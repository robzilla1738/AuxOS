//! AuxOS encrypted domain-local chunk storage service (`STORE`, Release 0).
//!
//! Stores branches/manifests/chunks in the copy-on-write block service root, encrypts
//! chunks with per-domain keys derived from a caller-supplied master key, publishes
//! every mutation atomically through the block service's two flush boundaries, and
//! provides branch/clone/snapshot/restore/export/restore plus schema validation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_block_service::{BlockDevice, BlockError, BlockService, MAX_DATA_BYTES};
use auxos_boot_handoff::sha256::Sha256;
use auxos_identity_service::crypto::{
    AEAD_KEY_BYTES, NONCE_BYTES, TAG_BYTES, aead_open, aead_seal, hkdf_expand, hkdf_extract,
    hmac_sha256,
};

pub const MAX_DOMAINS: usize = 3;
pub const MAX_CHUNKS: usize = 12;
pub const MAX_CHUNK_BYTES: usize = 128;
pub const MAX_OBJECTS: usize = 4;
pub const MAX_OBJECT_CHUNKS: usize = 3;
pub const MAX_NAME_BYTES: usize = 16;
pub const MAX_BRANCHES: usize = 4;
pub const MAX_SNAPSHOTS: usize = 4;
pub const MAX_STATE_BYTES: usize = MAX_DATA_BYTES;
pub const MAX_EXPORT_BYTES: usize = MAX_DATA_BYTES;
pub const STATE_ENTRY_ID: u64 = 1;
pub const STATE_SCHEMA_VERSION: u32 = 1;
pub const EXPORT_SCHEMA_VERSION: u32 = 1;

const STATE_MAGIC: [u8; 8] = *b"AUXST001";
const EXPORT_MAGIC: [u8; 8] = *b"AUXEXP01";

pub type DomainId = u16;
pub type BranchId = u16;
pub type SnapshotId = u16;
pub type ObjectId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    Device(BlockError),
    UnsupportedSchema,
    CorruptStore,
    InvalidArgument,
    DomainExists,
    DomainNotFound,
    DomainMismatch,
    DomainLimitReached,
    BranchExists,
    BranchNotFound,
    BranchLimitReached,
    SnapshotExists,
    SnapshotNotFound,
    SnapshotLimitReached,
    ObjectNotFound,
    ObjectNameExists,
    ObjectLimitReached,
    ObjectTooLarge,
    ChunkStoreFull,
    BufferTooSmall,
    CorruptChunk,
    DecryptionFailed,
    MergeConflict,
    TargetNotEmpty,
    UnsupportedExportSchema,
    CorruptExport,
    ExportTooLarge,
    CounterExhausted,
    CryptoFailure,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Device(error) => error.to_string_name(),
            Self::UnsupportedSchema => "unsupported_schema",
            Self::CorruptStore => "corrupt_store",
            Self::InvalidArgument => "invalid_argument",
            Self::DomainExists => "domain_exists",
            Self::DomainNotFound => "domain_not_found",
            Self::DomainMismatch => "domain_mismatch",
            Self::DomainLimitReached => "domain_limit_reached",
            Self::BranchExists => "branch_exists",
            Self::BranchNotFound => "branch_not_found",
            Self::BranchLimitReached => "branch_limit_reached",
            Self::SnapshotExists => "snapshot_exists",
            Self::SnapshotNotFound => "snapshot_not_found",
            Self::SnapshotLimitReached => "snapshot_limit_reached",
            Self::ObjectNotFound => "object_not_found",
            Self::ObjectNameExists => "object_name_exists",
            Self::ObjectLimitReached => "object_limit_reached",
            Self::ObjectTooLarge => "object_too_large",
            Self::ChunkStoreFull => "chunk_store_full",
            Self::BufferTooSmall => "buffer_too_small",
            Self::CorruptChunk => "corrupt_chunk",
            Self::DecryptionFailed => "decryption_failed",
            Self::MergeConflict => "merge_conflict",
            Self::TargetNotEmpty => "target_not_empty",
            Self::UnsupportedExportSchema => "unsupported_export_schema",
            Self::CorruptExport => "corrupt_export",
            Self::ExportTooLarge => "export_too_large",
            Self::CounterExhausted => "counter_exhausted",
            Self::CryptoFailure => "crypto_failure",
        };
        f.write_str(name)
    }
}

trait BlockErrorName {
    fn to_string_name(self) -> &'static str;
}

impl BlockErrorName for BlockError {
    fn to_string_name(self) -> &'static str {
        match self {
            BlockError::ReadOnly => "block_read_only",
            BlockError::OutOfRange => "block_out_of_range",
            BlockError::Io => "block_io",
            BlockError::Unformatted => "block_unformatted",
            BlockError::CorruptMedia => "block_corrupt_media",
            BlockError::NotFound => "block_not_found",
            BlockError::BufferTooSmall => "block_buffer_too_small",
            BlockError::TooManyEntries => "block_too_many_entries",
            BlockError::NoSpace => "block_no_space",
            BlockError::SequenceOverflow => "block_sequence_overflow",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeReport {
    pub added_objects: u32,
    pub target_object_count: usize,
}

#[derive(Debug, Clone, Copy)]
struct ObjectEntry {
    id: ObjectId,
    name: [u8; MAX_NAME_BYTES],
    name_len: u8,
    chunk_count: u8,
    chunks: [[u8; 32]; MAX_OBJECT_CHUNKS],
}

impl ObjectEntry {
    const fn empty() -> Self {
        Self {
            id: 0,
            name: [0; MAX_NAME_BYTES],
            name_len: 0,
            chunk_count: 0,
            chunks: [[0; 32]; MAX_OBJECT_CHUNKS],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Manifest {
    objects: [ObjectEntry; MAX_OBJECTS],
    object_count: usize,
}

impl Manifest {
    const fn empty() -> Self {
        Self {
            objects: [ObjectEntry::empty(); MAX_OBJECTS],
            object_count: 0,
        }
    }

    fn find_id(&self, id: ObjectId) -> Option<usize> {
        let mut index = 0usize;
        while index < self.object_count {
            if self.objects[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn find_name(&self, name: &[u8]) -> Option<usize> {
        let mut index = 0usize;
        while index < self.object_count {
            let entry = self.objects[index];
            if usize::from(entry.name_len) == name.len() && entry.name[..name.len()] == *name {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct DomainRecord {
    used: bool,
    id: DomainId,
    nonce_counter: u64,
}

impl DomainRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            nonce_counter: 1,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkRecord {
    used: bool,
    domain: DomainId,
    chunk_id: [u8; 32],
    nonce: [u8; NONCE_BYTES],
    ciphertext: [u8; MAX_CHUNK_BYTES],
    length: u16,
    tag: [u8; TAG_BYTES],
}

impl ChunkRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            domain: 0,
            chunk_id: [0; 32],
            nonce: [0; NONCE_BYTES],
            ciphertext: [0; MAX_CHUNK_BYTES],
            length: 0,
            tag: [0; TAG_BYTES],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BranchRecord {
    used: bool,
    id: BranchId,
    domain: DomainId,
    manifest: Manifest,
}

impl BranchRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            domain: 0,
            manifest: Manifest::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SnapshotRecord {
    used: bool,
    id: SnapshotId,
    source_branch: BranchId,
    domain: DomainId,
    manifest: Manifest,
}

impl SnapshotRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            source_branch: 0,
            domain: 0,
            manifest: Manifest::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StoreState {
    next_object_id: ObjectId,
    domains: [DomainRecord; MAX_DOMAINS],
    chunks: [ChunkRecord; MAX_CHUNKS],
    branches: [BranchRecord; MAX_BRANCHES],
    snapshots: [SnapshotRecord; MAX_SNAPSHOTS],
}

impl StoreState {
    const fn empty() -> Self {
        Self {
            next_object_id: 1,
            domains: [DomainRecord::empty(); MAX_DOMAINS],
            chunks: [ChunkRecord::empty(); MAX_CHUNKS],
            branches: [BranchRecord::empty(); MAX_BRANCHES],
            snapshots: [SnapshotRecord::empty(); MAX_SNAPSHOTS],
        }
    }

    fn domain_index(&self, id: DomainId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_DOMAINS {
            if self.domains[index].used && self.domains[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn branch_index(&self, id: BranchId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_BRANCHES {
            if self.branches[index].used && self.branches[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn snapshot_index(&self, id: SnapshotId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SNAPSHOTS {
            if self.snapshots[index].used && self.snapshots[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn chunk_index(&self, domain: DomainId, chunk_id: &[u8; 32]) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_CHUNKS {
            let record = self.chunks[index];
            if record.used && record.domain == domain && record.chunk_id == *chunk_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

fn derive_domain_key(master_key: &[u8; 32], domain: DomainId) -> Result<[u8; 32], StorageError> {
    let prk = hkdf_extract(b"AUXOS-STORAGE-DOMAIN-SALT-V1", master_key);
    let mut info = [0u8; 12];
    info[..2].copy_from_slice(&domain.to_le_bytes());
    info[2..].copy_from_slice(b"domain-key");
    let mut key = [0u8; 32];
    hkdf_expand(&prk, &info, &mut key).map_err(|_| StorageError::CryptoFailure)?;
    Ok(key)
}

fn chunk_aad(domain: DomainId, chunk_id: &[u8; 32]) -> [u8; 34] {
    let mut aad = [0u8; 34];
    aad[..2].copy_from_slice(&domain.to_le_bytes());
    aad[2..].copy_from_slice(chunk_id);
    aad
}

fn chunk_nonce(
    domain_key: &[u8; 32],
    domain: DomainId,
    chunk_id: &[u8; 32],
    counter: u64,
) -> [u8; NONCE_BYTES] {
    let mut input = [0u8; 53];
    input[..2].copy_from_slice(&domain.to_le_bytes());
    input[2..34].copy_from_slice(chunk_id);
    input[34..42].copy_from_slice(&counter.to_le_bytes());
    input[42..].copy_from_slice(b"chunk-nonce");
    let mac = hmac_sha256(domain_key, &input);
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&mac[..NONCE_BYTES]);
    nonce
}

fn zeroize(buffer: &mut [u8]) {
    let mut index = 0usize;
    while index < buffer.len() {
        buffer[index] = 0;
        index += 1;
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(StorageError::CorruptStore)?;
        if end > self.out.len() {
            return Err(StorageError::CorruptStore);
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn write_u8(&mut self, value: u8) -> Result<(), StorageError> {
        self.write_bytes(&[value])
    }

    fn write_u16(&mut self, value: u16) -> Result<(), StorageError> {
        self.write_bytes(&value.to_le_bytes())
    }

    fn write_u32(&mut self, value: u32) -> Result<(), StorageError> {
        self.write_bytes(&value.to_le_bytes())
    }

    fn write_u64(&mut self, value: u64) -> Result<(), StorageError> {
        self.write_bytes(&value.to_le_bytes())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], StorageError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(StorageError::CorruptStore)?;
        if end > self.data.len() {
            return Err(StorageError::CorruptStore);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, StorageError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u64(&mut self) -> Result<u64, StorageError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

fn write_manifest(writer: &mut Writer<'_>, manifest: &Manifest) -> Result<(), StorageError> {
    writer.write_u16(manifest.object_count as u16)?;
    let mut index = 0usize;
    while index < MAX_OBJECTS {
        let entry = manifest.objects[index];
        writer.write_u64(entry.id)?;
        writer.write_u8(entry.name_len)?;
        writer.write_bytes(&entry.name)?;
        writer.write_u8(entry.chunk_count)?;
        let mut chunk = 0usize;
        while chunk < MAX_OBJECT_CHUNKS {
            writer.write_bytes(&entry.chunks[chunk])?;
            chunk += 1;
        }
        index += 1;
    }
    Ok(())
}

fn read_manifest(reader: &mut Reader<'_>) -> Result<Manifest, StorageError> {
    let count = usize::from(reader.read_u16()?);
    if count > MAX_OBJECTS {
        return Err(StorageError::CorruptStore);
    }
    let mut manifest = Manifest::empty();
    manifest.object_count = count;
    let mut index = 0usize;
    while index < MAX_OBJECTS {
        let id = reader.read_u64()?;
        let name_len = reader.read_u8()?;
        if usize::from(name_len) > MAX_NAME_BYTES {
            return Err(StorageError::CorruptStore);
        }
        let name_slice = reader.read_bytes(MAX_NAME_BYTES)?;
        let mut name = [0u8; MAX_NAME_BYTES];
        name.copy_from_slice(name_slice);
        let chunk_count = reader.read_u8()?;
        if usize::from(chunk_count) > MAX_OBJECT_CHUNKS {
            return Err(StorageError::CorruptStore);
        }
        let mut chunks = [[0u8; 32]; MAX_OBJECT_CHUNKS];
        let mut chunk = 0usize;
        while chunk < MAX_OBJECT_CHUNKS {
            let bytes = reader.read_bytes(32)?;
            chunks[chunk].copy_from_slice(bytes);
            chunk += 1;
        }
        manifest.objects[index] = ObjectEntry {
            id,
            name,
            name_len,
            chunk_count,
            chunks,
        };
        index += 1;
    }
    Ok(manifest)
}

fn write_chunk_record(writer: &mut Writer<'_>, record: &ChunkRecord) -> Result<(), StorageError> {
    writer.write_u8(u8::from(record.used))?;
    writer.write_u16(record.domain)?;
    writer.write_bytes(&record.chunk_id)?;
    writer.write_bytes(&record.nonce)?;
    writer.write_u16(record.length)?;
    writer.write_bytes(&record.ciphertext)?;
    writer.write_bytes(&record.tag)?;
    Ok(())
}

fn read_chunk_record(reader: &mut Reader<'_>) -> Result<ChunkRecord, StorageError> {
    let used = reader.read_u8()? != 0;
    let domain = reader.read_u16()?;
    let chunk_id_slice = reader.read_bytes(32)?;
    let nonce_slice = reader.read_bytes(NONCE_BYTES)?;
    let length = reader.read_u16()?;
    if usize::from(length) > MAX_CHUNK_BYTES {
        return Err(StorageError::CorruptStore);
    }
    let cipher_slice = reader.read_bytes(MAX_CHUNK_BYTES)?;
    let tag_slice = reader.read_bytes(TAG_BYTES)?;
    let mut chunk_id = [0u8; 32];
    chunk_id.copy_from_slice(chunk_id_slice);
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(nonce_slice);
    let mut ciphertext = [0u8; MAX_CHUNK_BYTES];
    ciphertext.copy_from_slice(cipher_slice);
    let mut tag = [0u8; TAG_BYTES];
    tag.copy_from_slice(tag_slice);
    Ok(ChunkRecord {
        used,
        domain,
        chunk_id,
        nonce,
        ciphertext,
        length,
        tag,
    })
}

fn encode_state_into(
    state: &StoreState,
    schema_version: u32,
    out: &mut [u8; MAX_STATE_BYTES],
) -> Result<usize, StorageError> {
    let mut writer = Writer::new(out);
    writer.write_bytes(&STATE_MAGIC)?;
    writer.write_u32(schema_version)?;
    writer.write_u32(0)?;
    writer.write_u64(state.next_object_id)?;
    let mut index = 0usize;
    while index < MAX_DOMAINS {
        let domain = state.domains[index];
        writer.write_u8(u8::from(domain.used))?;
        writer.write_u16(domain.id)?;
        writer.write_u64(domain.nonce_counter)?;
        index += 1;
    }
    index = 0;
    while index < MAX_CHUNKS {
        write_chunk_record(&mut writer, &state.chunks[index])?;
        index += 1;
    }
    index = 0;
    while index < MAX_BRANCHES {
        let branch = state.branches[index];
        writer.write_u8(u8::from(branch.used))?;
        writer.write_u16(branch.id)?;
        writer.write_u16(branch.domain)?;
        write_manifest(&mut writer, &branch.manifest)?;
        index += 1;
    }
    index = 0;
    while index < MAX_SNAPSHOTS {
        let snapshot = state.snapshots[index];
        writer.write_u8(u8::from(snapshot.used))?;
        writer.write_u16(snapshot.id)?;
        writer.write_u16(snapshot.source_branch)?;
        writer.write_u16(snapshot.domain)?;
        write_manifest(&mut writer, &snapshot.manifest)?;
        index += 1;
    }
    let payload_len = writer.pos - 16;
    if payload_len > u32::MAX as usize {
        return Err(StorageError::CorruptStore);
    }
    out[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    let checksum_start = 16 + payload_len;
    let checksum = Sha256::digest(&out[..checksum_start]);
    let total = checksum_start + 32;
    if total > MAX_STATE_BYTES {
        return Err(StorageError::CorruptStore);
    }
    out[checksum_start..total].copy_from_slice(&checksum);
    Ok(total)
}

fn manifest_is_valid(manifest: &Manifest) -> bool {
    if manifest.object_count > MAX_OBJECTS {
        return false;
    }
    let mut index = 0usize;
    while index < manifest.object_count {
        let entry = manifest.objects[index];
        if entry.id == 0
            || entry.name_len == 0
            || usize::from(entry.name_len) > MAX_NAME_BYTES
            || usize::from(entry.chunk_count) > MAX_OBJECT_CHUNKS
        {
            return false;
        }
        let mut name_tail = usize::from(entry.name_len);
        while name_tail < MAX_NAME_BYTES {
            if entry.name[name_tail] != 0 {
                return false;
            }
            name_tail += 1;
        }
        let mut chunk_tail = usize::from(entry.chunk_count);
        while chunk_tail < MAX_OBJECT_CHUNKS {
            if entry.chunks[chunk_tail] != [0u8; 32] {
                return false;
            }
            chunk_tail += 1;
        }
        let mut previous = 0usize;
        while previous < index {
            let other = manifest.objects[previous];
            if other.id == entry.id || other.name == entry.name {
                return false;
            }
            previous += 1;
        }
        index += 1;
    }
    true
}

fn manifest_chunks_exist(manifest: &Manifest, state: &StoreState, domain: DomainId) -> bool {
    let mut index = 0usize;
    while index < manifest.object_count {
        let entry = manifest.objects[index];
        let mut chunk = 0usize;
        while chunk < usize::from(entry.chunk_count) {
            if state.chunk_index(domain, &entry.chunks[chunk]).is_none() {
                return false;
            }
            chunk += 1;
        }
        index += 1;
    }
    true
}

fn state_is_valid(state: &StoreState) -> bool {
    let mut index = 0usize;
    while index < MAX_DOMAINS {
        let domain = state.domains[index];
        if domain.used {
            if domain.id == 0 || domain.nonce_counter == 0 {
                return false;
            }
            let mut previous = 0usize;
            while previous < index {
                let other = state.domains[previous];
                if other.used && other.id == domain.id {
                    return false;
                }
                previous += 1;
            }
        }
        index += 1;
    }

    index = 0;
    while index < MAX_CHUNKS {
        let chunk = state.chunks[index];
        if chunk.used {
            if chunk.length == 0
                || usize::from(chunk.length) > MAX_CHUNK_BYTES
                || state.domain_index(chunk.domain).is_none()
            {
                return false;
            }
            let mut previous = 0usize;
            while previous < index {
                let other = state.chunks[previous];
                if other.used && other.domain == chunk.domain && other.chunk_id == chunk.chunk_id {
                    return false;
                }
                previous += 1;
            }
        }
        index += 1;
    }

    let mut max_object_id = 0u64;
    index = 0;
    while index < MAX_BRANCHES {
        let branch = state.branches[index];
        if branch.used {
            if branch.id == 0
                || state.domain_index(branch.domain).is_none()
                || !manifest_is_valid(&branch.manifest)
                || !manifest_chunks_exist(&branch.manifest, state, branch.domain)
            {
                return false;
            }
            let mut previous = 0usize;
            while previous < index {
                if state.branches[previous].used && state.branches[previous].id == branch.id {
                    return false;
                }
                previous += 1;
            }
            let mut object = 0usize;
            while object < branch.manifest.object_count {
                let id = branch.manifest.objects[object].id;
                if id > max_object_id {
                    max_object_id = id;
                }
                object += 1;
            }
        }
        index += 1;
    }

    index = 0;
    while index < MAX_SNAPSHOTS {
        let snapshot = state.snapshots[index];
        if snapshot.used {
            if snapshot.id == 0
                || state.domain_index(snapshot.domain).is_none()
                || !manifest_is_valid(&snapshot.manifest)
                || !manifest_chunks_exist(&snapshot.manifest, state, snapshot.domain)
            {
                return false;
            }
            let Some(branch_index) = state.branch_index(snapshot.source_branch) else {
                return false;
            };
            if state.branches[branch_index].domain != snapshot.domain {
                return false;
            }
            let mut previous = 0usize;
            while previous < index {
                if state.snapshots[previous].used && state.snapshots[previous].id == snapshot.id {
                    return false;
                }
                previous += 1;
            }
            let mut object = 0usize;
            while object < snapshot.manifest.object_count {
                let id = snapshot.manifest.objects[object].id;
                if id > max_object_id {
                    max_object_id = id;
                }
                object += 1;
            }
        }
        index += 1;
    }

    state.next_object_id != 0 && max_object_id < state.next_object_id
}

fn decode_state(data: &[u8]) -> Result<StoreState, StorageError> {
    if data.len() < 16 + 32 {
        return Err(StorageError::CorruptStore);
    }
    if data[..8] != STATE_MAGIC {
        return Err(StorageError::CorruptStore);
    }
    let schema = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if schema != STATE_SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchema);
    }
    let payload_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let total = 16usize
        .checked_add(payload_len)
        .and_then(|value| value.checked_add(32))
        .ok_or(StorageError::CorruptStore)?;
    if total != data.len() {
        return Err(StorageError::CorruptStore);
    }
    let checksum_start = 16 + payload_len;
    let expected = Sha256::digest(&data[..checksum_start]);
    if expected != data[checksum_start..checksum_start + 32] {
        return Err(StorageError::CorruptStore);
    }
    let mut reader = Reader::new(&data[16..checksum_start]);
    let next_object_id = reader.read_u64()?;
    let mut state = StoreState::empty();
    state.next_object_id = next_object_id;
    let mut index = 0usize;
    while index < MAX_DOMAINS {
        let used = reader.read_u8()? != 0;
        let id = reader.read_u16()?;
        let nonce_counter = reader.read_u64()?;
        state.domains[index] = DomainRecord {
            used,
            id,
            nonce_counter,
        };
        index += 1;
    }
    index = 0;
    while index < MAX_CHUNKS {
        state.chunks[index] = read_chunk_record(&mut reader)?;
        index += 1;
    }
    index = 0;
    while index < MAX_BRANCHES {
        let used = reader.read_u8()? != 0;
        let id = reader.read_u16()?;
        let domain = reader.read_u16()?;
        let manifest = read_manifest(&mut reader)?;
        state.branches[index] = BranchRecord {
            used,
            id,
            domain,
            manifest,
        };
        index += 1;
    }
    index = 0;
    while index < MAX_SNAPSHOTS {
        let used = reader.read_u8()? != 0;
        let id = reader.read_u16()?;
        let source_branch = reader.read_u16()?;
        let domain = reader.read_u16()?;
        let manifest = read_manifest(&mut reader)?;
        state.snapshots[index] = SnapshotRecord {
            used,
            id,
            source_branch,
            domain,
            manifest,
        };
        index += 1;
    }
    if reader.remaining() != 0 {
        return Err(StorageError::CorruptStore);
    }
    if !state_is_valid(&state) {
        return Err(StorageError::CorruptStore);
    }
    Ok(state)
}

/// Encrypted domain-local storage service over the copy-on-write block service.
pub struct StorageService<S: BlockDevice> {
    block: BlockService<S>,
    master_key: [u8; AEAD_KEY_BYTES],
    state: StoreState,
}

impl<S: BlockDevice> fmt::Debug for StorageService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageService")
            .field("block", &self.block)
            .field("branches", &self.state.branches.len())
            .finish()
    }
}

impl<S: BlockDevice> StorageService<S> {
    /// Open an existing store or initialize an empty in-memory state on a formatted device.
    pub fn open(device: S, master_key: &[u8; AEAD_KEY_BYTES]) -> Result<Self, StorageError> {
        let block = BlockService::open(device).map_err(StorageError::Device)?;
        let state = match block.root().manifest.entry(STATE_ENTRY_ID) {
            Some(entry) => {
                let length =
                    usize::try_from(entry.length).map_err(|_| StorageError::CorruptStore)?;
                if length > MAX_STATE_BYTES {
                    return Err(StorageError::CorruptStore);
                }
                let mut buffer = [0u8; MAX_STATE_BYTES];
                let read = block
                    .read_entry(STATE_ENTRY_ID, &mut buffer)
                    .map_err(StorageError::Device)?;
                decode_state(&buffer[..read])?
            }
            None => StoreState::empty(),
        };
        let mut master = [0u8; AEAD_KEY_BYTES];
        master.copy_from_slice(master_key);
        Ok(Self {
            block,
            master_key: master,
            state,
        })
    }

    pub fn into_device(self) -> S {
        self.block.into_device()
    }

    pub fn branch_count(&self) -> usize {
        self.state
            .branches
            .iter()
            .filter(|branch| branch.used)
            .count()
    }

    pub fn branch_object_count(
        &self,
        domain: DomainId,
        branch: BranchId,
    ) -> Result<usize, StorageError> {
        let index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let record = self.state.branches[index];
        if record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        Ok(record.manifest.object_count)
    }

    pub fn object_id_by_name(
        &self,
        domain: DomainId,
        branch: BranchId,
        name: &[u8],
    ) -> Result<ObjectId, StorageError> {
        let index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let record = self.state.branches[index];
        if record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        let object = record
            .manifest
            .find_name(name)
            .ok_or(StorageError::ObjectNotFound)?;
        Ok(record.manifest.objects[object].id)
    }

    fn commit(&mut self, next: StoreState) -> Result<(), StorageError> {
        let mut buffer = [0u8; MAX_STATE_BYTES];
        let length = encode_state_into(&next, STATE_SCHEMA_VERSION, &mut buffer)?;
        let _ = self
            .block
            .publish_entry(STATE_ENTRY_ID, &buffer[..length])
            .map_err(StorageError::Device)?;
        self.state = next;
        Ok(())
    }

    pub fn create_domain(&mut self, domain: DomainId) -> Result<(), StorageError> {
        if domain == 0 {
            return Err(StorageError::InvalidArgument);
        }
        if self.state.domain_index(domain).is_some() {
            return Err(StorageError::DomainExists);
        }
        let Some(slot) = self.state.domains.iter().position(|entry| !entry.used) else {
            return Err(StorageError::DomainLimitReached);
        };
        let mut next = self.state;
        next.domains[slot] = DomainRecord {
            used: true,
            id: domain,
            nonce_counter: 1,
        };
        self.commit(next)
    }

    pub fn create_branch(
        &mut self,
        domain: DomainId,
        branch: BranchId,
    ) -> Result<(), StorageError> {
        if branch == 0 {
            return Err(StorageError::InvalidArgument);
        }
        if self.state.domain_index(domain).is_none() {
            return Err(StorageError::DomainNotFound);
        }
        if self.state.branch_index(branch).is_some() {
            return Err(StorageError::BranchExists);
        }
        let Some(slot) = self.state.branches.iter().position(|entry| !entry.used) else {
            return Err(StorageError::BranchLimitReached);
        };
        let mut next = self.state;
        next.branches[slot] = BranchRecord {
            used: true,
            id: branch,
            domain,
            manifest: Manifest::empty(),
        };
        self.commit(next)
    }

    pub fn clone_branch(
        &mut self,
        domain: DomainId,
        source_branch: BranchId,
        new_branch: BranchId,
    ) -> Result<(), StorageError> {
        let source_index = self
            .state
            .branch_index(source_branch)
            .ok_or(StorageError::BranchNotFound)?;
        let source = self.state.branches[source_index];
        if source.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        if self.state.branch_index(new_branch).is_some() {
            return Err(StorageError::BranchExists);
        }
        let Some(slot) = self.state.branches.iter().position(|entry| !entry.used) else {
            return Err(StorageError::BranchLimitReached);
        };
        let mut next = self.state;
        next.branches[slot] = BranchRecord {
            used: true,
            id: new_branch,
            domain,
            manifest: source.manifest,
        };
        self.commit(next)
    }

    pub fn snapshot_branch(
        &mut self,
        branch: BranchId,
        snapshot_id: SnapshotId,
    ) -> Result<(), StorageError> {
        if snapshot_id == 0 {
            return Err(StorageError::InvalidArgument);
        }
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let branch_record = self.state.branches[branch_index];
        if self.state.snapshot_index(snapshot_id).is_some() {
            return Err(StorageError::SnapshotExists);
        }
        let Some(slot) = self.state.snapshots.iter().position(|entry| !entry.used) else {
            return Err(StorageError::SnapshotLimitReached);
        };
        let mut next = self.state;
        next.snapshots[slot] = SnapshotRecord {
            used: true,
            id: snapshot_id,
            source_branch: branch,
            domain: branch_record.domain,
            manifest: branch_record.manifest,
        };
        self.commit(next)
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot_id: SnapshotId,
        branch: BranchId,
    ) -> Result<(), StorageError> {
        let snapshot_index = self
            .state
            .snapshot_index(snapshot_id)
            .ok_or(StorageError::SnapshotNotFound)?;
        let snapshot = self.state.snapshots[snapshot_index];
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        if self.state.branches[branch_index].domain != snapshot.domain {
            return Err(StorageError::DomainMismatch);
        }
        let mut next = self.state;
        next.branches[branch_index].manifest = snapshot.manifest;
        self.commit(next)
    }

    pub fn put_object(
        &mut self,
        domain: DomainId,
        branch: BranchId,
        name: &[u8],
        data: &[u8],
    ) -> Result<ObjectId, StorageError> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            return Err(StorageError::InvalidArgument);
        }
        if data.len() > MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS {
            return Err(StorageError::ObjectTooLarge);
        }
        if self.state.domain_index(domain).is_none() {
            return Err(StorageError::DomainNotFound);
        }
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let branch_record = self.state.branches[branch_index];
        if branch_record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        if branch_record.manifest.find_name(name).is_some() {
            return Err(StorageError::ObjectNameExists);
        }
        if branch_record.manifest.object_count >= MAX_OBJECTS {
            return Err(StorageError::ObjectLimitReached);
        }
        if self.state.next_object_id == ObjectId::MAX {
            return Err(StorageError::CounterExhausted);
        }
        let object_id = self.state.next_object_id;
        let domain_key = derive_domain_key(&self.master_key, domain)?;
        let mut next = self.state;
        let mut entry = ObjectEntry::empty();
        entry.id = object_id;
        entry.name_len = name.len() as u8;
        entry.name[..name.len()].copy_from_slice(name);
        let mut offset = 0usize;
        let mut chunk_count = 0u8;
        while offset < data.len() {
            if usize::from(chunk_count) >= MAX_OBJECT_CHUNKS {
                return Err(StorageError::ObjectTooLarge);
            }
            let end = (offset + MAX_CHUNK_BYTES).min(data.len());
            let chunk = &data[offset..end];
            let chunk_id = Sha256::digest(chunk);
            if next.chunk_index(domain, &chunk_id).is_none() {
                let Some(chunk_slot) = next.chunks.iter().position(|record| !record.used) else {
                    return Err(StorageError::ChunkStoreFull);
                };
                let domain_index = next
                    .domain_index(domain)
                    .ok_or(StorageError::DomainNotFound)?;
                let counter = next.domains[domain_index].nonce_counter;
                if counter == u64::MAX {
                    return Err(StorageError::CounterExhausted);
                }
                let nonce = chunk_nonce(&domain_key, domain, &chunk_id, counter);
                let aad = chunk_aad(domain, &chunk_id);
                let mut ciphertext = [0u8; MAX_CHUNK_BYTES];
                let mut tag = [0u8; TAG_BYTES];
                aead_seal(
                    &domain_key,
                    &nonce,
                    &aad,
                    chunk,
                    &mut ciphertext[..chunk.len()],
                    &mut tag,
                )
                .map_err(|_| StorageError::CryptoFailure)?;
                next.chunks[chunk_slot] = ChunkRecord {
                    used: true,
                    domain,
                    chunk_id,
                    nonce,
                    ciphertext,
                    length: chunk.len() as u16,
                    tag,
                };
                next.domains[domain_index].nonce_counter = counter + 1;
            }
            entry.chunks[usize::from(chunk_count)] = chunk_id;
            chunk_count += 1;
            offset = end;
        }
        entry.chunk_count = chunk_count;
        let object_slot = next.branches[branch_index].manifest.object_count;
        next.branches[branch_index].manifest.objects[object_slot] = entry;
        next.branches[branch_index].manifest.object_count += 1;
        next.next_object_id = object_id + 1;
        self.commit(next)?;
        Ok(object_id)
    }

    pub fn read_object(
        &self,
        domain: DomainId,
        branch: BranchId,
        object_id: ObjectId,
        out: &mut [u8],
    ) -> Result<usize, StorageError> {
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let branch_record = self.state.branches[branch_index];
        if branch_record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        let object_index = branch_record
            .manifest
            .find_id(object_id)
            .ok_or(StorageError::ObjectNotFound)?;
        let object = branch_record.manifest.objects[object_index];
        let domain_key = derive_domain_key(&self.master_key, domain)?;
        let mut total = 0usize;
        let mut chunk_index = 0usize;
        while chunk_index < usize::from(object.chunk_count) {
            let chunk_id = object.chunks[chunk_index];
            let record_index = self
                .state
                .chunk_index(domain, &chunk_id)
                .ok_or(StorageError::CorruptChunk)?;
            total = total
                .checked_add(usize::from(self.state.chunks[record_index].length))
                .ok_or(StorageError::CorruptChunk)?;
            chunk_index += 1;
        }
        if out.len() < total {
            return Err(StorageError::BufferTooSmall);
        }
        let mut written = 0usize;
        chunk_index = 0;
        while chunk_index < usize::from(object.chunk_count) {
            let chunk_id = object.chunks[chunk_index];
            let record_index = self
                .state
                .chunk_index(domain, &chunk_id)
                .ok_or(StorageError::CorruptChunk)?;
            let record = self.state.chunks[record_index];
            if record.domain != domain {
                return Err(StorageError::DomainMismatch);
            }
            let length = usize::from(record.length);
            if length > MAX_CHUNK_BYTES {
                return Err(StorageError::CorruptChunk);
            }
            let aad = chunk_aad(domain, &chunk_id);
            let mut plaintext = [0u8; MAX_CHUNK_BYTES];
            aead_open(
                &domain_key,
                &record.nonce,
                &aad,
                &record.ciphertext[..length],
                &record.tag,
                &mut plaintext[..length],
            )
            .map_err(|_| StorageError::DecryptionFailed)?;
            if Sha256::digest(&plaintext[..length]) != chunk_id {
                return Err(StorageError::CorruptChunk);
            }
            out[written..written + length].copy_from_slice(&plaintext[..length]);
            written += length;
            zeroize(&mut plaintext);
            chunk_index += 1;
        }
        Ok(written)
    }

    pub fn rename_object(
        &mut self,
        domain: DomainId,
        branch: BranchId,
        object_id: ObjectId,
        new_name: &[u8],
    ) -> Result<(), StorageError> {
        if new_name.is_empty() || new_name.len() > MAX_NAME_BYTES {
            return Err(StorageError::InvalidArgument);
        }
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let branch_record = self.state.branches[branch_index];
        if branch_record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        let object_index = branch_record
            .manifest
            .find_id(object_id)
            .ok_or(StorageError::ObjectNotFound)?;
        if let Some(existing_name_index) = branch_record.manifest.find_name(new_name)
            && branch_record.manifest.objects[existing_name_index].id != object_id
        {
            return Err(StorageError::ObjectNameExists);
        }
        let mut next = self.state;
        let entry = &mut next.branches[branch_index].manifest.objects[object_index];
        entry.name = [0u8; MAX_NAME_BYTES];
        entry.name[..new_name.len()].copy_from_slice(new_name);
        entry.name_len = new_name.len() as u8;
        self.commit(next)
    }

    pub fn merge_branch(
        &mut self,
        domain: DomainId,
        source_branch: BranchId,
        target_branch: BranchId,
    ) -> Result<MergeReport, StorageError> {
        if source_branch == target_branch {
            return Err(StorageError::InvalidArgument);
        }
        let source_index = self
            .state
            .branch_index(source_branch)
            .ok_or(StorageError::BranchNotFound)?;
        let target_index = self
            .state
            .branch_index(target_branch)
            .ok_or(StorageError::BranchNotFound)?;
        let source = self.state.branches[source_index];
        let target = self.state.branches[target_index];
        if source.domain != domain || target.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        let mut next = self.state;
        let mut added = 0u32;
        let mut source_object = 0usize;
        while source_object < source.manifest.object_count {
            let incoming = source.manifest.objects[source_object];
            if let Some(existing_index) = target.manifest.find_id(incoming.id) {
                let existing = target.manifest.objects[existing_index];
                let same_name = existing.name_len == incoming.name_len
                    && existing.name[..usize::from(incoming.name_len)]
                        == incoming.name[..usize::from(incoming.name_len)];
                let same_chunks = existing.chunk_count == incoming.chunk_count
                    && existing.chunks == incoming.chunks;
                if !same_name || !same_chunks {
                    return Err(StorageError::MergeConflict);
                }
            } else {
                let incoming_name = &incoming.name[..usize::from(incoming.name_len)];
                if next.branches[target_index]
                    .manifest
                    .find_name(incoming_name)
                    .is_some()
                {
                    return Err(StorageError::MergeConflict);
                }
                let count = next.branches[target_index].manifest.object_count;
                if count >= MAX_OBJECTS {
                    return Err(StorageError::ObjectLimitReached);
                }
                next.branches[target_index].manifest.objects[count] = incoming;
                next.branches[target_index].manifest.object_count += 1;
                added += 1;
            }
            source_object += 1;
        }
        if added > 0 {
            self.commit(next)?;
        }
        Ok(MergeReport {
            added_objects: added,
            target_object_count: self.state.branches[target_index].manifest.object_count,
        })
    }

    /// Export a branch manifest and its encrypted chunks into a portable checksummed blob.
    pub fn export_branch(
        &self,
        domain: DomainId,
        branch: BranchId,
        out: &mut [u8],
    ) -> Result<usize, StorageError> {
        let branch_index = self
            .state
            .branch_index(branch)
            .ok_or(StorageError::BranchNotFound)?;
        let branch_record = self.state.branches[branch_index];
        if branch_record.domain != domain {
            return Err(StorageError::DomainMismatch);
        }
        let domain_index = self
            .state
            .domain_index(domain)
            .ok_or(StorageError::DomainNotFound)?;
        let mut needed_ids = [[0u8; 32]; MAX_CHUNKS];
        let mut needed_count = 0usize;
        let mut object_index = 0usize;
        while object_index < branch_record.manifest.object_count {
            let object = branch_record.manifest.objects[object_index];
            let mut chunk = 0usize;
            while chunk < usize::from(object.chunk_count) {
                let chunk_id = object.chunks[chunk];
                let mut present = false;
                let mut seen = 0usize;
                while seen < needed_count {
                    if needed_ids[seen] == chunk_id {
                        present = true;
                        break;
                    }
                    seen += 1;
                }
                if !present {
                    if needed_count >= MAX_CHUNKS {
                        return Err(StorageError::ExportTooLarge);
                    }
                    needed_ids[needed_count] = chunk_id;
                    needed_count += 1;
                }
                chunk += 1;
            }
            object_index += 1;
        }
        let header_len = 28usize;
        if out.len() < header_len + 32 {
            return Err(StorageError::BufferTooSmall);
        }
        let payload_len = {
            let mut writer = Writer::new(out);
            writer.write_bytes(&EXPORT_MAGIC)?;
            writer.write_u32(EXPORT_SCHEMA_VERSION)?;
            writer.write_u16(domain)?;
            writer.write_u16(branch)?;
            writer.write_u64(self.state.domains[domain_index].nonce_counter)?;
            writer.write_u32(0)?;
            let payload_start = 28usize;
            write_manifest(&mut writer, &branch_record.manifest)?;
            writer.write_u16(needed_count as u16)?;
            let mut needed = 0usize;
            while needed < needed_count {
                let record_index = self
                    .state
                    .chunk_index(domain, &needed_ids[needed])
                    .ok_or(StorageError::CorruptChunk)?;
                write_chunk_record(&mut writer, &self.state.chunks[record_index])?;
                needed += 1;
            }
            writer.pos - payload_start
        };
        if payload_len > u32::MAX as usize {
            return Err(StorageError::ExportTooLarge);
        }
        let payload_len_bytes = (payload_len as u32).to_le_bytes();
        out[24..28].copy_from_slice(&payload_len_bytes);
        let checksum_start = 28 + payload_len;
        let total = checksum_start + 32;
        if total > out.len() {
            return Err(StorageError::BufferTooSmall);
        }
        if total > MAX_EXPORT_BYTES {
            return Err(StorageError::ExportTooLarge);
        }
        let checksum = Sha256::digest(&out[..checksum_start]);
        out[checksum_start..total].copy_from_slice(&checksum);
        Ok(total)
    }

    /// Restore an exported branch onto a clean formatted target device.
    pub fn restore_into_clean(
        device: S,
        master_key: &[u8; AEAD_KEY_BYTES],
        export: &[u8],
        new_branch: BranchId,
    ) -> Result<Self, StorageError> {
        if new_branch == 0 {
            return Err(StorageError::InvalidArgument);
        }
        if export.len() < 28 + 32 {
            return Err(StorageError::CorruptExport);
        }
        if export[..8] != EXPORT_MAGIC {
            return Err(StorageError::CorruptExport);
        }
        let schema = u32::from_le_bytes([export[8], export[9], export[10], export[11]]);
        if schema != EXPORT_SCHEMA_VERSION {
            return Err(StorageError::UnsupportedExportSchema);
        }
        let domain = u16::from_le_bytes([export[12], export[13]]);
        let _source_branch = u16::from_le_bytes([export[14], export[15]]);
        let nonce_counter = u64::from_le_bytes([
            export[16], export[17], export[18], export[19], export[20], export[21], export[22],
            export[23],
        ]);
        let payload_len =
            u32::from_le_bytes([export[24], export[25], export[26], export[27]]) as usize;
        let total = 28usize
            .checked_add(payload_len)
            .and_then(|value| value.checked_add(32))
            .ok_or(StorageError::CorruptExport)?;
        if total != export.len() {
            return Err(StorageError::CorruptExport);
        }
        let checksum_start = 28 + payload_len;
        let expected = Sha256::digest(&export[..checksum_start]);
        if expected != export[checksum_start..checksum_start + 32] {
            return Err(StorageError::CorruptExport);
        }
        let mut reader = Reader::new(&export[28..checksum_start]);
        let manifest = read_manifest(&mut reader).map_err(|_| StorageError::CorruptExport)?;
        if !manifest_is_valid(&manifest) {
            return Err(StorageError::CorruptExport);
        }
        let chunk_count = usize::from(reader.read_u16().map_err(|_| StorageError::CorruptExport)?);
        if chunk_count > MAX_CHUNKS {
            return Err(StorageError::CorruptExport);
        }
        let mut state = StoreState::empty();
        if domain == 0 {
            return Err(StorageError::CorruptExport);
        }
        state.domains[0] = DomainRecord {
            used: true,
            id: domain,
            nonce_counter: nonce_counter.max(1),
        };
        let domain_key = derive_domain_key(master_key, domain)?;
        let mut chunk_index = 0usize;
        while chunk_index < chunk_count {
            let record = read_chunk_record(&mut reader).map_err(|_| StorageError::CorruptExport)?;
            if !record.used
                || record.domain != domain
                || usize::from(record.length) > MAX_CHUNK_BYTES
            {
                return Err(StorageError::CorruptExport);
            }
            if state.chunk_index(domain, &record.chunk_id).is_some() {
                return Err(StorageError::CorruptExport);
            }
            let length = usize::from(record.length);
            let aad = chunk_aad(domain, &record.chunk_id);
            let mut plaintext = [0u8; MAX_CHUNK_BYTES];
            aead_open(
                &domain_key,
                &record.nonce,
                &aad,
                &record.ciphertext[..length],
                &record.tag,
                &mut plaintext[..length],
            )
            .map_err(|_| StorageError::DecryptionFailed)?;
            if Sha256::digest(&plaintext[..length]) != record.chunk_id {
                return Err(StorageError::CorruptExport);
            }
            zeroize(&mut plaintext);
            state.chunks[chunk_index] = record;
            chunk_index += 1;
        }
        if reader.remaining() != 0 {
            return Err(StorageError::CorruptExport);
        }
        state.branches[0] = BranchRecord {
            used: true,
            id: new_branch,
            domain,
            manifest,
        };
        let mut max_id = 0u64;
        let mut object_index = 0usize;
        while object_index < manifest.object_count {
            let object = manifest.objects[object_index];
            if object.id > max_id {
                max_id = object.id;
            }
            let mut referenced = 0usize;
            while referenced < usize::from(object.chunk_count) {
                let chunk_id = object.chunks[referenced];
                if state.chunk_index(domain, &chunk_id).is_none() {
                    return Err(StorageError::CorruptExport);
                }
                referenced += 1;
            }
            object_index += 1;
        }
        state.next_object_id = if max_id == ObjectId::MAX {
            return Err(StorageError::CounterExhausted);
        } else {
            max_id + 1
        };
        if !state_is_valid(&state) {
            return Err(StorageError::CorruptExport);
        }
        let mut block = BlockService::open(device).map_err(StorageError::Device)?;
        if block.root().manifest.entry_count != 0 {
            return Err(StorageError::TargetNotEmpty);
        }
        let mut buffer = [0u8; MAX_STATE_BYTES];
        let length = encode_state_into(&state, STATE_SCHEMA_VERSION, &mut buffer)?;
        let _ = block
            .publish_entry(STATE_ENTRY_ID, &buffer[..length])
            .map_err(StorageError::Device)?;
        let mut master = [0u8; AEAD_KEY_BYTES];
        master.copy_from_slice(master_key);
        Ok(Self {
            block,
            master_key: master,
            state,
        })
    }
}
