//! AuxOS virtual block service (`BLOCK`, Release 0).
//!
//! Provides a read-only boot volume view (`BootVolume`), a writable copy-on-write
//! scratch volume (`BlockService`), checksummed manifests (SHA-256 over manifest and
//! every entry), and recoverable A/B root publication with explicit corrupt-media
//! reporting. All state is fixed-capacity and `no_std`; the service never allocates.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_boot_handoff::sha256::Sha256;

/// Sector size in bytes.
pub const SECTOR_SIZE: usize = 512;
/// Root slot sectors: slot 0 and slot 1.
pub const ROOT_SECTORS: u32 = 2;
/// Manifest size in sectors (two sectors = 1024 bytes).
pub const MANIFEST_SECTORS: u32 = 2;
/// Manifest size in bytes.
pub const MANIFEST_BYTES: usize = MANIFEST_SECTORS as usize * SECTOR_SIZE;
/// Data sectors per bank (after the manifest).
pub const DATA_SECTORS: u32 = 30;
/// Sectors per bank (manifest + data).
pub const BANK_SECTORS: u32 = MANIFEST_SECTORS + DATA_SECTORS;
/// Total sectors required on a scratch or boot volume (two root slots + two banks).
pub const SCRATCH_SECTORS: u32 = ROOT_SECTORS + 2 * BANK_SECTORS;
/// Maximum entries in one manifest.
pub const MAX_ENTRIES: usize = 8;
/// Maximum payload bytes per entry snapshot.
pub const MAX_DATA_BYTES: usize = DATA_SECTORS as usize * SECTOR_SIZE;

const ROOT_MAGIC: [u8; 8] = *b"AUXRT001";
const MANIFEST_MAGIC: [u8; 8] = *b"AUXOSMAN";
const FORMAT_VERSION: u32 = 1;
const ROOT_HEADER_BYTES: usize = 480;
const ROOT_CHECKSUM_OFFSET: usize = 480;
const MANIFEST_ENTRY_OFFSET: usize = 32;
const MANIFEST_ENTRY_BYTES: usize = 48;

/// Block-layer failure modes; all corrupt-media paths return `CorruptMedia` explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    ReadOnly,
    OutOfRange,
    Io,
    Unformatted,
    CorruptMedia,
    NotFound,
    BufferTooSmall,
    TooManyEntries,
    NoSpace,
    SequenceOverflow,
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::ReadOnly => "read_only",
            Self::OutOfRange => "out_of_range",
            Self::Io => "io",
            Self::Unformatted => "unformatted",
            Self::CorruptMedia => "corrupt_media",
            Self::NotFound => "not_found",
            Self::BufferTooSmall => "buffer_too_small",
            Self::TooManyEntries => "too_many_entries",
            Self::NoSpace => "no_space",
            Self::SequenceOverflow => "sequence_overflow",
        };
        f.write_str(name)
    }
}

/// Block device contract. `flush` defines a power-loss durability boundary.
pub trait BlockDevice {
    fn sector_count(&self) -> u32;
    fn read_sector(&self, sector: u32, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError>;
    fn write_sector(&mut self, sector: u32, data: &[u8; SECTOR_SIZE]) -> Result<(), BlockError>;
    fn flush(&mut self) -> Result<(), BlockError>;
}

/// One checksummed snapshot entry inside a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestEntry {
    pub id: u64,
    pub offset_sectors: u32,
    pub length: u32,
    pub sha256: [u8; 32],
}

impl ManifestEntry {
    const fn empty() -> Self {
        Self {
            id: 0,
            offset_sectors: 0,
            length: 0,
            sha256: [0; 32],
        }
    }
}

/// Parsed checksummed snapshot manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    pub sequence: u64,
    pub entries: [ManifestEntry; MAX_ENTRIES],
    pub entry_count: usize,
}

impl Manifest {
    const fn empty(sequence: u64) -> Self {
        Self {
            sequence,
            entries: [ManifestEntry::empty(); MAX_ENTRIES],
            entry_count: 0,
        }
    }

    pub fn entry(&self, id: u64) -> Option<ManifestEntry> {
        let mut index = 0;
        while index < self.entry_count {
            if self.entries[index].id == id {
                return Some(self.entries[index]);
            }
            index += 1;
        }
        None
    }

    fn entry_index(&self, id: u64) -> Option<usize> {
        let mut index = 0;
        while index < self.entry_count {
            if self.entries[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

/// A validated root record currently pointing at one complete bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountedRoot {
    pub sequence: u64,
    pub bank: u8,
    pub manifest: Manifest,
}

/// Receipt returned only after both data/manifest and root flush boundaries succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReceipt {
    pub sequence: u64,
    pub bank: u8,
    pub bytes_written: u32,
    pub entry_count: usize,
}

/// Bank base sector (root slots precede the banks).
pub fn bank_base_sector(bank: u8) -> Result<u32, BlockError> {
    match bank {
        0 => Ok(ROOT_SECTORS),
        1 => Ok(ROOT_SECTORS + BANK_SECTORS),
        _ => Err(BlockError::CorruptMedia),
    }
}

/// Absolute sector for an entry's data within a bank.
pub fn entry_sector(bank: u8, offset_sectors: u32) -> Result<u32, BlockError> {
    let base = bank_base_sector(bank)?
        .checked_add(MANIFEST_SECTORS)
        .and_then(|value| value.checked_add(offset_sectors))
        .ok_or(BlockError::CorruptMedia)?;
    if base >= SCRATCH_SECTORS {
        return Err(BlockError::CorruptMedia);
    }
    Ok(base)
}

fn sectors_for_len(length: u32) -> u32 {
    length.div_ceil(SECTOR_SIZE as u32)
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
    ])
}

fn get_u64(buffer: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
        buffer[offset + 4],
        buffer[offset + 5],
        buffer[offset + 6],
        buffer[offset + 7],
    ])
}

fn serialize_root(
    sequence: u64,
    bank: u8,
    entry_count: u32,
    manifest_sha256: &[u8; 32],
) -> [u8; SECTOR_SIZE] {
    let mut sector = [0u8; SECTOR_SIZE];
    sector[0..8].copy_from_slice(&ROOT_MAGIC);
    put_u32(&mut sector, 8, FORMAT_VERSION);
    put_u32(&mut sector, 12, u32::from(bank));
    put_u64(&mut sector, 16, sequence);
    put_u32(&mut sector, 24, MANIFEST_SECTORS);
    put_u32(&mut sector, 28, entry_count);
    sector[32..64].copy_from_slice(manifest_sha256);
    let checksum = Sha256::digest(&sector[..ROOT_HEADER_BYTES]);
    sector[ROOT_CHECKSUM_OFFSET..SECTOR_SIZE].copy_from_slice(&checksum);
    sector
}

struct RootHeader {
    sequence: u64,
    bank: u8,
    entry_count: u32,
    manifest_sha256: [u8; 32],
}

fn parse_root_sector(sector: &[u8; SECTOR_SIZE], slot: u8) -> Result<RootHeader, BlockError> {
    if sector[0..8] != ROOT_MAGIC {
        return Err(BlockError::CorruptMedia);
    }
    let checksum = Sha256::digest(&sector[..ROOT_HEADER_BYTES]);
    if checksum != sector[ROOT_CHECKSUM_OFFSET..SECTOR_SIZE] {
        return Err(BlockError::CorruptMedia);
    }
    if get_u32(sector, 8) != FORMAT_VERSION {
        return Err(BlockError::CorruptMedia);
    }
    let bank_raw = get_u32(sector, 12);
    if bank_raw > 1 || bank_raw as u8 != slot {
        return Err(BlockError::CorruptMedia);
    }
    let sequence = get_u64(sector, 16);
    if sequence == 0 {
        return Err(BlockError::CorruptMedia);
    }
    if get_u32(sector, 24) != MANIFEST_SECTORS {
        return Err(BlockError::CorruptMedia);
    }
    let entry_count = get_u32(sector, 28);
    if entry_count as usize > MAX_ENTRIES {
        return Err(BlockError::CorruptMedia);
    }
    let mut reserved_nonzero = false;
    let mut index = 64usize;
    while index < ROOT_HEADER_BYTES {
        if sector[index] != 0 {
            reserved_nonzero = true;
            break;
        }
        index += 1;
    }
    if reserved_nonzero {
        return Err(BlockError::CorruptMedia);
    }
    let mut manifest_sha256 = [0u8; 32];
    manifest_sha256.copy_from_slice(&sector[32..64]);
    Ok(RootHeader {
        sequence,
        bank: bank_raw as u8,
        entry_count,
        manifest_sha256,
    })
}

fn serialize_manifest(manifest: &Manifest) -> [u8; MANIFEST_BYTES] {
    let mut bytes = [0u8; MANIFEST_BYTES];
    bytes[0..8].copy_from_slice(&MANIFEST_MAGIC);
    put_u32(&mut bytes, 8, FORMAT_VERSION);
    put_u32(&mut bytes, 12, manifest.entry_count as u32);
    put_u64(&mut bytes, 16, manifest.sequence);
    let mut total_sectors = 0u32;
    let mut index = 0usize;
    while index < manifest.entry_count {
        let entry = manifest.entries[index];
        total_sectors = total_sectors.saturating_add(sectors_for_len(entry.length));
        let base = MANIFEST_ENTRY_OFFSET + index * MANIFEST_ENTRY_BYTES;
        put_u64(&mut bytes, base, entry.id);
        put_u32(&mut bytes, base + 8, entry.offset_sectors);
        put_u32(&mut bytes, base + 12, entry.length);
        bytes[base + 16..base + 48].copy_from_slice(&entry.sha256);
        index += 1;
    }
    put_u32(&mut bytes, 24, total_sectors);
    bytes
}

fn parse_manifest(
    bytes: &[u8; MANIFEST_BYTES],
    expected_sequence: u64,
    expected_count: u32,
) -> Result<Manifest, BlockError> {
    if bytes[0..8] != MANIFEST_MAGIC || get_u32(bytes, 8) != FORMAT_VERSION {
        return Err(BlockError::CorruptMedia);
    }
    let entry_count = get_u32(bytes, 12);
    if entry_count != expected_count || entry_count as usize > MAX_ENTRIES {
        return Err(BlockError::CorruptMedia);
    }
    if get_u64(bytes, 16) != expected_sequence || get_u32(bytes, 28) != 0 {
        return Err(BlockError::CorruptMedia);
    }
    if get_u32(bytes, 24) > DATA_SECTORS {
        return Err(BlockError::CorruptMedia);
    }
    let mut manifest = Manifest::empty(expected_sequence);
    manifest.entry_count = entry_count as usize;
    let mut index = 0usize;
    while index < manifest.entry_count {
        let base = MANIFEST_ENTRY_OFFSET + index * MANIFEST_ENTRY_BYTES;
        let id = get_u64(bytes, base);
        let offset_sectors = get_u32(bytes, base + 8);
        let length = get_u32(bytes, base + 12);
        if length as usize > MAX_DATA_BYTES {
            return Err(BlockError::CorruptMedia);
        }
        let end = offset_sectors
            .checked_add(sectors_for_len(length))
            .ok_or(BlockError::CorruptMedia)?;
        if end > DATA_SECTORS {
            return Err(BlockError::CorruptMedia);
        }
        let mut duplicate = false;
        let mut previous = 0usize;
        while previous < index {
            if manifest.entries[previous].id == id {
                duplicate = true;
                break;
            }
            previous += 1;
        }
        if duplicate {
            return Err(BlockError::CorruptMedia);
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[base + 16..base + 48]);
        manifest.entries[index] = ManifestEntry {
            id,
            offset_sectors,
            length,
            sha256,
        };
        index += 1;
    }
    Ok(manifest)
}

fn read_manifest_bytes<S: BlockDevice>(
    device: &S,
    bank: u8,
) -> Result<[u8; MANIFEST_BYTES], BlockError> {
    let base = bank_base_sector(bank)?;
    let mut bytes = [0u8; MANIFEST_BYTES];
    let mut sector = [0u8; SECTOR_SIZE];
    let mut index = 0u32;
    while index < MANIFEST_SECTORS {
        device.read_sector(base + index, &mut sector)?;
        let start = index as usize * SECTOR_SIZE;
        bytes[start..start + SECTOR_SIZE].copy_from_slice(&sector);
        index += 1;
    }
    Ok(bytes)
}

fn write_manifest_bytes<S: BlockDevice>(
    device: &mut S,
    bank: u8,
    bytes: &[u8; MANIFEST_BYTES],
) -> Result<(), BlockError> {
    let base = bank_base_sector(bank)?;
    let mut sector = [0u8; SECTOR_SIZE];
    let mut index = 0u32;
    while index < MANIFEST_SECTORS {
        let start = index as usize * SECTOR_SIZE;
        sector.copy_from_slice(&bytes[start..start + SECTOR_SIZE]);
        device.write_sector(base + index, &sector)?;
        index += 1;
    }
    Ok(())
}

fn validate_entry_data<S: BlockDevice>(
    device: &S,
    bank: u8,
    entry: &ManifestEntry,
) -> Result<(), BlockError> {
    let sectors = sectors_for_len(entry.length);
    if sectors == 0 {
        return if entry.sha256 == Sha256::digest(&[]) {
            Ok(())
        } else {
            Err(BlockError::CorruptMedia)
        };
    }
    let base = entry_sector(bank, entry.offset_sectors)?;
    let mut hasher = Sha256::new();
    let mut remaining = entry.length as usize;
    let mut index = 0u32;
    let mut sector = [0u8; SECTOR_SIZE];
    while index < sectors {
        device.read_sector(base + index, &mut sector)?;
        let take = remaining.min(SECTOR_SIZE);
        hasher.update(&sector[..take]);
        remaining -= take;
        index += 1;
    }
    if hasher.finalize() != entry.sha256 {
        return Err(BlockError::CorruptMedia);
    }
    Ok(())
}

fn parse_candidate<S: BlockDevice>(
    device: &S,
    slot: u8,
    root_sector: &[u8; SECTOR_SIZE],
) -> Result<MountedRoot, BlockError> {
    let header = parse_root_sector(root_sector, slot)?;
    let manifest_bytes = read_manifest_bytes(device, header.bank)?;
    if Sha256::digest(&manifest_bytes) != header.manifest_sha256 {
        return Err(BlockError::CorruptMedia);
    }
    let manifest = parse_manifest(&manifest_bytes, header.sequence, header.entry_count)?;
    let mut index = 0usize;
    while index < manifest.entry_count {
        validate_entry_data(device, header.bank, &manifest.entries[index])?;
        index += 1;
    }
    Ok(MountedRoot {
        sequence: header.sequence,
        bank: header.bank,
        manifest,
    })
}

/// Mount the highest-sequence complete valid root from root slots A/B.
pub fn mount_root<S: BlockDevice>(device: &S) -> Result<MountedRoot, BlockError> {
    if device.sector_count() < SCRATCH_SECTORS {
        return Err(BlockError::OutOfRange);
    }
    let mut best: Option<MountedRoot> = None;
    let mut any_magic = false;
    let mut slot = 0u8;
    while slot < 2 {
        let mut root_sector = [0u8; SECTOR_SIZE];
        device.read_sector(u32::from(slot), &mut root_sector)?;
        if root_sector[0..8] == ROOT_MAGIC {
            any_magic = true;
            if let Ok(candidate) = parse_candidate(device, slot, &root_sector) {
                let replace = match best {
                    None => true,
                    Some(current) => candidate.sequence > current.sequence,
                };
                if replace {
                    best = Some(candidate);
                }
            }
        }
        slot += 1;
    }
    match best {
        Some(root) => Ok(root),
        None if any_magic => Err(BlockError::CorruptMedia),
        None => Err(BlockError::Unformatted),
    }
}

fn read_entry_data<S: BlockDevice>(
    device: &S,
    root: &MountedRoot,
    entry: &ManifestEntry,
    out: &mut [u8],
) -> Result<usize, BlockError> {
    if out.len() < entry.length as usize {
        return Err(BlockError::BufferTooSmall);
    }
    let sectors = sectors_for_len(entry.length);
    if sectors == 0 {
        if entry.sha256 != Sha256::digest(&[]) {
            return Err(BlockError::CorruptMedia);
        }
        return Ok(0);
    }
    let base = entry_sector(root.bank, entry.offset_sectors)?;
    let mut hasher = Sha256::new();
    let mut remaining = entry.length as usize;
    let mut written = 0usize;
    let mut index = 0u32;
    let mut sector = [0u8; SECTOR_SIZE];
    while index < sectors {
        device.read_sector(base + index, &mut sector)?;
        let take = remaining.min(SECTOR_SIZE);
        hasher.update(&sector[..take]);
        out[written..written + take].copy_from_slice(&sector[..take]);
        written += take;
        remaining -= take;
        index += 1;
    }
    if hasher.finalize() != entry.sha256 {
        return Err(BlockError::CorruptMedia);
    }
    Ok(entry.length as usize)
}

fn copy_verified_entry<S: BlockDevice>(
    device: &mut S,
    old_bank: u8,
    old_entry: &ManifestEntry,
    new_bank: u8,
    new_offset_sectors: u32,
) -> Result<(), BlockError> {
    let sectors = sectors_for_len(old_entry.length);
    if sectors == 0 {
        return if old_entry.sha256 == Sha256::digest(&[]) {
            Ok(())
        } else {
            Err(BlockError::CorruptMedia)
        };
    }
    let old_base = entry_sector(old_bank, old_entry.offset_sectors)?;
    let new_base = entry_sector(new_bank, new_offset_sectors)?;
    let mut hasher = Sha256::new();
    let mut remaining = old_entry.length as usize;
    let mut index = 0u32;
    let mut sector = [0u8; SECTOR_SIZE];
    while index < sectors {
        device.read_sector(old_base + index, &mut sector)?;
        let take = remaining.min(SECTOR_SIZE);
        hasher.update(&sector[..take]);
        device.write_sector(new_base + index, &sector)?;
        remaining -= take;
        index += 1;
    }
    if hasher.finalize() != old_entry.sha256 {
        return Err(BlockError::CorruptMedia);
    }
    Ok(())
}

fn write_new_entry_data<S: BlockDevice>(
    device: &mut S,
    bank: u8,
    offset_sectors: u32,
    data: &[u8],
) -> Result<[u8; 32], BlockError> {
    let sectors = sectors_for_len(data.len() as u32);
    if sectors > 0 {
        let base = entry_sector(bank, offset_sectors)?;
        let mut index = 0u32;
        let mut position = 0usize;
        while index < sectors {
            let mut sector = [0u8; SECTOR_SIZE];
            if position < data.len() {
                let take = (data.len() - position).min(SECTOR_SIZE);
                sector[..take].copy_from_slice(&data[position..position + take]);
                position += take;
            }
            device.write_sector(base + index, &sector)?;
            index += 1;
        }
    }
    Ok(Sha256::digest(data))
}

/// Format a scratch/boot device with an empty sequence-1 root in bank 1.
pub fn format_scratch<S: BlockDevice>(device: &mut S) -> Result<MountedRoot, BlockError> {
    if device.sector_count() < SCRATCH_SECTORS {
        return Err(BlockError::OutOfRange);
    }
    let manifest = Manifest::empty(1);
    let manifest_bytes = serialize_manifest(&manifest);
    let manifest_sha256 = Sha256::digest(&manifest_bytes);
    let bank = 1u8;
    let zero_sector = [0u8; SECTOR_SIZE];
    device.write_sector(0, &zero_sector)?;
    write_manifest_bytes(device, bank, &manifest_bytes)?;
    let root_sector = serialize_root(manifest.sequence, bank, 0, &manifest_sha256);
    device.write_sector(u32::from(bank), &root_sector)?;
    device.flush()?;
    Ok(MountedRoot {
        sequence: manifest.sequence,
        bank,
        manifest,
    })
}

/// Writable scratch block service with copy-on-write root publication.
pub struct BlockService<S: BlockDevice> {
    device: S,
    root: MountedRoot,
}

impl<S: BlockDevice> fmt::Debug for BlockService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockService")
            .field("root", &self.root)
            .finish()
    }
}

impl<S: BlockDevice> BlockService<S> {
    /// Mount the scratch device and return a service bound to its latest valid root.
    pub fn open(device: S) -> Result<Self, BlockError> {
        let root = mount_root(&device)?;
        Ok(Self { device, root })
    }

    pub fn root(&self) -> &MountedRoot {
        &self.root
    }

    pub fn device(&self) -> &S {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut S {
        &mut self.device
    }

    pub fn into_device(self) -> S {
        self.device
    }

    /// Read a checksummed entry from the mounted root.
    pub fn read_entry(&self, id: u64, out: &mut [u8]) -> Result<usize, BlockError> {
        let entry = self.root.manifest.entry(id).ok_or(BlockError::NotFound)?;
        read_entry_data(&self.device, &self.root, &entry, out)
    }

    /// Validate all entry payload checksums of the mounted root.
    pub fn verify_media(&self) -> Result<(), BlockError> {
        let mut index = 0usize;
        while index < self.root.manifest.entry_count {
            validate_entry_data(
                &self.device,
                self.root.bank,
                &self.root.manifest.entries[index],
            )?;
            index += 1;
        }
        Ok(())
    }

    /// Publish a new snapshot containing all prior entries plus `id = data`.
    ///
    /// Writes the inactive bank, flushes at boundary 1, writes the inactive root
    /// slot, and flushes at boundary 2 before returning a receipt. The active bank
    /// and root slot remain untouched until boundary 2 completes.
    pub fn publish_entry(&mut self, id: u64, data: &[u8]) -> Result<WriteReceipt, BlockError> {
        if data.len() > MAX_DATA_BYTES {
            return Err(BlockError::NoSpace);
        }
        let old_root = self.root;
        let existing_index = old_root.manifest.entry_index(id);
        let new_count = old_root.manifest.entry_count + usize::from(existing_index.is_none());
        if new_count > MAX_ENTRIES {
            return Err(BlockError::TooManyEntries);
        }
        let mut total_sectors = 0u32;
        let mut index = 0usize;
        while index < old_root.manifest.entry_count {
            let entry = old_root.manifest.entries[index];
            if Some(index) == existing_index {
                total_sectors = total_sectors.saturating_add(sectors_for_len(data.len() as u32));
            } else {
                total_sectors = total_sectors.saturating_add(sectors_for_len(entry.length));
            }
            index += 1;
        }
        if existing_index.is_none() {
            total_sectors = total_sectors.saturating_add(sectors_for_len(data.len() as u32));
        }
        if total_sectors > DATA_SECTORS {
            return Err(BlockError::NoSpace);
        }
        let new_sequence = old_root
            .sequence
            .checked_add(1)
            .ok_or(BlockError::SequenceOverflow)?;
        let new_bank = 1 - old_root.bank;
        if old_root.bank > 1 {
            return Err(BlockError::CorruptMedia);
        }

        let mut new_manifest = Manifest::empty(new_sequence);
        new_manifest.entry_count = new_count;
        let mut offset_sectors = 0u32;
        let mut write_index = 0usize;
        let mut old_index = 0usize;
        while old_index < old_root.manifest.entry_count {
            let old_entry = old_root.manifest.entries[old_index];
            if Some(old_index) == existing_index {
                let sha256 =
                    write_new_entry_data(&mut self.device, new_bank, offset_sectors, data)?;
                new_manifest.entries[write_index] = ManifestEntry {
                    id,
                    offset_sectors,
                    length: data.len() as u32,
                    sha256,
                };
                offset_sectors += sectors_for_len(data.len() as u32);
                write_index += 1;
            } else {
                copy_verified_entry(
                    &mut self.device,
                    old_root.bank,
                    &old_entry,
                    new_bank,
                    offset_sectors,
                )?;
                new_manifest.entries[write_index] = ManifestEntry {
                    offset_sectors,
                    ..old_entry
                };
                offset_sectors += sectors_for_len(old_entry.length);
                write_index += 1;
            }
            old_index += 1;
        }
        if existing_index.is_none() {
            let sha256 = write_new_entry_data(&mut self.device, new_bank, offset_sectors, data)?;
            new_manifest.entries[write_index] = ManifestEntry {
                id,
                offset_sectors,
                length: data.len() as u32,
                sha256,
            };
        }

        let manifest_bytes = serialize_manifest(&new_manifest);
        let manifest_sha256 = Sha256::digest(&manifest_bytes);
        write_manifest_bytes(&mut self.device, new_bank, &manifest_bytes)?;
        self.device.flush()?;
        let root_sector =
            serialize_root(new_sequence, new_bank, new_count as u32, &manifest_sha256);
        self.device
            .write_sector(u32::from(new_bank), &root_sector)?;
        self.device.flush()?;
        self.root = MountedRoot {
            sequence: new_sequence,
            bank: new_bank,
            manifest: new_manifest,
        };
        Ok(WriteReceipt {
            sequence: new_sequence,
            bank: new_bank,
            bytes_written: data.len() as u32,
            entry_count: new_count,
        })
    }
}

/// Read-only boot volume view: same checksummed format, writes rejected as `ReadOnly`.
pub struct BootVolume<D: BlockDevice> {
    device: D,
    root: MountedRoot,
}

impl<D: BlockDevice> fmt::Debug for BootVolume<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootVolume")
            .field("root", &self.root)
            .finish()
    }
}

impl<D: BlockDevice> BootVolume<D> {
    pub fn open(device: D) -> Result<Self, BlockError> {
        let root = mount_root(&device)?;
        Ok(Self { device, root })
    }

    pub fn root(&self) -> &MountedRoot {
        &self.root
    }

    pub fn read_entry(&self, id: u64, out: &mut [u8]) -> Result<usize, BlockError> {
        let entry = self.root.manifest.entry(id).ok_or(BlockError::NotFound)?;
        read_entry_data(&self.device, &self.root, &entry, out)
    }

    pub fn verify_media(&self) -> Result<(), BlockError> {
        let mut index = 0usize;
        while index < self.root.manifest.entry_count {
            validate_entry_data(
                &self.device,
                self.root.bank,
                &self.root.manifest.entries[index],
            )?;
            index += 1;
        }
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for BootVolume<D> {
    fn sector_count(&self) -> u32 {
        self.device.sector_count()
    }

    fn read_sector(&self, sector: u32, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        self.device.read_sector(sector, out)
    }

    fn write_sector(&mut self, _sector: u32, _data: &[u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        Err(BlockError::ReadOnly)
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}
