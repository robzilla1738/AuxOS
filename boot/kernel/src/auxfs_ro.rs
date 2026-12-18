//! Read-only AuxFS v2 parser for loading unprivileged app ELFs from the VM data partition.
//!
//! Matches `runtime/auxos/src/auxfs.rs` and `build/auxfs.py`: primary/backup
//! superblocks, clean-journal replay selection with generation matching, full metadata
//! validation (CRC-32, file/extent consistency, allocation bitmap agreement), and
//! 512-sector extents. Read-only: nothing is allocated and no metadata is mutated.

use crate::block;
use crate::port_user::ElfSource;

/// Absolute LBA of the AuxFS v2 partition (64 MiB into the raw image).
const DATA_LBA: u64 = 131_072;
const SECTOR_SIZE: usize = 512;

const SUPER_MAGIC: [u8; 8] = *b"AUXFS2\0\0";
const SUPER_VERSION: u32 = 2;
const METADATA_MAGIC: [u8; 8] = *b"AUXMDAT2";
const JOURNAL_MAGIC: [u8; 8] = *b"AUXJRNL2";
const VERSION: u32 = 2;

const DATA_START_SECTOR: u32 = 512;
const METADATA_START_SECTOR: u32 = 34;
const JOURNAL_START_SECTOR: u32 = 2;
const EXTENT_SECTORS: u32 = 512;
const EXTENT_BYTES: usize = (EXTENT_SECTORS as usize) * SECTOR_SIZE;
const MAX_FILES: u32 = 64;
const METADATA_SECTORS: u32 = 18;
const METADATA_DIR_SECTORS: u32 = 16;
const METADATA_BITMAP_OFFSET: u32 = 17;
const JOURNAL_SECTORS: u32 = 32;
const JOURNAL_PAYLOAD_SECTORS: u32 = 18;
const MAX_FILE_BYTES: u32 = 8 * 1024 * 1024;
const MIN_VOLUME_SECTORS: u32 = 1_024;
const MAX_VOLUME_SECTORS: u32 = 65_536;
const MAX_EXTENT_COUNT: u32 = 4_096;
const MAX_FILE_EXTENTS: usize = 32;
const BITMAP_BYTES: usize = 512;

const ENTRY_SIZE: usize = 128;
const NAME_FIELD_SIZE: usize = 32;
const ENTRY_KIND_FILE: u32 = 1;
const ENTRY_EXTENTS_OFFSET: usize = 60;
const ENTRY_CRC_OFFSET: usize = 124;

const SUPER_CRC_OFFSET: usize = 56;
const META_PAYLOAD_CRC_OFFSET: usize = 32;
const META_HEADER_CRC_OFFSET: usize = 36;
const JOURNAL_PAYLOAD_CRC_OFFSET: usize = 32;
const JOURNAL_HEADER_CRC_OFFSET: usize = 40;

const MAX_NAME_LEN: usize = 31;

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn crc32(data: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, data)
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
    ]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
        *bytes.get(4)?,
        *bytes.get(5)?,
        *bytes.get(6)?,
        *bytes.get(7)?,
    ]))
}

fn parse_superblock(buf: &[u8; SECTOR_SIZE]) -> Result<u32, &'static str> {
    if buf.get(..8) != Some(&SUPER_MAGIC[..]) {
        return Err("bad_superblock");
    }
    if read_u32(buf, 8) != Some(SUPER_VERSION)
        || read_u32(buf, 12) != Some(SECTOR_SIZE as u32)
        || read_u32(buf, 20) != Some(DATA_START_SECTOR)
        || read_u32(buf, 24) != Some(METADATA_START_SECTOR)
        || read_u32(buf, 28) != Some(JOURNAL_START_SECTOR)
        || read_u32(buf, 32) != Some(EXTENT_SECTORS)
        || read_u32(buf, 36) != Some(MAX_FILES)
        || read_u32(buf, 40) != Some(METADATA_SECTORS)
        || read_u32(buf, 44) != Some(JOURNAL_SECTORS)
        || read_u32(buf, 52) != Some(MAX_FILE_BYTES)
    {
        return Err("bad_superblock");
    }
    if buf
        .get(60..)
        .is_none_or(|reserved| reserved.iter().any(|&b| b != 0))
    {
        return Err("bad_superblock");
    }
    let stored_crc = read_u32(buf, SUPER_CRC_OFFSET).ok_or("bad_superblock")?;
    let Some(header) = buf.get(..SUPER_CRC_OFFSET) else {
        return Err("bad_superblock");
    };
    if crc32(header) != stored_crc {
        return Err("bad_superblock");
    }
    let total_sectors = read_u32(buf, 16).ok_or("bad_superblock")?;
    let extent_count = read_u32(buf, 48).ok_or("bad_superblock")?;
    if extent_count == 0
        || extent_count > MAX_EXTENT_COUNT
        || !(MIN_VOLUME_SECTORS..=MAX_VOLUME_SECTORS).contains(&total_sectors)
    {
        return Err("bad_superblock");
    }
    let expected_total = DATA_START_SECTOR
        .checked_add(
            extent_count
                .checked_mul(EXTENT_SECTORS)
                .ok_or("bad_superblock")?,
        )
        .ok_or("bad_superblock")?;
    if total_sectors != expected_total {
        return Err("bad_superblock");
    }
    Ok(extent_count)
}

/// Partition-relative sector reader with absolute-range validation.
fn read_partition_sector(relative: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), &'static str> {
    let available = block::sector_count();
    if available <= DATA_LBA {
        return Err("no_disk");
    }
    let lba = DATA_LBA.checked_add(relative).ok_or("io_error")?;
    if lba >= available {
        return Err("io_error");
    }
    block::read_sector(lba, buf).map_err(|_| "io_error")
}

#[derive(Debug, Clone, Copy)]
struct Volume {
    extent_count: u32,
    metadata_sector: u32,
}

/// Accept the primary superblock or the backup when the primary is torn.
fn open_volume() -> Result<Volume, &'static str> {
    let available = block::sector_count();
    if available <= DATA_LBA {
        return Err("no_disk");
    }
    let mut primary = [0u8; SECTOR_SIZE];
    let mut backup = [0u8; SECTOR_SIZE];
    let primary_ok = read_partition_sector(0, &mut primary).is_ok();
    let backup_ok = read_partition_sector(1, &mut backup).is_ok();
    let primary_extents = if primary_ok {
        parse_superblock(&primary).ok()
    } else {
        None
    };
    let backup_extents = if backup_ok {
        parse_superblock(&backup).ok()
    } else {
        None
    };
    let (chosen, extent_count) = match (primary_extents, backup_extents) {
        (Some(a), Some(b)) => {
            if primary.get(8..56) != backup.get(8..56) || a != b {
                return Err("bad_superblock");
            }
            (&primary, a)
        }
        (Some(a), None) => (&primary, a),
        (None, Some(b)) => (&backup, b),
        (None, None) => return Err("bad_superblock"),
    };
    let total_sectors = read_u32(chosen, 16).ok_or("bad_superblock")?;
    if DATA_LBA + u64::from(total_sectors) > available {
        return Err("bad_superblock");
    }
    let _ = total_sectors;
    Ok(Volume {
        extent_count,
        metadata_sector: METADATA_START_SECTOR,
    })
}

fn validate_metadata_header(
    volume: &Volume,
    header: &[u8; SECTOR_SIZE],
) -> Result<u32, &'static str> {
    if header.get(..8) != Some(&METADATA_MAGIC[..])
        || read_u32(header, 8) != Some(VERSION)
        || read_u32(header, 12) != Some(MAX_FILES)
        || read_u32(header, 28) != Some(volume.extent_count)
    {
        return Err("bad_metadata");
    }
    let file_count = read_u32(header, 24).ok_or("bad_metadata")?;
    if file_count > MAX_FILES {
        return Err("bad_metadata");
    }
    if header
        .get(META_HEADER_CRC_OFFSET + 4..)
        .is_none_or(|reserved| reserved.iter().any(|&b| b != 0))
    {
        return Err("bad_metadata");
    }
    let stored = read_u32(header, META_HEADER_CRC_OFFSET).ok_or("bad_metadata")?;
    let Some(body) = header.get(..META_HEADER_CRC_OFFSET) else {
        return Err("bad_metadata");
    };
    if crc32(body) != stored {
        return Err("bad_metadata");
    }
    let stored_payload = read_u32(header, META_PAYLOAD_CRC_OFFSET).ok_or("bad_metadata")?;
    let mut crc = 0xFFFF_FFFFu32;
    let mut sector = [0u8; SECTOR_SIZE];
    for offset in 1..METADATA_SECTORS {
        read_partition_sector(u64::from(volume.metadata_sector + offset), &mut sector)?;
        crc = crc32_update(crc, &sector);
    }
    if !crc != stored_payload {
        return Err("bad_metadata");
    }
    Ok(file_count)
}

/// Select journal-replayed metadata when a clean generation-matched commit exists,
/// else home metadata.
fn effective_metadata_sector(volume: &mut Volume) -> Result<(), &'static str> {
    let mut journal = [0u8; SECTOR_SIZE];
    if read_partition_sector(u64::from(JOURNAL_START_SECTOR), &mut journal).is_ok()
        && journal.get(..8) == Some(&JOURNAL_MAGIC[..])
        && read_u32(&journal, 8) == Some(VERSION)
        && read_u32(&journal, 12) == Some(1)
        && read_u32(&journal, 16) == Some(JOURNAL_PAYLOAD_SECTORS)
    {
        let header_crc = read_u32(&journal, JOURNAL_HEADER_CRC_OFFSET);
        let payload_crc = read_u32(&journal, JOURNAL_PAYLOAD_CRC_OFFSET);
        let journal_generation = read_u64(&journal, 24);
        let header_ok = header_crc
            .zip(journal.get(..JOURNAL_HEADER_CRC_OFFSET))
            .is_some_and(|(stored, body)| crc32(body) == stored);
        if header_ok {
            let mut crc = 0xFFFF_FFFFu32;
            let mut sector = [0u8; SECTOR_SIZE];
            let mut valid = true;
            for offset in 0..JOURNAL_PAYLOAD_SECTORS {
                let relative = u64::from(JOURNAL_START_SECTOR + 1 + offset);
                if read_partition_sector(relative, &mut sector).is_err() {
                    valid = false;
                    break;
                }
                crc = crc32_update(crc, &sector);
            }
            if valid && payload_crc.is_some_and(|stored| !crc == stored) {
                let mut header = [0u8; SECTOR_SIZE];
                read_partition_sector(u64::from(JOURNAL_START_SECTOR + 1), &mut header)?;
                let candidate = Volume {
                    metadata_sector: JOURNAL_START_SECTOR + 1,
                    ..*volume
                };
                let metadata_generation = read_u64(&header, 16);
                if journal_generation.is_some()
                    && journal_generation == metadata_generation
                    && validate_metadata_header(&candidate, &header).is_ok()
                {
                    *volume = candidate;
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn valid_name_field(field: &[u8]) -> bool {
    let Some(first_zero) = field.iter().position(|&b| b == 0) else {
        return false;
    };
    if first_zero == 0 || first_zero > MAX_NAME_LEN {
        return false;
    }
    if field[first_zero..].iter().any(|&b| b != 0) {
        return false;
    }
    field[..first_zero]
        .iter()
        .all(|&byte| (0x20..=0x7E).contains(&byte))
}

fn bitmap_get(bitmap: &[u8; BITMAP_BYTES], index: u32) -> bool {
    let byte_index = (index / 8) as usize;
    let bit = 1u8 << (index % 8);
    bitmap.get(byte_index).is_some_and(|byte| byte & bit != 0)
}

fn bitmap_set(bitmap: &mut [u8; BITMAP_BYTES], index: u32) {
    let byte_index = (index / 8) as usize;
    let bit = 1u8 << (index % 8);
    if let Some(byte) = bitmap.get_mut(byte_index) {
        *byte |= bit;
    }
}

fn validate_metadata(volume: &Volume, file_count: u32) -> Result<(), &'static str> {
    let mut bitmap = [0u8; BITMAP_BYTES];
    read_partition_sector(
        u64::from(volume.metadata_sector + METADATA_BITMAP_OFFSET),
        &mut bitmap,
    )?;
    for index in volume.extent_count..(BITMAP_BYTES as u32 * 8) {
        if bitmap_get(&bitmap, index) {
            return Err("bad_metadata");
        }
    }
    let mut used = [0u8; BITMAP_BYTES];
    let mut seen_files = 0u32;
    let mut sector = [0u8; SECTOR_SIZE];
    for dir_index in 0..METADATA_DIR_SECTORS {
        read_partition_sector(
            u64::from(volume.metadata_sector + 1 + dir_index),
            &mut sector,
        )?;
        for slot in 0..(SECTOR_SIZE / ENTRY_SIZE) {
            let offset = slot * ENTRY_SIZE;
            let Some(entry) = sector.get(offset..offset + ENTRY_SIZE) else {
                return Err("bad_metadata");
            };
            if entry.iter().all(|&b| b == 0) {
                continue;
            }
            seen_files = seen_files.saturating_add(1);
            if seen_files > MAX_FILES || !entry_crc_ok(entry) {
                return Err("bad_metadata");
            }
            if read_u32(entry, 32) != Some(ENTRY_KIND_FILE)
                || read_u16(entry, 42) != Some(0)
                || !valid_name_field(&entry[..NAME_FIELD_SIZE])
                || entry[52..60].iter().any(|&b| b != 0)
            {
                return Err("bad_metadata");
            }
            let size = read_u32(entry, 36).ok_or("bad_metadata")? as usize;
            if size > MAX_FILE_BYTES as usize {
                return Err("bad_metadata");
            }
            let extent_len = usize::from(read_u16(entry, 40).ok_or("bad_metadata")?);
            if extent_len > MAX_FILE_EXTENTS {
                return Err("bad_metadata");
            }
            let expected = if size == 0 {
                0
            } else {
                size.div_ceil(EXTENT_BYTES)
            };
            if extent_len != expected {
                return Err("bad_metadata");
            }
            for (index, _slot) in (0..MAX_FILE_EXTENTS).enumerate() {
                let extent_offset = ENTRY_EXTENTS_OFFSET + index * 2;
                let extent = u32::from(read_u16(entry, extent_offset).ok_or("bad_metadata")?);
                if index < extent_len {
                    if extent >= volume.extent_count || bitmap_get(&used, extent) {
                        return Err("bad_metadata");
                    }
                    bitmap_set(&mut used, extent);
                } else if extent != 0 {
                    return Err("bad_metadata");
                }
            }
        }
    }
    if seen_files != file_count || used != bitmap {
        return Err("bad_metadata");
    }
    Ok(())
}

/// One validated read-only AuxFS file with its extent list.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuxFile {
    size: usize,
    extents: [u16; MAX_FILE_EXTENTS],
    extent_count: usize,
}

impl AuxFile {
    /// File length in bytes.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    fn read_chunk(&self, offset: usize, out: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(out.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        let mut written = 0usize;
        let mut position = offset;
        let mut sector = [0u8; SECTOR_SIZE];
        while written < out.len() {
            let extent_index = position / EXTENT_BYTES;
            let in_extent = position % EXTENT_BYTES;
            let sector_index = in_extent / SECTOR_SIZE;
            let in_sector = in_extent % SECTOR_SIZE;
            if extent_index >= self.extent_count {
                return false;
            }
            let Some(&extent) = self.extents.get(extent_index) else {
                return false;
            };
            let relative = u64::from(DATA_START_SECTOR)
                + u64::from(extent) * u64::from(EXTENT_SECTORS)
                + sector_index as u64;
            if read_partition_sector(relative, &mut sector).is_err() {
                return false;
            }
            let available = SECTOR_SIZE - in_sector;
            let take = available.min(out.len() - written);
            let Some(dst) = out.get_mut(written..written + take) else {
                return false;
            };
            let Some(src) = sector.get(in_sector..in_sector + take) else {
                return false;
            };
            dst.copy_from_slice(src);
            written += take;
            position = position.saturating_add(take);
        }
        true
    }
}

impl ElfSource for AuxFile {
    fn size(&self) -> usize {
        self.size
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) -> bool {
        self.read_chunk(offset, out)
    }
}

fn name_bytes(name: &str) -> Result<[u8; NAME_FIELD_SIZE], &'static str> {
    let raw = name.as_bytes();
    if raw.is_empty() || raw.len() > MAX_NAME_LEN {
        return Err("bad_name");
    }
    let mut padded = [0u8; NAME_FIELD_SIZE];
    for (index, &byte) in raw.iter().enumerate() {
        if !(0x20..=0x7E).contains(&byte) {
            return Err("bad_name");
        }
        let Some(slot) = padded.get_mut(index) else {
            return Err("bad_name");
        };
        *slot = byte;
    }
    Ok(padded)
}

fn entry_crc_ok(entry: &[u8]) -> bool {
    let Some(stored) = read_u32(entry, ENTRY_CRC_OFFSET) else {
        return false;
    };
    entry
        .get(..ENTRY_CRC_OFFSET)
        .is_some_and(|body| crc32(body) == stored)
}

/// Find and validate a file in the AuxFS v2 partition without mutating the volume.
pub(crate) fn find_file(name: &str) -> Result<AuxFile, &'static str> {
    let target = name_bytes(name)?;
    let mut volume = open_volume()?;
    effective_metadata_sector(&mut volume)?;
    let mut header = [0u8; SECTOR_SIZE];
    read_partition_sector(u64::from(volume.metadata_sector), &mut header)?;
    let file_count = validate_metadata_header(&volume, &header)?;
    validate_metadata(&volume, file_count)?;

    let mut sector = [0u8; SECTOR_SIZE];
    for entry_index in 0..MAX_FILES as usize {
        let dir_sector = volume.metadata_sector + 1 + (entry_index / 4) as u32;
        read_partition_sector(u64::from(dir_sector), &mut sector)?;
        let offset = (entry_index % 4) * ENTRY_SIZE;
        let Some(entry) = sector.get(offset..offset + ENTRY_SIZE) else {
            return Err("bad_metadata");
        };
        if entry.get(..NAME_FIELD_SIZE) == Some(&target[..]) {
            if !entry_crc_ok(entry) {
                return Err("bad_entry");
            }
            let size = read_u32(entry, 36).ok_or("bad_entry")? as usize;
            let extent_len = usize::from(read_u16(entry, 40).ok_or("bad_entry")?);
            if extent_len > MAX_FILE_EXTENTS || size > MAX_FILE_BYTES as usize {
                return Err("bad_entry");
            }
            let mut extents = [0u16; MAX_FILE_EXTENTS];
            for (index, slot) in extents.iter_mut().enumerate().take(extent_len) {
                let extent_offset = ENTRY_EXTENTS_OFFSET + index * 2;
                let extent = read_u16(entry, extent_offset).ok_or("bad_entry")?;
                if u32::from(extent) >= volume.extent_count {
                    return Err("bad_entry");
                }
                *slot = extent;
            }
            return Ok(AuxFile {
                size,
                extents,
                extent_count: extent_len,
            });
        }
    }
    Err("not_found")
}

/// True when a validated AuxFS v2 volume is available on the block device.
pub(crate) fn probe() -> bool {
    open_volume().is_ok()
}
