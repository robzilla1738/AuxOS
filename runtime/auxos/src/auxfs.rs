//! Crash-consistent extent filesystem (`AuxFS` v2) for the AuxOS VM block device.
//!
//! # On-disk layout (partition-relative 512-byte sectors)
//!
//! The volume starts at absolute disk LBA [`DATA_LBA`] and currently spans 32 MiB
//! (65536 sectors):
//!
//! | Sectors | Purpose |
//! | --- | --- |
//! | 0 | primary superblock |
//! | 1 | backup superblock (byte-identical to sector 0) |
//! | 2..33 | journal area (32 sectors): sector 2 commit header, sectors 3..20 metadata payload |
//! | 34..51 | home metadata (18 sectors): sector 34 header, sectors 35..50 directory, sector 51 bitmap |
//! | 52..511 | reserved (zero) |
//! | 512.. | data extents, 512 sectors (256 KiB) each |
//!
//! Files are capped at 8 MiB (32 extents) and a volume holds at most 64 files and
//! 127 extents for the default 65536-sector partition. Allocation uses a per-file extent
//! list (no contiguous-file assumption) so deletion and overwrite reclaim every extent.
//!
//! ## Superblock (512 bytes, sectors 0 and 1)
//!
//! Offset 0: magic `AUXFS2\0\0` (8 bytes); 8: version u32 = 2; 12: sector size u32 = 512;
//! 16: total sectors u32; 20: data start sector u32 = 512; 24: metadata start sector u32 = 34;
//! 28: journal start sector u32 = 2; 32: extent sectors u32 = 512; 36: max files u32 = 64;
//! 40: metadata sectors u32 = 18; 44: journal sectors u32 = 32; 48: extent count u32;
//! 52: max file bytes u32 = 8388608; 56: CRC-32 (IEEE, same as zlib) over bytes 0..56.
//! Bytes 60..512 are zero. `open` picks a valid superblock, repairing the torn/missing copy
//! from the other; both invalid is `bad_superblock`, both blank formats a fresh volume.
//!
//! ## Metadata record (18 sectors = 9216 bytes)
//!
//! Sector 0 is the metadata header: 0: magic `AUXMDAT2` (8 bytes); 8: version u32 = 2;
//! 12: entry count u32 = 64; 16: generation u64; 24: file count u32; 28: extent count u32;
//! 32: payload CRC-32 over sectors 1..18 (directory + bitmap, 8704 bytes);
//! 36: header CRC-32 over bytes 0..36 of this header; remaining header bytes are zero.
//!
//! Sectors 1..16 hold 64 directory entries of 128 bytes each (4 entries per sector):
//! 0..32 NUL-padded printable ASCII name (1..31 bytes, each 0x20..=0x7E);
//! 32: kind u32 = 1 (file); 36: size u32;
//! 40: extent count u16 (0..=32); 42: reserved u16 = 0; 44: updated ticks u64;
//! 52..60 reserved = 0; 60..124: up to 32 extent block indices (u16 LE, unused slots zero);
//! 124: CRC-32 over entry bytes 0..124. An empty slot is 128 zero bytes.
//!
//! Sector 17 is the allocation bitmap: bit `i` (LSB-first) is extent `i`; bits at or above
//! the superblock extent count and every byte after the bitmap bit range must be zero.
//! Every allocated bit must be referenced by exactly one directory extent (validated on
//! mount, rejecting leaks, duplicates, or out-of-range extents as `corrupt_directory`).
//!
//! ## Journal and crash consistency (metadata redo, data copy-on-write)
//!
//! Sector 2 is the journal commit header: 0: magic `AUXJRNL2` (8 bytes); 8: version u32 = 2;
//! 12: state u32 = 1 (committed); 16: payload sectors u32 = 18; 20: reserved u32 = 0;
//! 24: generation u64; 32: payload CRC-32 over the 18-sector metadata payload;
//! 36: reserved u32 = 0; 40: header CRC-32 over bytes 0..40; rest zero. Sectors 3..20 are a
//! full copy of the metadata record. An all-zero commit header means a clean journal.
//!
//! `write_file` allocates fresh extents, writes file data to them, then commits the complete
//! new metadata record: (1) write journal payload, (2) write commit header, (3) copy the
//! committed record to the home metadata area, (4) zero the commit header. `delete_file`
//! commits metadata the same way. A crash before (2) leaves the old home metadata intact
//! (the new data extents were never marked allocated and are ignored); a crash after (2)
//! leaves a valid commit header that `open` replays idempotently before clearing it. A torn
//! commit/payload fails its CRC and is cleared without replay (rollback). `open` also
//! clears a stale non-zero journal header after recovery. Sector writes are ordered and
//! synchronous in the block driver, so the commit header is durable only after its payload.

use alloc::string::String;
use alloc::vec::Vec;

/// Absolute LBA of the AuxFS partition in the VM raw disk image.
pub(crate) const DATA_LBA: u64 = 131_072;

const SECTOR_SIZE: usize = 512;
type Sector = [u8; SECTOR_SIZE];

const MAGIC: [u8; 8] = *b"AUXFS2\0\0";
const VERSION: u32 = 2;
const METADATA_MAGIC: [u8; 8] = *b"AUXMDAT2";
const JOURNAL_MAGIC: [u8; 8] = *b"AUXJRNL2";

const DATA_START_SECTOR: u32 = 512;
const METADATA_START_SECTOR: u32 = 34;
const METADATA_SECTORS: u32 = 18;
const JOURNAL_START_SECTOR: u32 = 2;
const JOURNAL_SECTORS: u32 = 32;
const JOURNAL_HEADER_SECTOR: u32 = JOURNAL_START_SECTOR;
const JOURNAL_PAYLOAD_START_SECTOR: u32 = JOURNAL_START_SECTOR + 1;
const JOURNAL_PAYLOAD_SECTORS_OFFSET: usize = 16;
const JOURNAL_STATE_OFFSET: usize = 12;
const JOURNAL_STATE_COMMITTED: u32 = 1;
const JOURNAL_GENERATION_OFFSET: usize = 24;
const JOURNAL_PAYLOAD_CRC_OFFSET: usize = 32;
const JOURNAL_HEADER_CRC_OFFSET: usize = 40;
const JOURNAL_HEADER_CRC_LEN: usize = 40;

const EXTENT_SECTORS: u32 = 512;
const EXTENT_BYTES: usize = (EXTENT_SECTORS as usize) * SECTOR_SIZE;
const MAX_FILES: usize = 64;
const MAX_FILE_SIZE: usize = 8 * 1024 * 1024;
const MAX_FILE_EXTENTS: usize = 32;
const MAX_EXTENTS: u32 = 4096;
const MIN_VOLUME_SECTORS: u32 = DATA_START_SECTOR + EXTENT_SECTORS;
const MAX_VOLUME_SECTORS: u32 = 65_536;
const BITMAP_SECTOR: usize = 17;

const ENTRY_SIZE: usize = 128;
const ENTRIES_PER_SECTOR: usize = SECTOR_SIZE / ENTRY_SIZE;
const NAME_FIELD_SIZE: usize = 32;
const MAX_NAME_LEN: usize = NAME_FIELD_SIZE - 1;
const ENTRY_KIND_OFFSET: usize = 32;
const KIND_FILE: u32 = 1;
const ENTRY_SIZE_OFFSET: usize = 36;
const ENTRY_EXTENT_COUNT_OFFSET: usize = 40;
const ENTRY_RESERVED_OFFSET: usize = 42;
const ENTRY_TICKS_OFFSET: usize = 44;
const ENTRY_RESERVED2_OFFSET: usize = 52;
const ENTRY_EXTENTS_OFFSET: usize = 60;
const ENTRY_CRC_OFFSET: usize = 124;
const ENTRY_CRC_LEN: usize = 124;

const META_VERSION_OFFSET: usize = 8;
const META_ENTRY_COUNT_OFFSET: usize = 12;
const META_GENERATION_OFFSET: usize = 16;
const META_FILE_COUNT_OFFSET: usize = 24;
const META_EXTENT_COUNT_OFFSET: usize = 28;
const META_PAYLOAD_CRC_OFFSET: usize = 32;
const META_HEADER_CRC_OFFSET: usize = 36;
const META_HEADER_CRC_LEN: usize = 36;

const SUPERBLOCK_VERSION_OFFSET: usize = 8;
const SUPERBLOCK_SECTOR_SIZE_OFFSET: usize = 12;
const SUPERBLOCK_TOTAL_SECTORS_OFFSET: usize = 16;
const SUPERBLOCK_DATA_START_OFFSET: usize = 20;
const SUPERBLOCK_METADATA_START_OFFSET: usize = 24;
const SUPERBLOCK_JOURNAL_START_OFFSET: usize = 28;
const SUPERBLOCK_EXTENT_SECTORS_OFFSET: usize = 32;
const SUPERBLOCK_MAX_FILES_OFFSET: usize = 36;
const SUPERBLOCK_METADATA_SECTORS_OFFSET: usize = 40;
const SUPERBLOCK_JOURNAL_SECTORS_OFFSET: usize = 44;
const SUPERBLOCK_EXTENT_COUNT_OFFSET: usize = 48;
const SUPERBLOCK_MAX_FILE_BYTES_OFFSET: usize = 52;
const SUPERBLOCK_CRC_OFFSET: usize = 56;
const SUPERBLOCK_CRC_LEN: usize = 56;

type MetadataRecord = [Sector; METADATA_SECTORS as usize];

/// Metadata for one file returned by [`AuxFs::list_files`].
#[derive(Debug, Clone)]
pub(crate) struct FileInfo {
    pub(crate) name: String,
    pub(crate) size: u32,
    pub(crate) updated_ticks: u64,
}

#[derive(Debug, Clone)]
struct FileEntry {
    name: String,
    size: u32,
    extents: Vec<u16>,
    updated_ticks: u64,
}

/// Partition-relative sector backend. The real implementation wraps the AuxOS block
/// syscalls; tests provide an in-memory crash-injectable disk.
trait BlockIo {
    fn capacity_sectors(&self) -> Result<u64, &'static str>;
    fn read_sector(&self, lba: u32, buf: &mut Sector) -> Result<(), &'static str>;
    fn write_sector(&self, lba: u32, buf: &Sector) -> Result<(), &'static str>;
}

#[derive(Debug)]
struct SysBlock;

impl BlockIo for SysBlock {
    fn capacity_sectors(&self) -> Result<u64, &'static str> {
        #[cfg(not(test))]
        {
            let disk_sectors = std::auxos_sys::blk_info().ok_or("no_disk")?;
            if disk_sectors < DATA_LBA + u64::from(MIN_VOLUME_SECTORS) {
                return Err("disk_too_small");
            }
            Ok(disk_sectors - DATA_LBA)
        }
        #[cfg(test)]
        {
            Err("io_error")
        }
    }

    fn read_sector(&self, lba: u32, buf: &mut Sector) -> Result<(), &'static str> {
        #[cfg(not(test))]
        {
            std::auxos_sys::blk_read(DATA_LBA + u64::from(lba), buf).map_err(|_| "io_error")
        }
        #[cfg(test)]
        {
            let _ = (lba, buf);
            Err("io_error")
        }
    }

    fn write_sector(&self, lba: u32, buf: &Sector) -> Result<(), &'static str> {
        #[cfg(not(test))]
        {
            std::auxos_sys::blk_write(DATA_LBA + u64::from(lba), buf).map_err(|_| "io_error")
        }
        #[cfg(test)]
        {
            let _ = (lba, buf);
            Err("io_error")
        }
    }
}

#[cfg(not(test))]
fn now_ticks() -> u64 {
    std::auxos_sys::clock_ticks()
}

#[cfg(test)]
fn now_ticks() -> u64 {
    1
}

#[derive(Debug)]
struct Volume<B: BlockIo> {
    device: B,
    total_sectors: u32,
    extent_count: u32,
    generation: u64,
    entries: Vec<Option<FileEntry>>,
    bitmap: Sector,
}

/// In-memory view of an AuxFS volume backed by the VM block device.
#[derive(Debug)]
pub(crate) struct AuxFs {
    volume: Volume<SysBlock>,
}

impl AuxFs {
    /// Open the volume at [`DATA_LBA`], formatting an empty filesystem when both superblocks
    /// are blank. Recovery runs automatically before the directory is returned.
    pub(crate) fn open() -> Result<Self, &'static str> {
        Ok(Self {
            volume: Volume::open_device(SysBlock)?,
        })
    }

    /// List files sorted by name.
    pub(crate) fn list_files(&self) -> Vec<FileInfo> {
        self.volume.list_files()
    }

    /// Read a file's contents, or `Err("not_found")` when no such file exists.
    pub(crate) fn read_file(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        self.volume.read_file(name)
    }

    /// Create or crash-consistently overwrite a file (copy-on-write data extents).
    pub(crate) fn write_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        self.volume.write_file(name, data)
    }

    /// Delete a file and reclaim all of its extents.
    pub(crate) fn delete_file(&mut self, name: &str) -> Result<(), &'static str> {
        self.volume.delete_file(name)
    }

    /// Reformat the whole volume, reclaiming all data extents and clearing the journal.
    pub(crate) fn format(&mut self) -> Result<(), &'static str> {
        self.volume.format()
    }
}

impl<B: BlockIo> Volume<B> {
    fn open_device(device: B) -> Result<Self, &'static str> {
        let available = device.capacity_sectors()?;
        let mut primary: Sector = [0; SECTOR_SIZE];
        let mut backup: Sector = [0; SECTOR_SIZE];
        device.read_sector(0, &mut primary)?;
        device.read_sector(1, &mut backup)?;
        let primary_geometry = validate_superblock(&primary, available).ok();
        let backup_geometry = validate_superblock(&backup, available).ok();

        let (total_sectors, extent_count) = match (primary_geometry, backup_geometry) {
            (Some(geometry), _) => {
                if backup_geometry != Some(geometry) {
                    device.write_sector(1, &primary)?;
                }
                geometry
            }
            (None, Some(geometry)) => {
                device.write_sector(0, &backup)?;
                geometry
            }
            (None, None) => {
                if is_blank_superblock(&primary) && is_blank_superblock(&backup) {
                    let (total, extents) = geometry_for_available(available)?;
                    write_fresh_volume(&device, total, extents)?;
                    let entries: Vec<Option<FileEntry>> = alloc::vec![None; MAX_FILES];
                    return Ok(Self {
                        device,
                        total_sectors: total,
                        extent_count: extents,
                        generation: 0,
                        entries,
                        bitmap: [0; SECTOR_SIZE],
                    });
                }
                return Err("bad_superblock");
            }
        };

        let record = recover_or_load_metadata(&device, extent_count)?;
        let (entries, bitmap, generation) = decode_metadata(&record, extent_count)?;
        Ok(Self {
            device,
            total_sectors,
            extent_count,
            generation,
            entries,
            bitmap,
        })
    }

    fn list_files(&self) -> Vec<FileInfo> {
        let mut files: Vec<FileInfo> = self
            .entries
            .iter()
            .flatten()
            .map(|entry| FileInfo {
                name: entry.name.clone(),
                size: entry.size,
                updated_ticks: entry.updated_ticks,
            })
            .collect();
        files.sort_by(|a, b| a.name.cmp(&b.name));
        files
    }

    fn read_file(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        let entry = self.find(name).ok_or("not_found")?;
        let size = usize::try_from(entry.size).map_err(|_| "io_error")?;
        let mut data = alloc::vec![0u8; size];
        let mut sector: Sector = [0; SECTOR_SIZE];
        for (chunk_index, chunk) in data.chunks_mut(SECTOR_SIZE).enumerate() {
            let extent_position = chunk_index / EXTENT_SECTORS as usize;
            let within_extent =
                u32::try_from(chunk_index % EXTENT_SECTORS as usize).map_err(|_| "io_error")?;
            let extent = *entry.extents.get(extent_position).ok_or("io_error")?;
            let lba = extent_start_sector(u32::from(extent))?
                .checked_add(within_extent)
                .ok_or("io_error")?;
            self.device.read_sector(lba, &mut sector)?;
            let source = sector.get(..chunk.len()).ok_or("io_error")?;
            chunk.copy_from_slice(source);
        }
        Ok(data)
    }

    fn write_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        if !valid_name(name) {
            return Err("invalid_name");
        }
        if data.len() > MAX_FILE_SIZE {
            return Err("file_too_large");
        }

        let existing_index = self
            .entries
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|entry| entry.name == name));
        let target_index = match existing_index {
            Some(index) => index,
            None => self
                .entries
                .iter()
                .position(Option::is_none)
                .ok_or("too_many_files")?,
        };
        let old_extents = existing_index
            .and_then(|index| self.entries.get(index))
            .and_then(|slot| slot.as_ref())
            .map(|entry| entry.extents.clone())
            .unwrap_or_default();

        let needed = data.len().div_ceil(EXTENT_BYTES);
        if needed > MAX_FILE_EXTENTS {
            return Err("file_too_large");
        }
        let mut new_extents: Vec<u16> = Vec::with_capacity(needed);
        if needed > 0 {
            for index in 0..self.extent_count {
                if new_extents.len() == needed {
                    break;
                }
                if !bitmap_is_set(&self.bitmap, index) {
                    new_extents.push(u16::try_from(index).map_err(|_| "no_space")?);
                }
            }
        }
        if new_extents.len() != needed {
            return Err("no_space");
        }

        write_file_data(&self.device, &new_extents, data)?;

        let size = u32::try_from(data.len()).map_err(|_| "file_too_large")?;
        let entry = FileEntry {
            name: String::from(name),
            size,
            extents: new_extents.clone(),
            updated_ticks: now_ticks(),
        };
        let mut new_entries = self.entries.clone();
        let slot = new_entries.get_mut(target_index).ok_or("io_error")?;
        *slot = Some(entry);

        let mut new_bitmap = self.bitmap;
        for &old in &old_extents {
            bitmap_clear(&mut new_bitmap, u32::from(old))?;
        }
        for &new in &new_extents {
            bitmap_set(&mut new_bitmap, u32::from(new))?;
        }
        let generation = self.generation.wrapping_add(1);
        self.commit_metadata(new_entries, new_bitmap, generation)
    }

    fn delete_file(&mut self, name: &str) -> Result<(), &'static str> {
        let index = self
            .entries
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|entry| entry.name == name))
            .ok_or("not_found")?;
        let old_extents = self
            .entries
            .get(index)
            .and_then(|slot| slot.as_ref())
            .map(|entry| entry.extents.clone())
            .ok_or("not_found")?;
        let mut new_entries = self.entries.clone();
        let slot = new_entries.get_mut(index).ok_or("io_error")?;
        *slot = None;
        let mut new_bitmap = self.bitmap;
        for &old in &old_extents {
            bitmap_clear(&mut new_bitmap, u32::from(old))?;
        }
        let generation = self.generation.wrapping_add(1);
        self.commit_metadata(new_entries, new_bitmap, generation)
    }

    fn format(&mut self) -> Result<(), &'static str> {
        let available = self.device.capacity_sectors()?;
        let (total, extent_count) = geometry_for_available(available)?;
        write_fresh_volume(&self.device, total, extent_count)?;
        self.total_sectors = total;
        self.extent_count = extent_count;
        self.generation = 0;
        self.entries = alloc::vec![None; MAX_FILES];
        self.bitmap = [0; SECTOR_SIZE];
        Ok(())
    }

    fn commit_metadata(
        &mut self,
        entries: Vec<Option<FileEntry>>,
        bitmap: Sector,
        generation: u64,
    ) -> Result<(), &'static str> {
        let file_count = u32::try_from(entries.iter().filter(|slot| slot.is_some()).count())
            .map_err(|_| "io_error")?;
        let record = encode_metadata(&entries, &bitmap, generation, self.extent_count, file_count);
        write_record(&self.device, JOURNAL_PAYLOAD_START_SECTOR, &record)?;
        let payload_crc = crc32_sectors(&record);
        let commit = encode_journal_header(generation, payload_crc);
        if self
            .device
            .write_sector(JOURNAL_HEADER_SECTOR, &commit)
            .is_err()
        {
            let zero: Sector = [0; SECTOR_SIZE];
            let _ = self.device.write_sector(JOURNAL_HEADER_SECTOR, &zero);
            return Err("io_error");
        }
        let home_ok = write_record(&self.device, METADATA_START_SECTOR, &record).is_ok();
        if home_ok {
            let zero: Sector = [0; SECTOR_SIZE];
            let _ = self.device.write_sector(JOURNAL_HEADER_SECTOR, &zero);
        }
        self.entries = entries;
        self.bitmap = bitmap;
        self.generation = generation;
        Ok(())
    }

    fn find(&self, name: &str) -> Option<&FileEntry> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.name == name)
    }
}

fn geometry_for_available(available: u64) -> Result<(u32, u32), &'static str> {
    if available < u64::from(MIN_VOLUME_SECTORS) {
        return Err("disk_too_small");
    }
    let capped = available.min(u64::from(MAX_VOLUME_SECTORS));
    let total_candidate = u32::try_from(capped).map_err(|_| "disk_too_small")?;
    let extent_count = (total_candidate - DATA_START_SECTOR) / EXTENT_SECTORS;
    if extent_count == 0 || extent_count > MAX_EXTENTS {
        return Err("disk_too_small");
    }
    let total = DATA_START_SECTOR
        .checked_add(
            extent_count
                .checked_mul(EXTENT_SECTORS)
                .ok_or("disk_too_small")?,
        )
        .ok_or("disk_too_small")?;
    Ok((total, extent_count))
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes.iter().all(|&byte| (0x20..=0x7E).contains(&byte))
}

fn extent_start_sector(extent: u32) -> Result<u32, &'static str> {
    extent
        .checked_mul(EXTENT_SECTORS)
        .and_then(|offset| DATA_START_SECTOR.checked_add(offset))
        .ok_or("io_error")
}

fn encode_superblock(total_sectors: u32, extent_count: u32) -> Sector {
    let mut sector: Sector = [0; SECTOR_SIZE];
    if let Some(magic) = sector.get_mut(..MAGIC.len()) {
        magic.copy_from_slice(&MAGIC);
    }
    put_u32(&mut sector, SUPERBLOCK_VERSION_OFFSET, VERSION);
    put_u32(
        &mut sector,
        SUPERBLOCK_SECTOR_SIZE_OFFSET,
        SECTOR_SIZE as u32,
    );
    put_u32(&mut sector, SUPERBLOCK_TOTAL_SECTORS_OFFSET, total_sectors);
    put_u32(&mut sector, SUPERBLOCK_DATA_START_OFFSET, DATA_START_SECTOR);
    put_u32(
        &mut sector,
        SUPERBLOCK_METADATA_START_OFFSET,
        METADATA_START_SECTOR,
    );
    put_u32(
        &mut sector,
        SUPERBLOCK_JOURNAL_START_OFFSET,
        JOURNAL_START_SECTOR,
    );
    put_u32(
        &mut sector,
        SUPERBLOCK_EXTENT_SECTORS_OFFSET,
        EXTENT_SECTORS,
    );
    put_u32(&mut sector, SUPERBLOCK_MAX_FILES_OFFSET, MAX_FILES as u32);
    put_u32(
        &mut sector,
        SUPERBLOCK_METADATA_SECTORS_OFFSET,
        METADATA_SECTORS,
    );
    put_u32(
        &mut sector,
        SUPERBLOCK_JOURNAL_SECTORS_OFFSET,
        JOURNAL_SECTORS,
    );
    put_u32(&mut sector, SUPERBLOCK_EXTENT_COUNT_OFFSET, extent_count);
    put_u32(
        &mut sector,
        SUPERBLOCK_MAX_FILE_BYTES_OFFSET,
        MAX_FILE_SIZE as u32,
    );
    let crc = crc32_bytes(sector.get(..SUPERBLOCK_CRC_LEN).unwrap_or(&[]));
    put_u32(&mut sector, SUPERBLOCK_CRC_OFFSET, crc);
    sector
}

fn validate_superblock(sector: &Sector, available: u64) -> Result<(u32, u32), &'static str> {
    if sector.get(..MAGIC.len()) != Some(&MAGIC[..]) {
        return Err("bad_superblock");
    }
    if le_u32(sector, SUPERBLOCK_VERSION_OFFSET) != VERSION
        || le_u32(sector, SUPERBLOCK_SECTOR_SIZE_OFFSET) != SECTOR_SIZE as u32
        || le_u32(sector, SUPERBLOCK_DATA_START_OFFSET) != DATA_START_SECTOR
        || le_u32(sector, SUPERBLOCK_METADATA_START_OFFSET) != METADATA_START_SECTOR
        || le_u32(sector, SUPERBLOCK_JOURNAL_START_OFFSET) != JOURNAL_START_SECTOR
        || le_u32(sector, SUPERBLOCK_EXTENT_SECTORS_OFFSET) != EXTENT_SECTORS
        || le_u32(sector, SUPERBLOCK_MAX_FILES_OFFSET) != MAX_FILES as u32
        || le_u32(sector, SUPERBLOCK_METADATA_SECTORS_OFFSET) != METADATA_SECTORS
        || le_u32(sector, SUPERBLOCK_JOURNAL_SECTORS_OFFSET) != JOURNAL_SECTORS
        || le_u32(sector, SUPERBLOCK_MAX_FILE_BYTES_OFFSET) != MAX_FILE_SIZE as u32
    {
        return Err("bad_superblock");
    }
    let stored_crc = le_u32(sector, SUPERBLOCK_CRC_OFFSET);
    if stored_crc != crc32_bytes(sector.get(..SUPERBLOCK_CRC_LEN).unwrap_or(&[])) {
        return Err("bad_superblock");
    }
    if !is_all_zero(sector.get(60..).unwrap_or(&[])) {
        return Err("bad_superblock");
    }
    let total_sectors = le_u32(sector, SUPERBLOCK_TOTAL_SECTORS_OFFSET);
    let extent_count = le_u32(sector, SUPERBLOCK_EXTENT_COUNT_OFFSET);
    if total_sectors < MIN_VOLUME_SECTORS
        || total_sectors > MAX_VOLUME_SECTORS
        || u64::from(total_sectors) > available
        || extent_count == 0
        || extent_count > MAX_EXTENTS
    {
        return Err("bad_superblock");
    }
    let expected_total = extent_count
        .checked_mul(EXTENT_SECTORS)
        .and_then(|bytes| DATA_START_SECTOR.checked_add(bytes))
        .ok_or("bad_superblock")?;
    if expected_total != total_sectors {
        return Err("bad_superblock");
    }
    Ok((total_sectors, extent_count))
}

fn encode_metadata(
    entries: &[Option<FileEntry>],
    bitmap: &Sector,
    generation: u64,
    extent_count: u32,
    file_count: u32,
) -> MetadataRecord {
    let mut record: MetadataRecord = [[0; SECTOR_SIZE]; METADATA_SECTORS as usize];
    for (index, slot) in entries.iter().enumerate().take(MAX_FILES) {
        if let Some(entry) = slot {
            let sector_index = 1 + index / ENTRIES_PER_SECTOR;
            let slot_offset = (index % ENTRIES_PER_SECTOR) * ENTRY_SIZE;
            if let Some(sector) = record.get_mut(sector_index) {
                if let Some(bytes) = sector.get_mut(slot_offset..slot_offset + ENTRY_SIZE) {
                    encode_entry(bytes, entry);
                }
            }
        }
    }
    if let Some(bitmap_sector) = record.get_mut(BITMAP_SECTOR) {
        *bitmap_sector = *bitmap;
    }
    let payload_crc = crc32_sectors(record.get(1..).unwrap_or(&[]));
    if let Some(header) = record.get_mut(0) {
        if let Some(magic) = header.get_mut(..METADATA_MAGIC.len()) {
            magic.copy_from_slice(&METADATA_MAGIC);
        }
        put_u32(header, META_VERSION_OFFSET, VERSION);
        put_u32(header, META_ENTRY_COUNT_OFFSET, MAX_FILES as u32);
        put_u64(header, META_GENERATION_OFFSET, generation);
        put_u32(header, META_FILE_COUNT_OFFSET, file_count);
        put_u32(header, META_EXTENT_COUNT_OFFSET, extent_count);
        put_u32(header, META_PAYLOAD_CRC_OFFSET, payload_crc);
        let header_crc = crc32_bytes(header.get(..META_HEADER_CRC_LEN).unwrap_or(&[]));
        put_u32(header, META_HEADER_CRC_OFFSET, header_crc);
    }
    record
}

fn decode_metadata(
    record: &MetadataRecord,
    extent_count: u32,
) -> Result<(Vec<Option<FileEntry>>, Sector, u64), &'static str> {
    let header = record.get(0).ok_or("corrupt_directory")?;
    if header.get(..METADATA_MAGIC.len()) != Some(&METADATA_MAGIC[..])
        || le_u32(header, META_VERSION_OFFSET) != VERSION
        || le_u32(header, META_ENTRY_COUNT_OFFSET) != MAX_FILES as u32
        || le_u32(header, META_EXTENT_COUNT_OFFSET) != extent_count
        || !is_all_zero(header.get(META_HEADER_CRC_OFFSET + 4..).unwrap_or(&[]))
    {
        return Err("corrupt_directory");
    }
    let header_crc = le_u32(header, META_HEADER_CRC_OFFSET);
    if header_crc != crc32_bytes(header.get(..META_HEADER_CRC_LEN).unwrap_or(&[])) {
        return Err("corrupt_directory");
    }
    let payload_crc = le_u32(header, META_PAYLOAD_CRC_OFFSET);
    if payload_crc != crc32_sectors(record.get(1..).unwrap_or(&[])) {
        return Err("corrupt_directory");
    }
    let generation = le_u64(header, META_GENERATION_OFFSET);
    let file_count = le_u32(header, META_FILE_COUNT_OFFSET);
    if file_count as usize > MAX_FILES {
        return Err("corrupt_directory");
    }
    let bitmap = *record.get(BITMAP_SECTOR).ok_or("corrupt_directory")?;
    if !bitmap_bits_clear_from(&bitmap, extent_count) {
        return Err("corrupt_directory");
    }
    let mut remaining = bitmap;
    let mut entries: Vec<Option<FileEntry>> = Vec::with_capacity(MAX_FILES);
    let mut present = 0u32;
    for index in 0..MAX_FILES {
        let sector_index = 1 + index / ENTRIES_PER_SECTOR;
        let slot_offset = (index % ENTRIES_PER_SECTOR) * ENTRY_SIZE;
        let sector = record.get(sector_index).ok_or("corrupt_directory")?;
        let slot = sector
            .get(slot_offset..slot_offset + ENTRY_SIZE)
            .ok_or("corrupt_directory")?;
        let decoded = decode_entry(slot, extent_count, &mut remaining)?;
        if let Some(entry) = &decoded {
            if entries
                .iter()
                .flatten()
                .any(|existing: &FileEntry| existing.name == entry.name)
            {
                return Err("corrupt_directory");
            }
            present = present.checked_add(1).ok_or("corrupt_directory")?;
        }
        entries.push(decoded);
    }
    if present != file_count || !is_all_zero(&remaining) {
        return Err("corrupt_directory");
    }
    Ok((entries, bitmap, generation))
}

fn decode_entry(
    slot: &[u8],
    extent_count: u32,
    remaining: &mut Sector,
) -> Result<Option<FileEntry>, &'static str> {
    let name_field = slot.get(..NAME_FIELD_SIZE).ok_or("corrupt_directory")?;
    if name_field.first() == Some(&0) {
        if !is_all_zero(slot) {
            return Err("corrupt_directory");
        }
        return Ok(None);
    }
    if slot.len() != ENTRY_SIZE {
        return Err("corrupt_directory");
    }
    let stored_crc = le_u32(slot, ENTRY_CRC_OFFSET);
    if stored_crc != crc32_bytes(slot.get(..ENTRY_CRC_LEN).unwrap_or(&[])) {
        return Err("corrupt_directory");
    }
    if le_u32(slot, ENTRY_KIND_OFFSET) != KIND_FILE
        || le_u16(slot, ENTRY_RESERVED_OFFSET) != 0
        || !is_all_zero(
            slot.get(ENTRY_RESERVED2_OFFSET..ENTRY_EXTENTS_OFFSET)
                .unwrap_or(&[]),
        )
    {
        return Err("corrupt_directory");
    }
    let name_len = name_field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(NAME_FIELD_SIZE);
    if name_len == 0 || name_len > MAX_NAME_LEN {
        return Err("corrupt_directory");
    }
    let name_bytes = name_field.get(..name_len).ok_or("corrupt_directory")?;
    if !name_bytes.iter().all(|&byte| (0x20..=0x7E).contains(&byte))
        || !is_all_zero(name_field.get(name_len..).unwrap_or(&[]))
    {
        return Err("corrupt_directory");
    }
    let name = core::str::from_utf8(name_bytes).map_err(|_| "corrupt_directory")?;

    let size = le_u32(slot, ENTRY_SIZE_OFFSET);
    if size as usize > MAX_FILE_SIZE {
        return Err("corrupt_directory");
    }
    let entry_extent_count = usize::from(le_u16(slot, ENTRY_EXTENT_COUNT_OFFSET));
    let expected_extents = (size as usize).div_ceil(EXTENT_BYTES);
    if entry_extent_count > MAX_FILE_EXTENTS || entry_extent_count != expected_extents {
        return Err("corrupt_directory");
    }
    let used_extents_end = ENTRY_EXTENTS_OFFSET
        .checked_add(
            entry_extent_count
                .checked_mul(2)
                .ok_or("corrupt_directory")?,
        )
        .ok_or("corrupt_directory")?;
    if used_extents_end > ENTRY_CRC_OFFSET
        || !is_all_zero(slot.get(used_extents_end..ENTRY_CRC_OFFSET).unwrap_or(&[]))
    {
        return Err("corrupt_directory");
    }
    let mut extents = Vec::with_capacity(entry_extent_count);
    for index in 0..entry_extent_count {
        let offset = ENTRY_EXTENTS_OFFSET + index * 2;
        let extent = u32::from(le_u16(slot, offset));
        if extent >= extent_count || !bitmap_take(remaining, extent) {
            return Err("corrupt_directory");
        }
        extents.push(u16::try_from(extent).map_err(|_| "corrupt_directory")?);
    }
    let updated_ticks = le_u64(slot, ENTRY_TICKS_OFFSET);
    Ok(Some(FileEntry {
        name: String::from(name),
        size,
        extents,
        updated_ticks,
    }))
}

fn encode_entry(slot: &mut [u8], entry: &FileEntry) {
    slot.fill(0);
    let name_bytes = entry.name.as_bytes();
    let len = name_bytes.len().min(MAX_NAME_LEN);
    if let (Some(dst), Some(src)) = (slot.get_mut(..len), name_bytes.get(..len)) {
        dst.copy_from_slice(src);
    }
    put_u32(slot, ENTRY_KIND_OFFSET, KIND_FILE);
    put_u32(slot, ENTRY_SIZE_OFFSET, entry.size);
    let extent_count = entry.extents.len().min(MAX_FILE_EXTENTS);
    put_u16(slot, ENTRY_EXTENT_COUNT_OFFSET, extent_count as u16);
    put_u64(slot, ENTRY_TICKS_OFFSET, entry.updated_ticks);
    for (index, &extent) in entry.extents.iter().take(extent_count).enumerate() {
        put_u16(slot, ENTRY_EXTENTS_OFFSET + index * 2, extent);
    }
    let crc = crc32_bytes(slot.get(..ENTRY_CRC_LEN).unwrap_or(&[]));
    put_u32(slot, ENTRY_CRC_OFFSET, crc);
}

fn encode_journal_header(generation: u64, payload_crc: u32) -> Sector {
    let mut header: Sector = [0; SECTOR_SIZE];
    if let Some(magic) = header.get_mut(..JOURNAL_MAGIC.len()) {
        magic.copy_from_slice(&JOURNAL_MAGIC);
    }
    put_u32(&mut header, META_VERSION_OFFSET, VERSION);
    put_u32(&mut header, JOURNAL_STATE_OFFSET, JOURNAL_STATE_COMMITTED);
    put_u32(
        &mut header,
        JOURNAL_PAYLOAD_SECTORS_OFFSET,
        METADATA_SECTORS,
    );
    put_u64(&mut header, JOURNAL_GENERATION_OFFSET, generation);
    put_u32(&mut header, JOURNAL_PAYLOAD_CRC_OFFSET, payload_crc);
    let header_crc = crc32_bytes(header.get(..JOURNAL_HEADER_CRC_LEN).unwrap_or(&[]));
    put_u32(&mut header, JOURNAL_HEADER_CRC_OFFSET, header_crc);
    header
}

fn parse_journal_header(header: &Sector) -> Option<(u64, u32)> {
    if header.get(..JOURNAL_MAGIC.len()) != Some(&JOURNAL_MAGIC[..])
        || le_u32(header, META_VERSION_OFFSET) != VERSION
        || le_u32(header, JOURNAL_STATE_OFFSET) != JOURNAL_STATE_COMMITTED
        || le_u32(header, JOURNAL_PAYLOAD_SECTORS_OFFSET) != METADATA_SECTORS
        || !is_all_zero(header.get(20..24)?)
        || !is_all_zero(header.get(36..40)?)
    {
        return None;
    }
    let stored_crc = le_u32(header, JOURNAL_HEADER_CRC_OFFSET);
    if stored_crc != crc32_bytes(header.get(..JOURNAL_HEADER_CRC_LEN)?) {
        return None;
    }
    if !is_all_zero(header.get(44..)?) {
        return None;
    }
    Some((
        le_u64(header, JOURNAL_GENERATION_OFFSET),
        le_u32(header, JOURNAL_PAYLOAD_CRC_OFFSET),
    ))
}

fn recover_or_load_metadata<B: BlockIo>(
    device: &B,
    extent_count: u32,
) -> Result<MetadataRecord, &'static str> {
    let mut commit: Sector = [0; SECTOR_SIZE];
    device.read_sector(JOURNAL_HEADER_SECTOR, &mut commit)?;
    let zero: Sector = [0; SECTOR_SIZE];
    if !is_all_zero(&commit) {
        if let Some((generation, payload_crc)) = parse_journal_header(&commit) {
            let mut payload: MetadataRecord = [[0; SECTOR_SIZE]; METADATA_SECTORS as usize];
            read_record(device, JOURNAL_PAYLOAD_START_SECTOR, &mut payload)?;
            if crc32_sectors(&payload) == payload_crc {
                if let Ok((_, _, meta_generation)) = decode_metadata(&payload, extent_count) {
                    if meta_generation == generation {
                        replay_record(device, METADATA_START_SECTOR, &payload)?;
                        device.write_sector(JOURNAL_HEADER_SECTOR, &zero)?;
                        return Ok(payload);
                    }
                }
            }
        }
        device.write_sector(JOURNAL_HEADER_SECTOR, &zero)?;
    }
    let mut record: MetadataRecord = [[0; SECTOR_SIZE]; METADATA_SECTORS as usize];
    read_record(device, METADATA_START_SECTOR, &mut record)?;
    Ok(record)
}

fn write_fresh_volume<B: BlockIo>(
    device: &B,
    total_sectors: u32,
    extent_count: u32,
) -> Result<(), &'static str> {
    let zero: Sector = [0; SECTOR_SIZE];
    for offset in 0..JOURNAL_SECTORS {
        let lba = JOURNAL_START_SECTOR.checked_add(offset).ok_or("io_error")?;
        device.write_sector(lba, &zero)?;
    }
    let entries: Vec<Option<FileEntry>> = alloc::vec![None; MAX_FILES];
    let bitmap: Sector = [0; SECTOR_SIZE];
    let record = encode_metadata(&entries, &bitmap, 0, extent_count, 0);
    write_record(device, METADATA_START_SECTOR, &record)?;
    let superblock = encode_superblock(total_sectors, extent_count);
    device.write_sector(1, &superblock)?;
    device.write_sector(0, &superblock)?;
    Ok(())
}

fn read_record<B: BlockIo>(
    device: &B,
    start: u32,
    record: &mut MetadataRecord,
) -> Result<(), &'static str> {
    for (index, sector) in record.iter_mut().enumerate() {
        let offset = u32::try_from(index).map_err(|_| "io_error")?;
        let lba = start.checked_add(offset).ok_or("io_error")?;
        device.read_sector(lba, sector)?;
    }
    Ok(())
}

fn write_record<B: BlockIo>(
    device: &B,
    start: u32,
    record: &MetadataRecord,
) -> Result<(), &'static str> {
    for (index, sector) in record.iter().enumerate() {
        let offset = u32::try_from(index).map_err(|_| "io_error")?;
        let lba = start.checked_add(offset).ok_or("io_error")?;
        device.write_sector(lba, sector)?;
    }
    Ok(())
}

fn replay_record<B: BlockIo>(
    device: &B,
    start: u32,
    record: &MetadataRecord,
) -> Result<(), &'static str> {
    let mut current: Sector = [0; SECTOR_SIZE];
    for (index, sector) in record.iter().enumerate() {
        let offset = u32::try_from(index).map_err(|_| "io_error")?;
        let lba = start.checked_add(offset).ok_or("io_error")?;
        device.read_sector(lba, &mut current)?;
        if current != *sector {
            device.write_sector(lba, sector)?;
        }
    }
    Ok(())
}

fn write_file_data<B: BlockIo>(
    device: &B,
    extents: &[u16],
    data: &[u8],
) -> Result<(), &'static str> {
    let mut sector: Sector = [0; SECTOR_SIZE];
    let mut data_offset = 0usize;
    for &extent in extents {
        let remaining = data.len().saturating_sub(data_offset);
        if remaining == 0 {
            break;
        }
        let block_start = extent_start_sector(u32::from(extent))?;
        let take = remaining.min(EXTENT_BYTES);
        let mut written = 0usize;
        while written < take {
            let chunk_len = (take - written).min(SECTOR_SIZE);
            sector.fill(0);
            let source = data
                .get(data_offset + written..data_offset + written + chunk_len)
                .ok_or("io_error")?;
            let destination = sector.get_mut(..chunk_len).ok_or("io_error")?;
            destination.copy_from_slice(source);
            let sector_offset = u32::try_from(written / SECTOR_SIZE).map_err(|_| "io_error")?;
            let lba = block_start.checked_add(sector_offset).ok_or("io_error")?;
            device.write_sector(lba, &sector)?;
            written += chunk_len;
        }
        data_offset += take;
    }
    if data_offset != data.len() {
        return Err("no_space");
    }
    Ok(())
}

fn bitmap_is_set(bitmap: &Sector, index: u32) -> bool {
    if index >= MAX_EXTENTS {
        return false;
    }
    let byte_index = (index / 8) as usize;
    let mask = 1u8 << (index % 8);
    bitmap.get(byte_index).is_some_and(|&byte| byte & mask != 0)
}

fn bitmap_set(bitmap: &mut Sector, index: u32) -> Result<(), &'static str> {
    if index >= MAX_EXTENTS {
        return Err("no_space");
    }
    let byte_index = (index / 8) as usize;
    let mask = 1u8 << (index % 8);
    let byte = bitmap.get_mut(byte_index).ok_or("io_error")?;
    *byte |= mask;
    Ok(())
}

fn bitmap_clear(bitmap: &mut Sector, index: u32) -> Result<(), &'static str> {
    if index >= MAX_EXTENTS {
        return Err("corrupt_directory");
    }
    let byte_index = (index / 8) as usize;
    let mask = 1u8 << (index % 8);
    let byte = bitmap.get_mut(byte_index).ok_or("corrupt_directory")?;
    *byte &= !mask;
    Ok(())
}

fn bitmap_take(bitmap: &mut Sector, index: u32) -> bool {
    if !bitmap_is_set(bitmap, index) {
        return false;
    }
    if bitmap_clear(bitmap, index).is_err() {
        return false;
    }
    true
}

fn bitmap_bits_clear_from(bitmap: &Sector, from_bit: u32) -> bool {
    let bytes = (MAX_EXTENTS / 8) as usize;
    if !is_all_zero(bitmap.get(bytes..).unwrap_or(&[])) {
        return false;
    }
    let first_full_byte = ((from_bit + 7) / 8) as usize;
    if first_full_byte < bytes && !is_all_zero(bitmap.get(first_full_byte..bytes).unwrap_or(&[])) {
        return false;
    }
    let partial_bits = from_bit % 8;
    if partial_bits != 0 {
        let byte_index = (from_bit / 8) as usize;
        if let Some(&byte) = bitmap.get(byte_index) {
            let mask = !(((1u16 << partial_bits) - 1) as u8);
            if byte & mask != 0 {
                return false;
            }
        }
    }
    true
}

fn is_blank_superblock(sector: &Sector) -> bool {
    sector
        .get(..MAGIC.len())
        .is_some_and(|magic| magic.iter().all(|&byte| byte == 0))
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn crc32_bytes(bytes: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, bytes)
}

fn crc32_sectors(sectors: &[[u8; SECTOR_SIZE]]) -> u32 {
    let mut crc = 0xFFFF_FFFF;
    for sector in sectors {
        crc = crc32_update(crc, sector);
    }
    !crc
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    let mut raw = [0u8; 2];
    if let Some(slice) = bytes.get(offset..offset + 2) {
        raw.copy_from_slice(slice);
    }
    u16::from_le_bytes(raw)
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    if let Some(slice) = bytes.get(offset..offset + 4) {
        raw.copy_from_slice(slice);
    }
    u32::from_le_bytes(raw)
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    if let Some(slice) = bytes.get(offset..offset + 8) {
        raw.copy_from_slice(slice);
    }
    u64::from_le_bytes(raw)
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    if let Some(slice) = bytes.get_mut(offset..offset + 2) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slice) = bytes.get_mut(offset..offset + 4) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    if let Some(slice) = bytes.get_mut(offset..offset + 8) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct MemDisk {
        sectors: RefCell<Vec<Sector>>,
        writes: RefCell<usize>,
        fail_after: RefCell<Option<usize>>,
    }

    impl MemDisk {
        fn new(sector_count: u32) -> Self {
            let count = sector_count as usize;
            Self {
                sectors: RefCell::new(alloc::vec![[0u8; SECTOR_SIZE]; count]),
                writes: RefCell::new(0),
                fail_after: RefCell::new(None),
            }
        }

        fn from_sectors(sectors: Vec<Sector>) -> Self {
            Self {
                sectors: RefCell::new(sectors),
                writes: RefCell::new(0),
                fail_after: RefCell::new(None),
            }
        }

        fn snapshot(&self) -> Vec<Sector> {
            self.sectors.borrow().clone()
        }

        fn set_fail_after(&self, limit: Option<usize>) {
            *self.fail_after.borrow_mut() = limit;
        }

        fn write_count(&self) -> usize {
            *self.writes.borrow()
        }
    }

    impl BlockIo for MemDisk {
        fn capacity_sectors(&self) -> Result<u64, &'static str> {
            u64::try_from(self.sectors.borrow().len()).map_err(|_| "io_error")
        }

        fn read_sector(&self, lba: u32, buf: &mut Sector) -> Result<(), &'static str> {
            let sectors = self.sectors.borrow();
            let source = sectors.get(lba as usize).ok_or("io_error")?;
            *buf = *source;
            Ok(())
        }

        fn write_sector(&self, lba: u32, buf: &Sector) -> Result<(), &'static str> {
            let mut writes = self.writes.borrow_mut();
            if let Some(limit) = *self.fail_after.borrow() {
                if *writes >= limit {
                    return Err("io_error");
                }
            }
            let mut sectors = self.sectors.borrow_mut();
            let destination = sectors.get_mut(lba as usize).ok_or("io_error")?;
            *destination = *buf;
            *writes += 1;
            Ok(())
        }
    }

    fn open_fs(disk: MemDisk) -> Volume<MemDisk> {
        match Volume::open_device(disk) {
            Ok(fs) => fs,
            Err(error) => {
                assert!(false, "open failed: {error}");
                loop {}
            }
        }
    }

    fn ok<T>(result: Result<T, &'static str>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => {
                assert!(false, "unexpected error: {error}");
                loop {}
            }
        }
    }

    fn bytes_of(value: &[u8]) -> Vec<u8> {
        let mut data = Vec::with_capacity(value.len());
        data.extend_from_slice(value);
        data
    }

    #[test]
    fn blank_disk_formats_fresh_v2_layout() {
        let disk = MemDisk::new(MAX_VOLUME_SECTORS);
        let fs = open_fs(disk);
        assert!(fs.list_files().is_empty());
        let sectors = fs.device.snapshot();
        let primary = sectors.get(0).copied().unwrap_or([0; SECTOR_SIZE]);
        let backup = sectors.get(1).copied().unwrap_or([0; SECTOR_SIZE]);
        assert_eq!(primary, backup);
        assert_eq!(primary.get(..8), Some(&MAGIC[..]));
        assert_eq!(le_u32(&primary, SUPERBLOCK_VERSION_OFFSET), 2);
        assert_eq!(
            le_u32(&primary, SUPERBLOCK_TOTAL_SECTORS_OFFSET),
            MAX_VOLUME_SECTORS
        );
        assert_eq!(
            le_u32(&primary, SUPERBLOCK_EXTENT_COUNT_OFFSET),
            (MAX_VOLUME_SECTORS - DATA_START_SECTOR) / EXTENT_SECTORS
        );
        assert_eq!(
            le_u32(&primary, SUPERBLOCK_CRC_OFFSET),
            crc32_bytes(&primary[..SUPERBLOCK_CRC_LEN])
        );
        assert!(is_all_zero(&sectors[2]));
        assert_eq!(
            sectors
                .get(METADATA_START_SECTOR as usize)
                .and_then(|s| s.get(..8)),
            Some(&METADATA_MAGIC[..])
        );
    }

    #[test]
    fn open_handles_blank_and_corrupt_superblocks() {
        let blank_fs = open_fs(MemDisk::new(MAX_VOLUME_SECTORS));
        assert!(blank_fs.list_files().is_empty());
        let blank = MemDisk::from_sectors(blank_fs.device.snapshot());
        let mut garbage = [0u8; SECTOR_SIZE];
        if let Some(slot) = garbage.get_mut(..8) {
            slot.copy_from_slice(b"AUXFS1\0\0");
        }
        assert!(blank.write_sector(0, &garbage).is_ok());
        assert!(blank.write_sector(1, &garbage).is_ok());
        let result = Volume::open_device(blank);
        assert_eq!(result.err(), Some("bad_superblock"));

        let valid = open_fs(MemDisk::new(MAX_VOLUME_SECTORS));
        let mut sectors = valid.device.snapshot();
        if let Some(primary) = sectors.get_mut(0) {
            if let Some(byte) = primary.get_mut(100) {
                *byte ^= 0xFF;
            }
        }
        let repaired = open_fs(MemDisk::from_sectors(sectors));
        let snapshot = repaired.device.snapshot();
        assert_eq!(snapshot.get(0), snapshot.get(1));

        let mut both = valid.device.snapshot();
        for index in 0..2 {
            if let Some(primary) = both.get_mut(index) {
                if let Some(byte) = primary.get_mut(100) {
                    *byte ^= 0xFF;
                }
            }
        }
        let result = Volume::open_device(MemDisk::from_sectors(both));
        assert_eq!(result.err(), Some("bad_superblock"));
    }

    #[test]
    fn write_overwrite_delete_reclaims_extents() {
        let disk = MemDisk::new(MAX_VOLUME_SECTORS);
        let mut fs = open_fs(disk);
        ok(fs.write_file("alpha.txt", b"first"));
        ok(fs.write_file("beta.txt", b"second"));
        assert_eq!(ok(fs.read_file("alpha.txt")), bytes_of(b"first"));
        let alpha_extents = fs
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.name == "alpha.txt")
            .map(|entry| entry.extents.clone())
            .unwrap_or_default();
        let beta_extents = fs
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.name == "beta.txt")
            .map(|entry| entry.extents.clone())
            .unwrap_or_default();
        assert_eq!(alpha_extents, alloc::vec![0u16]);
        assert_eq!(beta_extents, alloc::vec![1u16]);

        ok(fs.write_file("alpha.txt", b"replacement"));
        assert_eq!(ok(fs.read_file("alpha.txt")), bytes_of(b"replacement"));
        let new_alpha_extents = fs
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.name == "alpha.txt")
            .map(|entry| entry.extents.clone())
            .unwrap_or_default();
        assert_eq!(new_alpha_extents, alloc::vec![2u16]);
        assert!(!bitmap_is_set(&fs.bitmap, 0));
        assert!(bitmap_is_set(&fs.bitmap, 1));
        assert!(bitmap_is_set(&fs.bitmap, 2));

        ok(fs.delete_file("alpha.txt"));
        assert!(!bitmap_is_set(&fs.bitmap, 2));
        assert_eq!(ok(fs.read_file("beta.txt")), bytes_of(b"second"));
        ok(fs.write_file("gamma.txt", b"third"));
        let gamma_extents = fs
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.name == "gamma.txt")
            .map(|entry| entry.extents.clone())
            .unwrap_or_default();
        assert_eq!(gamma_extents, alloc::vec![0u16]);

        let reopened = open_fs(MemDisk::from_sectors(fs.device.snapshot()));
        assert_eq!(
            reopened
                .list_files()
                .iter()
                .map(|info| info.name.clone())
                .collect::<Vec<_>>(),
            alloc::vec![String::from("beta.txt"), String::from("gamma.txt")]
        );
        assert_eq!(ok(reopened.read_file("gamma.txt")), bytes_of(b"third"));
    }

    #[test]
    fn large_files_use_bounded_extents_up_to_eight_mebibytes() {
        let disk = MemDisk::new(MAX_VOLUME_SECTORS);
        let mut fs = open_fs(disk);
        let data: Vec<u8> = (0..MAX_FILE_SIZE)
            .map(|index| (index % 251) as u8)
            .collect();
        ok(fs.write_file("apps/desktop.elf", &data));
        let entry = fs
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.name == "apps/desktop.elf");
        assert_eq!(
            entry.map(|entry| entry.extents.len()),
            Some(MAX_FILE_EXTENTS)
        );
        assert_eq!(ok(fs.read_file("apps/desktop.elf")), data);
        let reopened = open_fs(MemDisk::from_sectors(fs.device.snapshot()));
        assert_eq!(ok(reopened.read_file("apps/desktop.elf")), data);

        let too_large = alloc::vec![0u8; MAX_FILE_SIZE + 1];
        assert_eq!(
            reopened_err(fs.write_file("too.bin", &too_large)),
            Some("file_too_large")
        );
        ok(fs.delete_file("apps/desktop.elf"));
        assert!(is_all_zero(&fs.bitmap));
    }

    fn reopened_err(result: Result<(), &'static str>) -> Option<&'static str> {
        result.err()
    }

    #[test]
    fn overwrite_without_free_extents_keeps_old_file() {
        let disk = MemDisk::new(MIN_VOLUME_SECTORS);
        let mut fs = open_fs(disk);
        ok(fs.write_file("one.txt", b"old"));
        assert_eq!(fs.read_file("two.txt").err(), Some("not_found"));
        assert_eq!(fs.write_file("two.txt", b"new").err(), Some("no_space"));
        assert_eq!(
            fs.write_file("one.txt", b"overwrite").err(),
            Some("no_space")
        );
        assert_eq!(ok(fs.read_file("one.txt")), bytes_of(b"old"));
    }

    fn baseline_with_file(content: &[u8]) -> Vec<Sector> {
        let mut fs = open_fs(MemDisk::new(4096));
        ok(fs.write_file("a.txt", content));
        fs.device.snapshot()
    }

    #[test]
    fn crash_points_during_write_are_atomic_or_roll_forward() {
        let baseline = baseline_with_file(b"old");
        let probe_disk = MemDisk::from_sectors(baseline.clone());
        let mut probe = open_fs(probe_disk);
        let old = bytes_of(b"old");
        let new = bytes_of(b"newdata");
        ok(probe.write_file("a.txt", &new));
        let total_writes = probe.device.write_count();
        assert!(total_writes > 2);

        let mut old_seen = 0;
        let mut new_seen = 0;
        for limit in 0..=total_writes {
            let disk = MemDisk::from_sectors(baseline.clone());
            disk.set_fail_after(Some(limit));
            let mut fs = open_fs(disk);
            let result = fs.write_file("a.txt", &new);
            assert!(result.is_err() || result.is_ok());
            let crashed = MemDisk::from_sectors(fs.device.snapshot());
            let recovered = open_fs(crashed);
            let content = ok(recovered.read_file("a.txt"));
            if content == old {
                old_seen += 1;
            } else if content == new {
                new_seen += 1;
            } else {
                assert!(false, "unexpected recovered content");
            }
            assert!(is_all_zero(
                recovered
                    .device
                    .snapshot()
                    .get(JOURNAL_HEADER_SECTOR as usize)
                    .unwrap_or(&[1; SECTOR_SIZE])
            ));
            assert_eq!(
                recovered
                    .list_files()
                    .iter()
                    .map(|info| info.name.clone())
                    .collect::<Vec<_>>(),
                alloc::vec![String::from("a.txt")]
            );
        }
        assert!(old_seen > 0);
        assert!(new_seen > 0);

        // Commit header valid while the home metadata copy is only partially written.
        let disk = MemDisk::from_sectors(baseline.clone());
        disk.set_fail_after(Some(25));
        let mut partial = open_fs(disk);
        ok(partial.write_file("a.txt", &new));
        let crashed = partial.device.snapshot();
        assert!(!is_all_zero(
            crashed
                .get(JOURNAL_HEADER_SECTOR as usize)
                .unwrap_or(&[0; SECTOR_SIZE])
        ));
        let recovered = open_fs(MemDisk::from_sectors(crashed));
        assert_eq!(ok(recovered.read_file("a.txt")), new);
        assert!(is_all_zero(
            recovered
                .device
                .snapshot()
                .get(JOURNAL_HEADER_SECTOR as usize)
                .unwrap_or(&[1; SECTOR_SIZE])
        ));
    }

    #[test]
    fn crash_points_during_delete_are_atomic_or_roll_forward() {
        let baseline = baseline_with_file(b"old");
        let mut probe = open_fs(MemDisk::from_sectors(baseline.clone()));
        ok(probe.delete_file("a.txt"));
        let total_writes = probe.device.write_count();
        assert!(total_writes > 2);

        let mut present_seen = 0;
        let mut absent_seen = 0;
        for limit in 0..=total_writes {
            let disk = MemDisk::from_sectors(baseline.clone());
            disk.set_fail_after(Some(limit));
            let mut fs = open_fs(disk);
            let _ = fs.delete_file("a.txt");
            let recovered = open_fs(MemDisk::from_sectors(fs.device.snapshot()));
            match recovered.read_file("a.txt") {
                Ok(content) => {
                    assert_eq!(content, bytes_of(b"old"));
                    present_seen += 1;
                }
                Err(error) => {
                    assert_eq!(error, "not_found");
                    absent_seen += 1;
                }
            }
            assert!(is_all_zero(
                recovered
                    .device
                    .snapshot()
                    .get(JOURNAL_HEADER_SECTOR as usize)
                    .unwrap_or(&[1; SECTOR_SIZE])
            ));
        }
        assert!(present_seen > 0);
        assert!(absent_seen > 0);
    }

    #[test]
    fn torn_commit_header_rolls_back_and_is_cleared() {
        let baseline = baseline_with_file(b"old");
        let disk = MemDisk::from_sectors(baseline.clone());
        disk.set_fail_after(Some(20));
        let mut partial = open_fs(disk);
        ok(partial.write_file("a.txt", b"newdata"));
        let committed = partial.device.snapshot();
        let valid_commit = committed
            .get(JOURNAL_HEADER_SECTOR as usize)
            .copied()
            .unwrap_or([0; SECTOR_SIZE]);
        assert!(!is_all_zero(&valid_commit));

        let mut torn = baseline;
        if let Some(sector) = torn.get_mut(JOURNAL_HEADER_SECTOR as usize) {
            if let Some(dst) = sector.get_mut(..20) {
                if let Some(src) = valid_commit.get(..20) {
                    dst.copy_from_slice(src);
                }
            }
        }
        let recovered = open_fs(MemDisk::from_sectors(torn));
        assert_eq!(ok(recovered.read_file("a.txt")), bytes_of(b"old"));
        assert!(is_all_zero(
            recovered
                .device
                .snapshot()
                .get(JOURNAL_HEADER_SECTOR as usize)
                .unwrap_or(&[1; SECTOR_SIZE])
        ));
    }

    #[test]
    fn corrupt_directory_and_bitmap_are_rejected() {
        let baseline = baseline_with_file(b"old");
        let mut corrupt_entry = baseline.clone();
        let directory_sector = (METADATA_START_SECTOR + 1) as usize;
        if let Some(sector) = corrupt_entry.get_mut(directory_sector) {
            if let Some(byte) = sector.get_mut(10) {
                *byte ^= 0x5A;
            }
        }
        let result = Volume::open_device(MemDisk::from_sectors(corrupt_entry));
        assert_eq!(result.err(), Some("corrupt_directory"));

        let mut corrupt_bitmap = baseline;
        let bitmap_sector = (METADATA_START_SECTOR + BITMAP_SECTOR as u32) as usize;
        if let Some(sector) = corrupt_bitmap.get_mut(bitmap_sector) {
            if let Some(byte) = sector.get_mut(1) {
                *byte |= 0x01;
            }
        }
        let result = Volume::open_device(MemDisk::from_sectors(corrupt_bitmap));
        assert_eq!(result.err(), Some("corrupt_directory"));
    }

    #[test]
    fn format_resets_volume_and_limits_are_enforced() {
        let mut fs = open_fs(MemDisk::new(4096));
        ok(fs.write_file("a.txt", b"hello"));
        assert_eq!(fs.write_file("", b"x").err(), Some("invalid_name"));
        assert_eq!(
            fs.write_file("bad\u{00e9}name", b"x").err(),
            Some("invalid_name")
        );
        assert_eq!(fs.write_file("bad\0name", b"x").err(), Some("invalid_name"));
        assert_eq!(fs.write_file("bad\nname", b"x").err(), Some("invalid_name"));
        assert_eq!(fs.write_file("bad\tname", b"x").err(), Some("invalid_name"));
        assert_eq!(
            fs.write_file("bad\u{7f}name", b"x").err(),
            Some("invalid_name")
        );
        assert_eq!(
            fs.write_file(&String::from("x").repeat(32), b"x").err(),
            Some("invalid_name")
        );
        ok(fs.format());
        assert!(fs.list_files().is_empty());
        assert!(is_all_zero(&fs.bitmap));
        let reopened = open_fs(MemDisk::from_sectors(fs.device.snapshot()));
        assert!(reopened.list_files().is_empty());
        ok(fs.write_file("after.txt", b"fresh"));
        assert_eq!(ok(fs.read_file("after.txt")), bytes_of(b"fresh"));
    }

    #[test]
    fn printable_name_boundaries_are_accepted() {
        let mut fs = open_fs(MemDisk::new(4096));
        let max_name = "~".repeat(MAX_NAME_LEN);
        ok(fs.write_file(&max_name, b"max"));
        ok(fs.write_file(" ", b"space"));
        assert_eq!(ok(fs.read_file(&max_name)), bytes_of(b"max"));
        assert_eq!(ok(fs.read_file(" ")), bytes_of(b"space"));
    }

    #[test]
    fn decoded_entry_rejects_control_characters() {
        let entry = FileEntry {
            name: String::from("bad\nname"),
            size: 0,
            extents: Vec::new(),
            updated_ticks: 0,
        };
        let mut slot = [0u8; ENTRY_SIZE];
        encode_entry(&mut slot, &entry);
        let mut remaining = [0u8; SECTOR_SIZE];
        assert_eq!(
            decode_entry(&slot, 127, &mut remaining).err(),
            Some("corrupt_directory")
        );
        let valid = FileEntry {
            name: String::from("ok name~"),
            size: 0,
            extents: Vec::new(),
            updated_ticks: 0,
        };
        encode_entry(&mut slot, &valid);
        assert!(decode_entry(&slot, 127, &mut remaining).is_ok());
    }

    #[test]
    fn too_many_files_and_invalid_names_are_bounded() {
        let mut fs = open_fs(MemDisk::new(4096));
        for index in 0..MAX_FILES {
            let name = alloc::format!("f{index}.txt");
            ok(fs.write_file(&name, b""));
        }
        assert_eq!(
            fs.write_file("overflow.txt", b"").err(),
            Some("too_many_files")
        );
    }
}
