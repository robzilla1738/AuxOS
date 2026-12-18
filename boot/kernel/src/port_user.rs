//! Embedded unprivileged PORT userspace ELF loader for the x86-64 Boot Kernel.
//!
//! The ELF is built offline from `runtime/auxos` for the `x86_64-auxos-user` target and linked
//! at `PORT_IMAGE_START`. The kernel validates its ELF64 header and PT_LOAD segments, rejects
//! writable+executable segments, maps each segment page-aligned with its ELF permissions, and
//! returns the entry point for a fresh ring-3 task.

use auxos_kernel_memory::{PAGE_SIZE, PagePermissions};

use crate::memory;
use crate::paging;

/// Page-aligned virtual slot reserved for the PORT user image.
pub(crate) const PORT_IMAGE_START: u64 = 0x4000_0000;
/// Upper bound for the PORT image, below the anonymous heap region.
pub(crate) const PORT_IMAGE_END: u64 = 0x5000_0000;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

#[cfg(feature = "port-runtime")]
static USER_ELF: &[u8] = include_bytes!(env!("AUXOS_PORT_USER_ELF"));

#[cfg(feature = "surface-runtime")]
static SURFACE_ELF: &[u8] = include_bytes!(env!("AUXOS_SURFACE_USER_ELF"));

/// Embedded PORT user ELF bytes compiled into the kernel image.
#[cfg(feature = "port-runtime")]
pub(crate) fn user_elf() -> &'static [u8] {
    USER_ELF
}

/// Embedded SURFACE grant inspector user ELF bytes compiled into the kernel image.
#[cfg(feature = "surface-runtime")]
pub(crate) fn surface_elf() -> &'static [u8] {
    SURFACE_ELF
}

#[cfg(feature = "vm-preview")]
static VM_PREVIEW_ELF: &[u8] = include_bytes!(env!("AUXOS_VM_USER_ELF"));

/// Embedded VM desktop preview user ELF bytes compiled into the kernel image.
#[cfg(feature = "vm-preview")]
pub(crate) fn vm_elf() -> &'static [u8] {
    VM_PREVIEW_ELF
}

/// Structured ELF validation or mapping failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortLoadError {
    BadMagic,
    BadHeader,
    BadProgramHeader,
    SegmentOutOfRange,
    WritableAndExecutable,
    Overlap,
    EntryNotExecutable,
    Frame,
    Paging,
}

impl PortLoadError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::BadMagic => "bad_magic",
            Self::BadHeader => "bad_header",
            Self::BadProgramHeader => "bad_program_header",
            Self::SegmentOutOfRange => "segment_out_of_range",
            Self::WritableAndExecutable => "writable_and_executable",
            Self::Overlap => "segment_overlap",
            Self::EntryNotExecutable => "entry_not_executable",
            Self::Frame => "frame",
            Self::Paging => "paging",
        }
    }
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

fn align_up(value: u64, align: u64) -> Option<u64> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

fn permissions(flags: u32) -> Option<PagePermissions> {
    if flags & PF_R == 0 {
        return None;
    }
    if flags & PF_W != 0 && flags & PF_X != 0 {
        return None;
    }
    if flags & PF_W != 0 {
        Some(PagePermissions::USER_DATA)
    } else if flags & PF_X != 0 {
        Some(PagePermissions::USER_EXECUTE)
    } else {
        Some(PagePermissions::USER_READ)
    }
}

/// Random-access byte source for an ELF image (embedded slice or AuxFS file).
pub(crate) trait ElfSource {
    /// Total image length in bytes.
    fn size(&self) -> usize;
    /// Copy `out.len()` bytes starting at `offset`; returns false on any out-of-range read.
    fn read_at(&self, offset: usize, out: &mut [u8]) -> bool;
}

struct SliceSource<'a>(&'a [u8]);

impl ElfSource for SliceSource<'_> {
    fn size(&self) -> usize {
        self.0.len()
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(out.len()) else {
            return false;
        };
        let Some(src) = self.0.get(offset..end) else {
            return false;
        };
        out.copy_from_slice(src);
        true
    }
}

fn map_segment<S: ElfSource + ?Sized>(
    pml4: u64,
    source: &S,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    perms: PagePermissions,
) -> Result<(), PortLoadError> {
    let file_end = p_offset
        .checked_add(p_filesz)
        .ok_or(PortLoadError::SegmentOutOfRange)?;
    if file_end > source.size() as u64 || p_filesz > p_memsz {
        return Err(PortLoadError::SegmentOutOfRange);
    }
    let code_start = p_vaddr.max(PORT_IMAGE_START);
    if !p_vaddr.is_multiple_of(PAGE_SIZE) || p_vaddr != code_start {
        return Err(PortLoadError::SegmentOutOfRange);
    }
    let end = p_vaddr
        .checked_add(p_memsz)
        .ok_or(PortLoadError::SegmentOutOfRange)?;
    let map_end = align_up(end, PAGE_SIZE).ok_or(PortLoadError::SegmentOutOfRange)?;
    if map_end > PORT_IMAGE_END {
        return Err(PortLoadError::SegmentOutOfRange);
    }
    let file_segment_end = p_vaddr
        .checked_add(p_filesz)
        .ok_or(PortLoadError::SegmentOutOfRange)?;

    let mut page = p_vaddr;
    while page < map_end {
        if paging::lookup_mapping(pml4, page).is_some() {
            return Err(PortLoadError::Overlap);
        }
        let frame = memory::alloc_frame().map_err(|_| PortLoadError::Frame)?;
        let copy_start = page.max(p_vaddr);
        let copy_end = page
            .checked_add(PAGE_SIZE)
            .ok_or(PortLoadError::SegmentOutOfRange)?
            .min(file_segment_end);
        if copy_end > copy_start {
            let src_offset = p_offset
                .checked_add(copy_start - p_vaddr)
                .ok_or(PortLoadError::SegmentOutOfRange)?;
            let Ok(src_offset) = usize::try_from(src_offset) else {
                let _ = memory::free_frame(frame);
                return Err(PortLoadError::SegmentOutOfRange);
            };
            let copy_len = (copy_end - copy_start) as usize;
            let dst_offset = (copy_start - page) as usize;
            let dst = memory::phys_to_virt(frame).wrapping_add(dst_offset as u64) as *mut u8;
            // SAFETY: `frame` is a freshly allocated zeroed 4 KiB page owned by this loader;
            // `dst_offset + copy_len <= PAGE_SIZE`, so the region stays inside that page and
            // is valid for writes during this copy.
            let dst_slice = unsafe { core::slice::from_raw_parts_mut(dst, copy_len) };
            if !source.read_at(src_offset, dst_slice) {
                let _ = memory::free_frame(frame);
                return Err(PortLoadError::SegmentOutOfRange);
            }
        }
        if paging::map_user_page(pml4, page, frame, perms).is_err() {
            let _ = memory::free_frame(frame);
            return Err(PortLoadError::Paging);
        }
        page = page
            .checked_add(PAGE_SIZE)
            .ok_or(PortLoadError::SegmentOutOfRange)?;
    }
    Ok(())
}

/// Validate and map every PT_LOAD segment of `source` into `pml4`, returning the ELF entry.
pub(crate) fn load_from_source<S: ElfSource + ?Sized>(
    pml4: u64,
    source: &S,
) -> Result<u64, PortLoadError> {
    let mut header = [0u8; 64];
    if !source.read_at(0, &mut header) {
        return Err(PortLoadError::BadHeader);
    }
    if header.get(..4) != Some(&[0x7f, b'E', b'L', b'F']) {
        return Err(PortLoadError::BadMagic);
    }
    if header[4] != 2 || header[5] != 1 || header[6] != 1 {
        return Err(PortLoadError::BadHeader);
    }
    if read_u16(&header, 16) != Some(2) || read_u16(&header, 18) != Some(62) {
        return Err(PortLoadError::BadHeader);
    }
    if read_u32(&header, 20) != Some(1) {
        return Err(PortLoadError::BadHeader);
    }
    let entry = read_u64(&header, 24).ok_or(PortLoadError::BadHeader)?;
    let phoff = read_u64(&header, 32).ok_or(PortLoadError::BadHeader)?;
    let phentsize = u64::from(read_u16(&header, 54).ok_or(PortLoadError::BadHeader)?);
    let phnum = u64::from(read_u16(&header, 56).ok_or(PortLoadError::BadHeader)?);
    if phentsize < 56 || phnum == 0 || phnum > 32 {
        return Err(PortLoadError::BadHeader);
    }
    let table_len = phentsize
        .checked_mul(phnum)
        .ok_or(PortLoadError::BadHeader)?;
    let table_end = phoff
        .checked_add(table_len)
        .ok_or(PortLoadError::BadHeader)?;
    if table_end > source.size() as u64 {
        return Err(PortLoadError::BadHeader);
    }

    let mut entry_executable = false;
    for index in 0..phnum {
        let offset = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .ok_or(PortLoadError::BadHeader)?,
            )
            .ok_or(PortLoadError::BadHeader)?;
        let Ok(offset) = usize::try_from(offset) else {
            return Err(PortLoadError::BadProgramHeader);
        };
        let mut ph = [0u8; 56];
        if !source.read_at(offset, &mut ph) {
            return Err(PortLoadError::BadProgramHeader);
        }
        let p_type = read_u32(&ph, 0).ok_or(PortLoadError::BadProgramHeader)?;
        let p_flags = read_u32(&ph, 4).ok_or(PortLoadError::BadProgramHeader)?;
        let p_offset = read_u64(&ph, 8).ok_or(PortLoadError::BadProgramHeader)?;
        let p_vaddr = read_u64(&ph, 16).ok_or(PortLoadError::BadProgramHeader)?;
        let p_filesz = read_u64(&ph, 32).ok_or(PortLoadError::BadProgramHeader)?;
        let p_memsz = read_u64(&ph, 40).ok_or(PortLoadError::BadProgramHeader)?;
        if p_type != PT_LOAD || p_memsz == 0 {
            continue;
        }
        if p_flags & PF_W != 0 && p_flags & PF_X != 0 {
            return Err(PortLoadError::WritableAndExecutable);
        }
        let perms = permissions(p_flags).ok_or(PortLoadError::BadProgramHeader)?;
        if !p_offset.is_multiple_of(PAGE_SIZE) {
            return Err(PortLoadError::SegmentOutOfRange);
        }
        let seg_end = p_vaddr
            .checked_add(p_memsz)
            .ok_or(PortLoadError::SegmentOutOfRange)?;
        if p_flags & PF_X != 0 && entry >= p_vaddr && entry < seg_end {
            entry_executable = true;
        }
        map_segment(pml4, source, p_offset, p_vaddr, p_filesz, p_memsz, perms)?;
    }
    if !entry_executable {
        return Err(PortLoadError::EntryNotExecutable);
    }
    Ok(entry)
}

/// Validate and map every PT_LOAD segment of `elf` into `pml4`, returning the ELF entry point.
pub(crate) fn load_into(pml4: u64, elf: &[u8]) -> Result<u64, PortLoadError> {
    let source = SliceSource(elf);
    load_from_source(pml4, &source)
}
