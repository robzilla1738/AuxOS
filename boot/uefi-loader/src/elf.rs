//! Strict zero-unsafe ELF64 `PT_LOAD` parser for loading the AuxOS freestanding kernel.

use auxos_boot_handoff::PAGE_SIZE;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const MIN_LOAD_ADDR: u64 = 0x0010_0000; // Above 1 MiB legacy low memory
pub(crate) const MAX_LOAD_SEGMENTS: usize = 16;

#[derive(Clone, Copy)]
pub(crate) struct LoadSegment {
    pub(crate) file_offset: usize,
    pub(crate) file_size: usize,
    pub(crate) phys_addr: u64,
    pub(crate) mem_size: u64,
    pub(crate) is_writable: bool,
}

impl LoadSegment {
    const fn empty() -> Self {
        Self {
            file_offset: 0,
            file_size: 0,
            phys_addr: 0,
            mem_size: 0,
            is_writable: false,
        }
    }
}

pub(crate) struct ParsedKernelElf {
    pub(crate) entry_point: u64,
    pub(crate) phys_base: u64,
    pub(crate) phys_size: u64,
    /// Contiguous loaded span of non-writable (`!PF_W`) segments (`.text` + `.rodata`).
    pub(crate) immutable_base: u64,
    pub(crate) immutable_size: u64,
    pub(crate) segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    pub(crate) segment_count: usize,
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let slice = bytes.get(offset..offset + 2).ok_or("elf_truncated_u16")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    let slice = bytes.get(offset..offset + 4).ok_or("elf_truncated_u32")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, &'static str> {
    let slice = bytes.get(offset..offset + 8).ok_or("elf_truncated_u64")?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn align_down(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

fn align_up(addr: u64) -> Result<u64, &'static str> {
    addr.checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or("elf_align_overflow")
}

pub(crate) fn parse_kernel_elf(bytes: &[u8]) -> Result<ParsedKernelElf, &'static str> {
    if bytes.len() < 64 {
        return Err("elf_too_small");
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err("elf_bad_magic");
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB || bytes[6] != EV_CURRENT {
        return Err("elf_unsupported_ident");
    }
    if read_u16(bytes, 16)? != ET_EXEC || read_u16(bytes, 18)? != EM_X86_64 {
        return Err("elf_not_x86_64_exec");
    }

    let entry_point = read_u64(bytes, 24)?;
    let phoff = read_u64(bytes, 32)? as usize;
    let phentsize = read_u16(bytes, 54)? as usize;
    let phnum = read_u16(bytes, 56)? as usize;

    if phentsize < 56 || phnum == 0 {
        return Err("elf_invalid_phdr_table");
    }
    let ph_table_end = phoff
        .checked_add(
            phentsize
                .checked_mul(phnum)
                .ok_or("elf_phdr_size_overflow")?,
        )
        .ok_or("elf_phdr_end_overflow")?;
    if ph_table_end > bytes.len() {
        return Err("elf_phdr_out_of_bounds");
    }

    let mut segments = [LoadSegment::empty(); MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut min_base = u64::MAX;
    let mut max_end = 0u64;
    let mut entry_in_exec_filesz = false;

    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32(bytes, base)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32(bytes, base + 4)?;
        let p_offset = read_u64(bytes, base + 8)?;
        let p_vaddr = read_u64(bytes, base + 16)?;
        let p_paddr = read_u64(bytes, base + 24)?;
        let p_filesz = read_u64(bytes, base + 32)?;
        let p_memsz = read_u64(bytes, base + 40)?;

        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz || p_paddr != p_vaddr || p_paddr < MIN_LOAD_ADDR {
            return Err("elf_invalid_segment_layout");
        }
        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or("elf_segment_file_overflow")?;
        if file_end as usize > bytes.len() {
            return Err("elf_segment_out_of_bounds");
        }
        let seg_end = p_paddr
            .checked_add(p_memsz)
            .ok_or("elf_segment_mem_overflow")?;
        let seg_file_end = p_paddr
            .checked_add(p_filesz)
            .ok_or("elf_segment_file_mem_overflow")?;
        if segment_count >= MAX_LOAD_SEGMENTS {
            return Err("elf_too_many_load_segments");
        }

        // Reject overlapping physical PT_LOAD ranges.
        for existing in &segments[..segment_count] {
            let existing_end = existing.phys_addr + existing.mem_size;
            if p_paddr < existing_end && existing.phys_addr < seg_end {
                return Err("elf_overlapping_load_segments");
            }
        }

        // Entry point must reside in initialized file bytes (`p_filesz`) of an executable segment.
        if (p_flags & PF_X) != 0 && entry_point >= p_paddr && entry_point < seg_file_end {
            entry_in_exec_filesz = true;
        }

        let aligned_start = align_down(p_paddr);
        let aligned_end = align_up(seg_end)?;
        if aligned_start < min_base {
            min_base = aligned_start;
        }
        if aligned_end > max_end {
            max_end = aligned_end;
        }

        segments[segment_count] = LoadSegment {
            file_offset: p_offset as usize,
            file_size: p_filesz as usize,
            phys_addr: p_paddr,
            mem_size: p_memsz,
            is_writable: (p_flags & PF_W) != 0,
        };
        segment_count += 1;
    }

    if segment_count == 0 || !entry_in_exec_filesz || max_end <= min_base {
        return Err("elf_no_valid_entry_segment");
    }

    // Verify all non-writable (`!PF_W`, i.e. `.text` + `.rodata`) segments form one
    // contiguous page-aligned immutable span starting at `phys_base`.
    let mut imm_base = u64::MAX;
    let mut imm_end = 0u64;
    let mut imm_total_bytes = 0u64;
    for seg in &segments[..segment_count] {
        if seg.is_writable {
            continue;
        }
        if !seg.phys_addr.is_multiple_of(PAGE_SIZE) || !seg.mem_size.is_multiple_of(PAGE_SIZE) {
            return Err("elf_unaligned_immutable_segment");
        }
        let seg_end = seg.phys_addr + seg.mem_size;
        if seg.phys_addr < imm_base {
            imm_base = seg.phys_addr;
        }
        if seg_end > imm_end {
            imm_end = seg_end;
        }
        imm_total_bytes += seg.mem_size;
    }
    if imm_total_bytes == 0 || imm_base != min_base || imm_end - imm_base != imm_total_bytes {
        return Err("elf_noncontiguous_immutable_segments");
    }

    Ok(ParsedKernelElf {
        entry_point,
        phys_base: min_base,
        phys_size: max_end - min_base,
        immutable_base: imm_base,
        immutable_size: imm_total_bytes,
        segments,
        segment_count,
    })
}
