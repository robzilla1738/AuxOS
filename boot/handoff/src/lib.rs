//! Versioned `#![no_std]` UEFI-to-kernel boot handoff ABI for AuxOS.
//!
//! All raw wire structs are `#[repr(C)]` with zero implicit padding and raw integer
//! discriminants so untrusted loader bytes can be validated without undefined behavior.

#![cfg_attr(not(test), no_std)]

pub mod sha256;

use core::mem::{align_of, size_of};
use sha256::Sha256;

/// Magic header identifying an AuxOS boot handoff block (`AUXOSBT0`).
pub const BOOT_HANDOFF_MAGIC: [u8; 8] = *b"AUXOSBT0";

/// Current supported `BootHandoff` ABI version.
pub const BOOT_HANDOFF_ABI_VERSION: u32 = 1;

/// Architectural 4 KiB physical page size.
pub const PAGE_SIZE: u64 = 4096;

/// Hard upper bound on physical memory map descriptors to bound validation work.
pub const MAX_MEMORY_REGIONS: usize = 512;

/// Flag bit indicating `rsdp_addr` holds a valid ACPI RSDP physical address.
pub const HANDOFF_FLAG_HAS_RSDP: u32 = 1 << 0;

/// Flag bit indicating `framebuffer` holds a valid linear framebuffer descriptor.
pub const HANDOFF_FLAG_HAS_FRAMEBUFFER: u32 = 1 << 1;

/// Bitmask of all defined flags for ABI version 1.
pub const HANDOFF_KNOWN_FLAGS: u32 = HANDOFF_FLAG_HAS_RSDP | HANDOFF_FLAG_HAS_FRAMEBUFFER;

const MEASUREMENT_DOMAIN: &[u8] = b"AUXOS-BOOT-MEASUREMENT-V1\0";

/// Physical memory region classification in the boot memory map.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryRegionKind {
    Usable = 1,
    AcpiReclaimable = 2,
    Reserved = 3,
    KernelAndModules = 4,
    Framebuffer = 5,
    BootloaderReclaimable = 6,
}

impl MemoryRegionKind {
    pub const fn try_from_raw(raw: u32) -> Result<Self, HandoffError> {
        match raw {
            1 => Ok(Self::Usable),
            2 => Ok(Self::AcpiReclaimable),
            3 => Ok(Self::Reserved),
            4 => Ok(Self::KernelAndModules),
            5 => Ok(Self::Framebuffer),
            6 => Ok(Self::BootloaderReclaimable),
            _ => Err(HandoffError::InvalidRegionKind),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usable => "usable",
            Self::AcpiReclaimable => "acpi_reclaimable",
            Self::Reserved => "reserved",
            Self::KernelAndModules => "kernel_and_modules",
            Self::Framebuffer => "framebuffer",
            Self::BootloaderReclaimable => "bootloader_reclaimable",
        }
    }
}

/// Linear framebuffer pixel layout.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    None = 0,
    Rgb888 = 1,
    Bgr888 = 2,
}

impl PixelFormat {
    pub const fn try_from_raw(raw: u32) -> Result<Self, HandoffError> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Rgb888),
            2 => Ok(Self::Bgr888),
            _ => Err(HandoffError::InvalidFramebuffer),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Rgb888 => "rgb888",
            Self::Bgr888 => "bgr888",
        }
    }
}

/// Single physical memory region descriptor (`#[repr(C)]`, 24 bytes, zero padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    pub length: u64,
    pub kind_raw: u32,
    pub reserved: u32,
}

impl MemoryRegion {
    pub const fn new(base: u64, length: u64, kind: MemoryRegionKind) -> Self {
        Self {
            base,
            length,
            kind_raw: kind as u32,
            reserved: 0,
        }
    }

    pub const fn kind(&self) -> Result<MemoryRegionKind, HandoffError> {
        MemoryRegionKind::try_from_raw(self.kind_raw)
    }
}

/// Optional UEFI GOP linear framebuffer descriptor (`#[repr(C)]`, 32 bytes, zero padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format_raw: u32,
}

impl FramebufferInfo {
    pub const fn empty() -> Self {
        Self {
            base: 0,
            size: 0,
            width: 0,
            height: 0,
            stride_pixels: 0,
            pixel_format_raw: PixelFormat::None as u32,
        }
    }

    pub const fn pixel_format(&self) -> Result<PixelFormat, HandoffError> {
        PixelFormat::try_from_raw(self.pixel_format_raw)
    }
}

/// Versioned UEFI-to-kernel boot handoff ABI (`#[repr(C)]`, 256 bytes, zero padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootHandoff {
    pub magic: [u8; 8],
    pub abi_version: u32,
    pub total_size: u32,
    pub flags: u32,
    pub reserved0: u32,
    pub memory_map_ptr: u64,
    pub memory_map_len: u32,
    pub memory_map_entry_size: u32,
    pub rsdp_addr: u64,
    pub kernel_phys_base: u64,
    pub kernel_phys_size: u64,
    pub framebuffer: FramebufferInfo,
    /// SHA-256 of raw `\EFI\AUXOS\KERNEL.ELF` file bytes read by the loader.
    pub kernel_sha256: [u8; 32],
    /// SHA-256 of the loaded immutable kernel image bytes (`.text` + `.rodata`),
    /// independently recomputed and checked by the kernel against live memory.
    pub kernel_loaded_sha256: [u8; 32],
    /// Canonical boot measurement over kernel ELF digest, loaded immutable digest,
    /// handoff header metadata, and memory map digest.
    pub boot_measurement: [u8; 32],
    /// SHA-256 over the canonical serialized `MemoryRegion` table.
    pub memory_map_checksum: [u8; 32],
    /// SHA-256 over all preceding header fields; checked strictly before dereferencing
    /// `memory_map_ptr`.
    pub header_checksum: [u8; 32],
}

// Compile-time ABI layout invariants so wire size or alignment can never drift silently.
const _: () = assert!(size_of::<MemoryRegion>() == 24);
const _: () = assert!(align_of::<MemoryRegion>() == 8);
const _: () = assert!(size_of::<FramebufferInfo>() == 32);
const _: () = assert!(align_of::<FramebufferInfo>() == 8);
const _: () = assert!(size_of::<BootHandoff>() == 256);
const _: () = assert!(align_of::<BootHandoff>() == 8);

/// Structured handoff rejection errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffError {
    BadMagic,
    UnsupportedVersion,
    ChecksumMismatch,
    MeasurementMismatch,
    EmptyMemoryMap,
    TooManyRegions,
    OverlappingRegions,
    UnalignedPointer,
    UnalignedRegion,
    NullPointer,
    SizeMismatch,
    InvalidFlags,
    ReservedFieldNonZero,
    InvalidRegionKind,
    InvalidFramebuffer,
    EmptyRegion,
    RegionOverflow,
    KernelOverlap,
    KernelLayoutMismatch,
}

impl HandoffError {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::BadMagic => "bad_magic",
            Self::UnsupportedVersion => "unsupported_version",
            Self::ChecksumMismatch => "checksum_mismatch",
            Self::MeasurementMismatch => "measurement_mismatch",
            Self::EmptyMemoryMap => "empty_memory_map",
            Self::TooManyRegions => "too_many_regions",
            Self::OverlappingRegions => "overlapping_regions",
            Self::UnalignedPointer => "unaligned_pointer",
            Self::UnalignedRegion => "unaligned_region",
            Self::NullPointer => "null_pointer",
            Self::SizeMismatch => "size_mismatch",
            Self::InvalidFlags => "invalid_flags",
            Self::ReservedFieldNonZero => "reserved_field_nonzero",
            Self::InvalidRegionKind => "invalid_region_kind",
            Self::InvalidFramebuffer => "invalid_framebuffer",
            Self::EmptyRegion => "empty_region",
            Self::RegionOverflow => "region_overflow",
            Self::KernelOverlap => "kernel_overlap",
            Self::KernelLayoutMismatch => "kernel_layout_mismatch",
        }
    }
}

/// Aggregated physical memory accounting returned by handoff validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySummary {
    pub region_count: usize,
    pub usable_regions: usize,
    pub total_bytes: u64,
    pub usable_bytes: u64,
    pub acpi_reclaimable_bytes: u64,
    pub reserved_bytes: u64,
    pub kernel_and_modules_bytes: u64,
    pub framebuffer_bytes: u64,
    pub bootloader_reclaimable_bytes: u64,
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

impl BootHandoff {
    /// Compute canonical SHA-256 over a physical memory region table.
    pub fn compute_memory_map_checksum(regions: &[MemoryRegion]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for region in regions {
            hasher.update(&region.base.to_le_bytes());
            hasher.update(&region.length.to_le_bytes());
            hasher.update(&region.kind_raw.to_le_bytes());
            hasher.update(&region.reserved.to_le_bytes());
        }
        hasher.finalize()
    }

    /// Compute the deterministic boot measurement digest binding the kernel ELF digest,
    /// loaded `.text`+`.rodata` digest, handoff metadata, and physical memory map digest.
    pub fn compute_boot_measurement(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(MEASUREMENT_DOMAIN);
        hasher.update(&self.kernel_sha256);
        hasher.update(&self.kernel_loaded_sha256);
        hasher.update(&self.abi_version.to_le_bytes());
        hasher.update(&self.flags.to_le_bytes());
        hasher.update(&self.rsdp_addr.to_le_bytes());
        hasher.update(&self.kernel_phys_base.to_le_bytes());
        hasher.update(&self.kernel_phys_size.to_le_bytes());
        hasher.update(&self.framebuffer.base.to_le_bytes());
        hasher.update(&self.framebuffer.size.to_le_bytes());
        hasher.update(&self.framebuffer.width.to_le_bytes());
        hasher.update(&self.framebuffer.height.to_le_bytes());
        hasher.update(&self.framebuffer.stride_pixels.to_le_bytes());
        hasher.update(&self.framebuffer.pixel_format_raw.to_le_bytes());
        hasher.update(&self.memory_map_checksum);
        hasher.finalize()
    }

    /// Compute canonical SHA-256 over all header fields preceding `header_checksum`.
    pub fn compute_header_checksum(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.magic);
        hasher.update(&self.abi_version.to_le_bytes());
        hasher.update(&self.total_size.to_le_bytes());
        hasher.update(&self.flags.to_le_bytes());
        hasher.update(&self.reserved0.to_le_bytes());
        hasher.update(&self.memory_map_ptr.to_le_bytes());
        hasher.update(&self.memory_map_len.to_le_bytes());
        hasher.update(&self.memory_map_entry_size.to_le_bytes());
        hasher.update(&self.rsdp_addr.to_le_bytes());
        hasher.update(&self.kernel_phys_base.to_le_bytes());
        hasher.update(&self.kernel_phys_size.to_le_bytes());
        hasher.update(&self.framebuffer.base.to_le_bytes());
        hasher.update(&self.framebuffer.size.to_le_bytes());
        hasher.update(&self.framebuffer.width.to_le_bytes());
        hasher.update(&self.framebuffer.height.to_le_bytes());
        hasher.update(&self.framebuffer.stride_pixels.to_le_bytes());
        hasher.update(&self.framebuffer.pixel_format_raw.to_le_bytes());
        hasher.update(&self.kernel_sha256);
        hasher.update(&self.kernel_loaded_sha256);
        hasher.update(&self.boot_measurement);
        hasher.update(&self.memory_map_checksum);
        hasher.finalize()
    }

    /// Populate `memory_map_checksum`, `boot_measurement`, and `header_checksum` in order.
    pub fn finalize_checksums(&mut self, regions: &[MemoryRegion]) {
        self.memory_map_checksum = Self::compute_memory_map_checksum(regions);
        self.boot_measurement = self.compute_boot_measurement();
        self.header_checksum = self.compute_header_checksum();
    }
}

/// Validate only the `BootHandoff` header fields without dereferencing `memory_map_ptr`.
pub fn validate_header(handoff: &BootHandoff) -> Result<(), HandoffError> {
    if handoff.magic != BOOT_HANDOFF_MAGIC {
        return Err(HandoffError::BadMagic);
    }
    if handoff.abi_version != BOOT_HANDOFF_ABI_VERSION {
        return Err(HandoffError::UnsupportedVersion);
    }
    if handoff.total_size as usize != size_of::<BootHandoff>() {
        return Err(HandoffError::SizeMismatch);
    }
    if handoff.reserved0 != 0 {
        return Err(HandoffError::ReservedFieldNonZero);
    }
    if (handoff.flags & !HANDOFF_KNOWN_FLAGS) != 0 {
        return Err(HandoffError::InvalidFlags);
    }
    if handoff.header_checksum != handoff.compute_header_checksum() {
        return Err(HandoffError::ChecksumMismatch);
    }
    if handoff.boot_measurement != handoff.compute_boot_measurement() {
        return Err(HandoffError::MeasurementMismatch);
    }
    if handoff.memory_map_len == 0 {
        return Err(HandoffError::EmptyMemoryMap);
    }
    if handoff.memory_map_len as usize > MAX_MEMORY_REGIONS {
        return Err(HandoffError::TooManyRegions);
    }
    if handoff.memory_map_entry_size as usize != size_of::<MemoryRegion>() {
        return Err(HandoffError::SizeMismatch);
    }
    if handoff.memory_map_ptr == 0 {
        return Err(HandoffError::NullPointer);
    }
    if !handoff
        .memory_map_ptr
        .is_multiple_of(align_of::<MemoryRegion>() as u64)
    {
        return Err(HandoffError::UnalignedPointer);
    }
    let map_bytes = (handoff.memory_map_len as u64)
        .checked_mul(handoff.memory_map_entry_size as u64)
        .ok_or(HandoffError::RegionOverflow)?;
    if handoff.memory_map_ptr.checked_add(map_bytes).is_none() {
        return Err(HandoffError::RegionOverflow);
    }

    if handoff.kernel_phys_size == 0
        || !handoff.kernel_phys_base.is_multiple_of(PAGE_SIZE)
        || !handoff.kernel_phys_size.is_multiple_of(PAGE_SIZE)
    {
        return Err(HandoffError::UnalignedRegion);
    }
    if handoff
        .kernel_phys_base
        .checked_add(handoff.kernel_phys_size)
        .is_none()
    {
        return Err(HandoffError::RegionOverflow);
    }

    let has_rsdp = (handoff.flags & HANDOFF_FLAG_HAS_RSDP) != 0;
    if has_rsdp != (handoff.rsdp_addr != 0) {
        return Err(HandoffError::InvalidFlags);
    }

    validate_framebuffer(handoff)?;
    Ok(())
}

fn validate_framebuffer(handoff: &BootHandoff) -> Result<(), HandoffError> {
    let fb = &handoff.framebuffer;
    let has_fb = (handoff.flags & HANDOFF_FLAG_HAS_FRAMEBUFFER) != 0;
    if !has_fb {
        if fb != &FramebufferInfo::empty() {
            return Err(HandoffError::InvalidFramebuffer);
        }
        return Ok(());
    }

    let format = fb.pixel_format()?;
    if format == PixelFormat::None || fb.base == 0 || fb.width == 0 || fb.height == 0 {
        return Err(HandoffError::InvalidFramebuffer);
    }
    if fb.stride_pixels < fb.width {
        return Err(HandoffError::InvalidFramebuffer);
    }
    let required_bytes = (fb.stride_pixels as u64)
        .checked_mul(fb.height as u64)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(HandoffError::InvalidFramebuffer)?;
    if fb.size < required_bytes {
        return Err(HandoffError::InvalidFramebuffer);
    }
    if fb.base.checked_add(fb.size).is_none() {
        return Err(HandoffError::InvalidFramebuffer);
    }
    Ok(())
}

/// Pure safe validation of a `BootHandoff` header together with its memory map slice.
pub fn validate(
    handoff: &BootHandoff,
    regions: &[MemoryRegion],
) -> Result<MemorySummary, HandoffError> {
    validate_header(handoff)?;

    if regions.len() != handoff.memory_map_len as usize {
        return Err(HandoffError::SizeMismatch);
    }
    if BootHandoff::compute_memory_map_checksum(regions) != handoff.memory_map_checksum {
        return Err(HandoffError::ChecksumMismatch);
    }

    let mut summary = MemorySummary {
        region_count: regions.len(),
        usable_regions: 0,
        total_bytes: 0,
        usable_bytes: 0,
        acpi_reclaimable_bytes: 0,
        reserved_bytes: 0,
        kernel_and_modules_bytes: 0,
        framebuffer_bytes: 0,
        bootloader_reclaimable_bytes: 0,
    };

    for (i, region) in regions.iter().enumerate() {
        if region.reserved != 0 {
            return Err(HandoffError::ReservedFieldNonZero);
        }
        let kind = region.kind()?;
        if region.length == 0 {
            return Err(HandoffError::EmptyRegion);
        }
        if !region.base.is_multiple_of(PAGE_SIZE) || !region.length.is_multiple_of(PAGE_SIZE) {
            return Err(HandoffError::UnalignedRegion);
        }
        let end = region
            .base
            .checked_add(region.length)
            .ok_or(HandoffError::RegionOverflow)?;

        for other in &regions[..i] {
            let other_end = other.base + other.length;
            if ranges_overlap(region.base, end, other.base, other_end) {
                return Err(HandoffError::OverlappingRegions);
            }
        }

        summary.total_bytes = summary
            .total_bytes
            .checked_add(region.length)
            .ok_or(HandoffError::RegionOverflow)?;
        match kind {
            MemoryRegionKind::Usable => {
                summary.usable_regions += 1;
                summary.usable_bytes += region.length;
            }
            MemoryRegionKind::AcpiReclaimable => summary.acpi_reclaimable_bytes += region.length,
            MemoryRegionKind::Reserved => summary.reserved_bytes += region.length,
            MemoryRegionKind::KernelAndModules => summary.kernel_and_modules_bytes += region.length,
            MemoryRegionKind::Framebuffer => summary.framebuffer_bytes += region.length,
            MemoryRegionKind::BootloaderReclaimable => {
                summary.bootloader_reclaimable_bytes += region.length;
            }
        }
    }

    Ok(summary)
}

/// Verify that the loader-reported kernel span, handoff buffers, and `KernelAndModules`
/// memory map coverage agree with the running kernel's linker bounds `[kernel_start, kernel_end)`.
pub fn validate_kernel_placement(
    handoff: &BootHandoff,
    handoff_addr: u64,
    regions: &[MemoryRegion],
    kernel_start: u64,
    kernel_end: u64,
) -> Result<(), HandoffError> {
    if kernel_end <= kernel_start
        || !kernel_start.is_multiple_of(PAGE_SIZE)
        || !kernel_end.is_multiple_of(PAGE_SIZE)
    {
        return Err(HandoffError::KernelLayoutMismatch);
    }

    let handoff_end = handoff_addr
        .checked_add(size_of::<BootHandoff>() as u64)
        .ok_or(HandoffError::RegionOverflow)?;
    if ranges_overlap(handoff_addr, handoff_end, kernel_start, kernel_end) {
        return Err(HandoffError::KernelOverlap);
    }

    let map_bytes = (handoff.memory_map_len as u64)
        .checked_mul(handoff.memory_map_entry_size as u64)
        .ok_or(HandoffError::RegionOverflow)?;
    let map_end = handoff
        .memory_map_ptr
        .checked_add(map_bytes)
        .ok_or(HandoffError::RegionOverflow)?;
    if ranges_overlap(handoff.memory_map_ptr, map_end, kernel_start, kernel_end) {
        return Err(HandoffError::KernelOverlap);
    }

    if handoff.kernel_phys_base != kernel_start
        || handoff.kernel_phys_size != kernel_end - kernel_start
    {
        return Err(HandoffError::KernelLayoutMismatch);
    }

    let kernel_covered = regions.iter().any(|r| {
        r.kind_raw == MemoryRegionKind::KernelAndModules as u32
            && r.base <= kernel_start
            && r.base + r.length >= kernel_end
    });
    if !kernel_covered {
        return Err(HandoffError::KernelLayoutMismatch);
    }

    Ok(())
}

/// Validate a raw pointer to a `BootHandoff` passed across the UEFI-to-kernel boundary,
/// ensuring neither the handoff nor its memory map aliases `[kernel_start, kernel_end)`,
/// and verifying that the header, checksums, and memory map are valid before use.
///
/// Header validation (magic, version, size, checksum, measurement, and pointer bounds)
/// runs strictly BEFORE dereferencing `memory_map_ptr`.
///
/// # Safety
/// - If `ptr` is non-null, aligned to `align_of::<BootHandoff>()`, and disjoint from
///   `[kernel_start, kernel_end)`, it must point to readable, initialized memory of at
///   least `size_of::<BootHandoff>()` bytes valid for `'a`.
/// - If the header passes `validate_header` (including SHA-256 `header_checksum`) and
///   `memory_map_ptr` is disjoint from `[kernel_start, kernel_end)`, `memory_map_ptr`
///   must point to `memory_map_len` readable, initialized `MemoryRegion` values valid for `'a`.
pub unsafe fn validate_raw<'a>(
    ptr: *const BootHandoff,
    kernel_start: u64,
    kernel_end: u64,
) -> Result<(&'a BootHandoff, &'a [MemoryRegion], MemorySummary), HandoffError> {
    if ptr.is_null() {
        return Err(HandoffError::NullPointer);
    }
    let handoff_addr = ptr as usize as u64;
    if !(ptr as usize).is_multiple_of(align_of::<BootHandoff>()) {
        return Err(HandoffError::UnalignedPointer);
    }
    let handoff_end = handoff_addr
        .checked_add(size_of::<BootHandoff>() as u64)
        .ok_or(HandoffError::RegionOverflow)?;
    if kernel_end > kernel_start
        && ranges_overlap(handoff_addr, handoff_end, kernel_start, kernel_end)
    {
        return Err(HandoffError::KernelOverlap);
    }

    // SAFETY: Caller guarantees non-null aligned `ptr` disjoint from kernel memory
    // references a readable BootHandoff for `'a`. All fields are plain integers/byte
    // arrays with no invalid bit patterns.
    let handoff = unsafe { &*ptr };
    validate_header(handoff)?;

    let map_bytes = (handoff.memory_map_len as u64) * (handoff.memory_map_entry_size as u64);
    let map_end = handoff.memory_map_ptr + map_bytes;
    if kernel_end > kernel_start
        && ranges_overlap(handoff.memory_map_ptr, map_end, kernel_start, kernel_end)
    {
        return Err(HandoffError::KernelOverlap);
    }

    let map_ptr = handoff.memory_map_ptr as usize as *const MemoryRegion;
    let map_len = handoff.memory_map_len as usize;
    // SAFETY: `validate_header` verified non-null, alignment, non-zero bounded length,
    // no address overflow, and a valid SHA-256 header checksum; we also verified the map
    // does not alias kernel memory. Caller guarantees the map is readable for `'a`.
    let regions = unsafe { core::slice::from_raw_parts(map_ptr, map_len) };

    let summary = validate(handoff, regions)?;
    validate_kernel_placement(handoff, handoff_addr, regions, kernel_start, kernel_end)?;
    Ok((handoff, regions, summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KERNEL_BASE: u64 = 0x0200_0000;
    const TEST_KERNEL_SIZE: u64 = 0x0010_0000;
    const TEST_KERNEL_END: u64 = TEST_KERNEL_BASE + TEST_KERNEL_SIZE;

    fn hex_digest(bytes: [u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn make_valid_fixture() -> (BootHandoff, Vec<MemoryRegion>) {
        let regions = vec![
            MemoryRegion::new(0x0010_0000, 0x00F0_0000, MemoryRegionKind::Usable),
            MemoryRegion::new(
                TEST_KERNEL_BASE,
                TEST_KERNEL_SIZE,
                MemoryRegionKind::KernelAndModules,
            ),
            MemoryRegion::new(0x0210_0000, 0x05F0_0000, MemoryRegionKind::Usable),
            MemoryRegion::new(0x0800_0000, 0x0002_0000, MemoryRegionKind::AcpiReclaimable),
            MemoryRegion::new(
                0x0802_0000,
                0x0004_0000,
                MemoryRegionKind::BootloaderReclaimable,
            ),
            MemoryRegion::new(0x0806_0000, 0x0001_0000, MemoryRegionKind::Reserved),
            MemoryRegion::new(0x8000_0000, 0x0030_0000, MemoryRegionKind::Framebuffer),
        ];

        let mut handoff = BootHandoff {
            magic: BOOT_HANDOFF_MAGIC,
            abi_version: BOOT_HANDOFF_ABI_VERSION,
            total_size: size_of::<BootHandoff>() as u32,
            flags: HANDOFF_FLAG_HAS_RSDP | HANDOFF_FLAG_HAS_FRAMEBUFFER,
            reserved0: 0,
            memory_map_ptr: regions.as_ptr() as u64,
            memory_map_len: regions.len() as u32,
            memory_map_entry_size: size_of::<MemoryRegion>() as u32,
            rsdp_addr: 0x0800_0000,
            kernel_phys_base: TEST_KERNEL_BASE,
            kernel_phys_size: TEST_KERNEL_SIZE,
            framebuffer: FramebufferInfo {
                base: 0x8000_0000,
                size: 0x0030_0000,
                width: 1024,
                height: 768,
                stride_pixels: 1024,
                pixel_format_raw: PixelFormat::Bgr888 as u32,
            },
            kernel_sha256: Sha256::digest(b"auxos-test-kernel-elf"),
            kernel_loaded_sha256: Sha256::digest(b"auxos-test-kernel-rx-ro"),
            boot_measurement: [0u8; 32],
            memory_map_checksum: [0u8; 32],
            header_checksum: [0u8; 32],
        };
        handoff.finalize_checksums(&regions);
        (handoff, regions)
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex_digest(Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_digest(Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_digest(Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let mut streaming = Sha256::new();
        let data = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        for chunk in data.chunks(7) {
            streaming.update(chunk);
        }
        assert_eq!(
            hex_digest(streaming.finalize()),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn valid_handoff_and_raw_pointer_succeed() -> Result<(), HandoffError> {
        let (handoff, regions) = make_valid_fixture();
        let summary = validate(&handoff, &regions)?;
        assert_eq!(summary.region_count, 7);
        assert_eq!(summary.usable_regions, 2);
        assert_eq!(summary.usable_bytes, 0x00F0_0000 + 0x05F0_0000);
        assert_eq!(summary.kernel_and_modules_bytes, TEST_KERNEL_SIZE);
        assert_eq!(summary.acpi_reclaimable_bytes, 0x0002_0000);
        assert_eq!(summary.bootloader_reclaimable_bytes, 0x0004_0000);
        assert_eq!(summary.reserved_bytes, 0x0001_0000);
        assert_eq!(summary.framebuffer_bytes, 0x0030_0000);

        // SAFETY: `handoff` and `regions` are valid host allocations disjoint from TEST_KERNEL_BASE.
        let (_, raw_regions, raw_summary) =
            unsafe { validate_raw(&handoff, TEST_KERNEL_BASE, TEST_KERNEL_END) }?;
        assert_eq!(raw_regions, regions.as_slice());
        assert_eq!(raw_summary, summary);
        Ok(())
    }

    #[test]
    fn rejects_header_failures_before_touching_memory_map() {
        let (mut bad_magic, _) = make_valid_fixture();
        bad_magic.magic = *b"BADMAGIC";
        bad_magic.memory_map_ptr = 0x1000;
        // SAFETY: `bad_magic` is valid stack memory; bad magic stops before `memory_map_ptr`.
        let res = unsafe { validate_raw(&bad_magic, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::BadMagic));

        let (mut bad_ver, _) = make_valid_fixture();
        bad_ver.abi_version = 99;
        bad_ver.memory_map_ptr = 0x1000;
        // SAFETY: `bad_ver` is valid stack memory; bad version stops before `memory_map_ptr`.
        let res = unsafe { validate_raw(&bad_ver, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::UnsupportedVersion));

        let (mut bad_size, _) = make_valid_fixture();
        bad_size.total_size = 64;
        bad_size.memory_map_ptr = 0x1000;
        // SAFETY: `bad_size` is valid stack memory; size mismatch stops before `memory_map_ptr`.
        let res = unsafe { validate_raw(&bad_size, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::SizeMismatch));

        let (mut bad_reserved, _) = make_valid_fixture();
        bad_reserved.reserved0 = 1;
        bad_reserved.memory_map_ptr = 0x1000;
        // SAFETY: `bad_reserved` is valid stack memory; reserved field check stops before `memory_map_ptr`.
        let res = unsafe { validate_raw(&bad_reserved, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::ReservedFieldNonZero));

        let (mut bad_sum, _) = make_valid_fixture();
        bad_sum.header_checksum[0] ^= 0x01;
        bad_sum.memory_map_ptr = 0x1000;
        // SAFETY: `bad_sum` is valid stack memory; checksum mismatch stops before `memory_map_ptr`.
        let res = unsafe { validate_raw(&bad_sum, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::ChecksumMismatch));
    }

    #[test]
    fn rejects_measurement_and_memory_map_checksum_mismatch() {
        let (mut handoff, regions) = make_valid_fixture();
        handoff.boot_measurement[0] ^= 0xFF;
        handoff.header_checksum = handoff.compute_header_checksum();
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::MeasurementMismatch)
        );

        let (handoff2, mut regions2) = make_valid_fixture();
        regions2[0].base += PAGE_SIZE;
        assert_eq!(
            validate(&handoff2, &regions2),
            Err(HandoffError::ChecksumMismatch)
        );
    }

    #[test]
    fn rejects_null_and_misaligned_pointers_and_map_bounds() {
        // SAFETY: Null pointer is rejected before dereference.
        let res = unsafe { validate_raw(core::ptr::null(), TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::NullPointer));

        let unaligned = 0x1003usize as *const BootHandoff;
        // SAFETY: Misaligned pointer is rejected before dereference.
        let res = unsafe { validate_raw(unaligned, TEST_KERNEL_BASE, TEST_KERNEL_END) };
        assert_eq!(res, Err(HandoffError::UnalignedPointer));

        let (mut handoff, regions) = make_valid_fixture();
        handoff.memory_map_len = 0;
        handoff.finalize_checksums(&[]);
        assert_eq!(validate(&handoff, &[]), Err(HandoffError::EmptyMemoryMap));

        let (mut handoff, _) = make_valid_fixture();
        handoff.memory_map_len = (MAX_MEMORY_REGIONS + 1) as u32;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::TooManyRegions)
        );

        let (mut handoff, _) = make_valid_fixture();
        handoff.memory_map_entry_size = 16;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::SizeMismatch)
        );

        let (mut handoff, _) = make_valid_fixture();
        handoff.memory_map_ptr = 0;
        handoff.finalize_checksums(&regions);
        assert_eq!(validate(&handoff, &regions), Err(HandoffError::NullPointer));

        let (mut handoff, _) = make_valid_fixture();
        handoff.memory_map_ptr = 0x1003;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::UnalignedPointer)
        );

        let (mut handoff, _) = make_valid_fixture();
        handoff.memory_map_ptr = u64::MAX - 7;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::RegionOverflow)
        );

        // Slice length disagrees with header `memory_map_len`.
        let (handoff, regions) = make_valid_fixture();
        assert_eq!(
            validate(&handoff, &regions[..regions.len() - 1]),
            Err(HandoffError::SizeMismatch)
        );
    }

    #[test]
    fn rejects_invalid_kernel_span_and_placement_overlaps() {
        let (mut handoff, regions) = make_valid_fixture();
        handoff.kernel_phys_size = 0;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::UnalignedRegion)
        );

        let (mut handoff, regions) = make_valid_fixture();
        handoff.kernel_phys_base = TEST_KERNEL_BASE + 16;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::UnalignedRegion)
        );

        let (mut handoff, regions) = make_valid_fixture();
        handoff.kernel_phys_base = u64::MAX - PAGE_SIZE + 1;
        handoff.kernel_phys_size = PAGE_SIZE * 2;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::RegionOverflow)
        );

        // Handoff address overlaps kernel image.
        let (handoff, regions) = make_valid_fixture();
        assert_eq!(
            validate_kernel_placement(
                &handoff,
                TEST_KERNEL_BASE + PAGE_SIZE,
                &regions,
                TEST_KERNEL_BASE,
                TEST_KERNEL_END,
            ),
            Err(HandoffError::KernelOverlap)
        );

        // Memory map address overlaps kernel image.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.memory_map_ptr = TEST_KERNEL_BASE + PAGE_SIZE;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate_kernel_placement(
                &handoff,
                0x0010_0000,
                &regions,
                TEST_KERNEL_BASE,
                TEST_KERNEL_END,
            ),
            Err(HandoffError::KernelOverlap)
        );

        // Running kernel bounds disagree with handoff kernel_phys_base/size.
        let (handoff, regions) = make_valid_fixture();
        assert_eq!(
            validate_kernel_placement(
                &handoff,
                0x0010_0000,
                &regions,
                TEST_KERNEL_BASE,
                TEST_KERNEL_END + PAGE_SIZE,
            ),
            Err(HandoffError::KernelLayoutMismatch)
        );

        // Kernel range marked Usable instead of KernelAndModules must be rejected.
        let (mut handoff, mut regions) = make_valid_fixture();
        regions[1].kind_raw = MemoryRegionKind::Usable as u32;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate_kernel_placement(
                &handoff,
                0x0010_0000,
                &regions,
                TEST_KERNEL_BASE,
                TEST_KERNEL_END,
            ),
            Err(HandoffError::KernelLayoutMismatch)
        );
    }

    #[test]
    fn rejects_overlapping_unaligned_empty_reserved_and_unknown_regions() {
        let (mut handoff, mut regions) = make_valid_fixture();
        regions[1].base = regions[0].base + PAGE_SIZE;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::OverlappingRegions)
        );

        let (mut handoff, mut regions) = make_valid_fixture();
        regions[0].base = 0x0010_0100;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::UnalignedRegion)
        );

        let (mut handoff, mut regions) = make_valid_fixture();
        regions[0].length = 0;
        handoff.finalize_checksums(&regions);
        assert_eq!(validate(&handoff, &regions), Err(HandoffError::EmptyRegion));

        let (mut handoff, mut regions) = make_valid_fixture();
        regions[0].reserved = 1;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::ReservedFieldNonZero)
        );

        let (mut handoff, mut regions) = make_valid_fixture();
        regions[0].base = u64::MAX - PAGE_SIZE + 1;
        regions[0].length = PAGE_SIZE * 2;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::RegionOverflow)
        );

        let (mut handoff, mut regions) = make_valid_fixture();
        regions[0].kind_raw = 0xDEAD;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidRegionKind)
        );
    }

    #[test]
    fn rejects_invalid_flags_and_all_framebuffer_invariants() {
        let (mut handoff, regions) = make_valid_fixture();
        handoff.flags |= 1 << 31;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFlags)
        );

        let (mut handoff, regions) = make_valid_fixture();
        handoff.rsdp_addr = 0;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFlags)
        );

        // PixelFormat::None while HAS_FRAMEBUFFER is set.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.pixel_format_raw = PixelFormat::None as u32;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Unknown raw pixel format discriminant.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.pixel_format_raw = 99;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Zero framebuffer base.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.base = 0;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Stride smaller than width.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.stride_pixels = handoff.framebuffer.width - 1;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Framebuffer size smaller than stride * height * 4.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.size = 4096;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Framebuffer base + size overflows u64.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.framebuffer.base = u64::MAX - 4096;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Non-zero framebuffer fields when HAS_FRAMEBUFFER flag is clear.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.flags &= !HANDOFF_FLAG_HAS_FRAMEBUFFER;
        handoff.finalize_checksums(&regions);
        assert_eq!(
            validate(&handoff, &regions),
            Err(HandoffError::InvalidFramebuffer)
        );

        // Valid handoff without optional RSDP or framebuffer.
        let (mut handoff, regions) = make_valid_fixture();
        handoff.flags = 0;
        handoff.rsdp_addr = 0;
        handoff.framebuffer = FramebufferInfo::empty();
        handoff.finalize_checksums(&regions);
        assert!(validate(&handoff, &regions).is_ok());
    }
}
