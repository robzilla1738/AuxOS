//! AuxOS Release 0 UEFI x86-64 boot loader (`BOOTX64.EFI`).
//!
//! Reads `\EFI\AUXOS\BOOT.CFG` to select kernel slot A or B (defaulting to A when
//! missing or malformed), loads the selected slot's ELF (`KERNEL_A.ELF`/`KERNEL_B.ELF`,
//! with legacy `KERNEL.ELF` fallback for slot A when A/B files are absent), verifies and
//! maps ELF64 `PT_LOAD` segments, measures both the raw ELF file and loaded immutable
//! `.text`+`.rodata` memory bytes with SHA-256, builds the versioned `BootHandoff`,
//! calls `ExitBootServices`, and transfers control to the kernel entry point with
//! `rdi = &handoff`. If the active slot cannot be loaded or prepared before jump, the
//! loader cleans up and falls back to the other slot, reporting the outcome on COM1.

#![no_std]
#![no_main]

mod boot_cfg;
mod elf;
mod uefi;

use boot_cfg::{MAX_BOOT_CFG_BYTES, Slot, parse_boot_cfg};
use core::arch::asm;
use core::ffi::c_void;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::ptr;

use auxos_boot_handoff::sha256::Sha256;
use auxos_boot_handoff::{
    BOOT_HANDOFF_ABI_VERSION, BOOT_HANDOFF_MAGIC, BootHandoff, FramebufferInfo,
    HANDOFF_FLAG_HAS_FRAMEBUFFER, HANDOFF_FLAG_HAS_RSDP, MAX_MEMORY_REGIONS, MemoryRegion,
    MemoryRegionKind, PAGE_SIZE, PixelFormat,
};
use uefi::{
    ALLOCATE_ADDRESS, ALLOCATE_ANY_PAGES, BootServices, EFI_ACPI_10_TABLE_GUID,
    EFI_ACPI_20_TABLE_GUID, EFI_ACPI_RECLAIM_MEMORY, EFI_BOOT_SERVICES_CODE,
    EFI_BOOT_SERVICES_DATA, EFI_CONVENTIONAL_MEMORY, EFI_FILE_INFO_ID, EFI_FILE_MODE_READ,
    EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID, EFI_LOADED_IMAGE_PROTOCOL_GUID, EFI_LOADER_CODE,
    EFI_LOADER_DATA, EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, FileInfoHeader, FileProtocol,
    GraphicsOutputProtocol, Handle, LoadedImageProtocol, MemoryDescriptor,
    SimpleFileSystemProtocol, Status, SystemTable,
};

const COM1_BASE: u16 = 0x03F8;
const ISA_DEBUG_EXIT_PORT: u16 = 0x00F4;
const EXIT_LOADER_ERROR: u32 = 0x14; // host exit 41
const MAX_KERNEL_FILE_BYTES: usize = 32 * 1024 * 1024;
const LEGACY_KERNEL_SLOT: Slot = Slot::A;

macro_rules! utf16_path {
    ($($byte:literal),+ $(,)?) => {
        &[$( $byte as u16 ),+, 0]
    };
}

// Null-terminated UTF-16LE paths on the boot volume ESP.
const KERNEL_PATH_UTF16: &[u16] = utf16_path!(
    b'\\', b'E', b'F', b'I', b'\\', b'A', b'U', b'X', b'O', b'S', b'\\', b'K', b'E', b'R', b'N',
    b'E', b'L', b'.', b'E', b'L', b'F',
);
const KERNEL_A_PATH_UTF16: &[u16] = utf16_path!(
    b'\\', b'E', b'F', b'I', b'\\', b'A', b'U', b'X', b'O', b'S', b'\\', b'K', b'E', b'R', b'N',
    b'E', b'L', b'_', b'A', b'.', b'E', b'L', b'F',
);
const KERNEL_B_PATH_UTF16: &[u16] = utf16_path!(
    b'\\', b'E', b'F', b'I', b'\\', b'A', b'U', b'X', b'O', b'S', b'\\', b'K', b'E', b'R', b'N',
    b'E', b'L', b'_', b'B', b'.', b'E', b'L', b'F',
);
const BOOT_CFG_PATH_UTF16: &[u16] = utf16_path!(
    b'\\', b'E', b'F', b'I', b'\\', b'A', b'U', b'X', b'O', b'S', b'\\', b'B', b'O', b'O', b'T',
    b'.', b'C', b'F', b'G',
);

#[cfg(feature = "test-malformed-handoff")]
const FAULT_PATH_UTF16: &[u16] = &[
    b'\\' as u16,
    b'E' as u16,
    b'F' as u16,
    b'I' as u16,
    b'\\' as u16,
    b'A' as u16,
    b'U' as u16,
    b'X' as u16,
    b'O' as u16,
    b'S' as u16,
    b'\\' as u16,
    b'F' as u16,
    b'A' as u16,
    b'U' as u16,
    b'L' as u16,
    b'T' as u16,
    b'.' as u16,
    b'T' as u16,
    b'X' as u16,
    b'T' as u16,
    0,
];

fn serial_write_str(s: &str) {
    for byte in s.bytes() {
        // SAFETY: Single-core Ring 0 UEFI boot owns COM1 (`0x3F8`/`0x3FD`) exclusively
        // for abort diagnostics.
        unsafe {
            loop {
                let lsr: u8;
                asm!(
                    "in al, dx",
                    in("dx") (COM1_BASE + 5),
                    out("al") lsr,
                    options(nomem, nostack, preserves_flags)
                );
                if (lsr & 0x20) != 0 {
                    break;
                }
            }
            asm!(
                "out dx, al",
                in("dx") COM1_BASE,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

/// Wait until COM1's transmitter holding register and shift register are both empty
/// (LSR bit 6, TEMT) so loader serial records finish transmitting before the kernel
/// reinitializes COM1 or the loader exits.
fn serial_flush() {
    // SAFETY: Single-core Ring 0 boot owns COM1 exclusively; LSR (`0x3FD`) bit 6 is
    // read-only transmitter-empty status and polling terminates once the UART drains.
    unsafe {
        loop {
            let lsr: u8;
            asm!(
                "in al, dx",
                in("dx") (COM1_BASE + 5),
                out("al") lsr,
                options(nomem, nostack, preserves_flags)
            );
            if (lsr & 0x40) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

fn loader_abort(reason: &str) -> ! {
    serial_write_str("AUXOS_LOADER_ERROR reason=");
    serial_write_str(reason);
    serial_write_str("\n");
    serial_flush();
    // SAFETY: Ring 0 write to QEMU Release 0 `isa-debug-exit` virtual port `0xF4`
    // followed immediately by permanent `cli; hlt`.
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") ISA_DEBUG_EXIT_PORT,
            in("eax") EXIT_LOADER_ERROR,
            options(nomem, nostack, preserves_flags)
        );
    }
    loop {
        // SAFETY: Ring 0 halt loop with interrupts masked; never returns.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

fn pages_for_bytes(bytes: u64) -> usize {
    bytes.div_ceil(PAGE_SIZE) as usize
}

/// Allocate `pages` zero-initialized UEFI pages via `AllocateAnyPages`.
fn allocate_zeroed_pages(
    bs: &BootServices,
    mem_type: u32,
    pages: usize,
) -> Result<u64, &'static str> {
    let mut addr: u64 = 0;
    // SAFETY: Boot services are active, `addr` is a valid aligned out-pointer, and
    // UEFI allocates `pages` exclusive identity-mapped physical pages on SUCCESS.
    let status = unsafe { (bs.allocate_pages)(ALLOCATE_ANY_PAGES, mem_type, pages, &mut addr) };
    if status != Status::SUCCESS || addr == 0 {
        return Err("allocate_pages_failed");
    }
    // SAFETY: UEFI granted exclusive writable identity-mapped ownership of
    // `[addr, addr + pages * PAGE_SIZE)` prior to `ExitBootServices`.
    unsafe {
        ptr::write_bytes(addr as *mut u8, 0, pages * (PAGE_SIZE as usize));
    }
    Ok(addr)
}

struct OpenFile(*mut FileProtocol);

impl Drop for OpenFile {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid open UEFI FileProtocol dropped strictly before
        // `ExitBootServices`. `Drop` cannot return a `Status`, so close is best-effort.
        unsafe {
            let _ = ((*self.0).close)(self.0);
        }
    }
}

fn open_esp_root(image_handle: Handle, bs: &BootServices) -> Result<OpenFile, &'static str> {
    let mut loaded_image_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Boot services are active; `image_handle` is our firmware-provided handle and
    // both GUID and out-pointer are valid for the duration of the FFI call.
    let status = unsafe {
        (bs.handle_protocol)(
            image_handle,
            &EFI_LOADED_IMAGE_PROTOCOL_GUID,
            &mut loaded_image_raw,
        )
    };
    if status != Status::SUCCESS || loaded_image_raw.is_null() {
        return Err("loaded_image_protocol_missing");
    }
    // SAFETY: UEFI returned SUCCESS for `EFI_LOADED_IMAGE_PROTOCOL` on `image_handle`.
    let loaded_image = unsafe { &*(loaded_image_raw as *const LoadedImageProtocol) };

    let mut fs_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `loaded_image.device_handle` is our boot device handle; boot services active.
    let status = unsafe {
        (bs.handle_protocol)(
            loaded_image.device_handle,
            &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut fs_raw,
        )
    };
    if status != Status::SUCCESS || fs_raw.is_null() {
        return Err("simple_fs_protocol_missing");
    }
    let fs = fs_raw as *mut SimpleFileSystemProtocol;
    let mut root: *mut FileProtocol = ptr::null_mut();
    // SAFETY: `fs` is a valid `SimpleFileSystemProtocol` obtained from `handle_protocol`.
    let status = unsafe { ((*fs).open_volume)(fs, &mut root) };
    if status != Status::SUCCESS || root.is_null() {
        return Err("open_volume_failed");
    }
    Ok(OpenFile(root))
}

fn read_esp_file_bounded(
    bs: &BootServices,
    root: &OpenFile,
    path_utf16: &[u16],
    max_bytes: usize,
) -> Result<(u64, usize, usize), &'static str> {
    let mut raw_file: *mut FileProtocol = ptr::null_mut();
    // SAFETY: `root.0` is an open volume directory; `path_utf16` is null-terminated UTF-16LE.
    let status = unsafe {
        ((*root.0).open)(
            root.0,
            &mut raw_file,
            path_utf16.as_ptr(),
            EFI_FILE_MODE_READ,
            0,
        )
    };
    if status != Status::SUCCESS || raw_file.is_null() {
        return Err("file_open_failed");
    }
    let file = OpenFile(raw_file);

    let mut info_buf = [0u8; 256];
    let mut info_size = info_buf.len();
    // SAFETY: `file.0` is open and `info_buf` provides `info_size` writable bytes.
    let status = unsafe {
        ((*file.0).get_info)(
            file.0,
            &EFI_FILE_INFO_ID,
            &mut info_size,
            info_buf.as_mut_ptr(),
        )
    };
    if status != Status::SUCCESS || info_size < size_of::<FileInfoHeader>() {
        return Err("file_get_info_failed");
    }

    // SAFETY: `info_buf` holds at least `size_of::<FileInfoHeader>()` initialized bytes
    // written by UEFI; `read_unaligned` handles arbitrary alignment.
    let info = unsafe { ptr::read_unaligned(info_buf.as_ptr() as *const FileInfoHeader) };
    let file_size = info.file_size as usize;
    if file_size == 0 {
        return Err("file_size_invalid");
    }
    if file_size > max_bytes || file_size > MAX_KERNEL_FILE_BYTES {
        return Err("file_too_large");
    }

    let pages = pages_for_bytes(file_size as u64);
    let buf_addr = allocate_zeroed_pages(bs, EFI_LOADER_DATA, pages)?;

    let mut total_read = 0usize;
    while total_read < file_size {
        let mut chunk_len = file_size - total_read;
        let dst = (buf_addr as usize + total_read) as *mut u8;
        // SAFETY: `dst` points within `[buf_addr, buf_addr + pages * PAGE_SIZE)` with at
        // least `chunk_len` writable bytes remaining; boot services are active.
        let status = unsafe { ((*file.0).read)(file.0, &mut chunk_len, dst) };
        if status != Status::SUCCESS || chunk_len == 0 {
            // SAFETY: `buf_addr` was allocated with `pages` pages above and is no longer referenced.
            let _ = unsafe { (bs.free_pages)(buf_addr, pages) };
            return Err("file_read_failed");
        }
        total_read += chunk_len;
    }

    Ok((buf_addr, pages, file_size))
}

fn read_esp_file(
    bs: &BootServices,
    root: &OpenFile,
    path_utf16: &[u16],
) -> Result<(u64, usize, usize), &'static str> {
    read_esp_file_bounded(bs, root, path_utf16, MAX_KERNEL_FILE_BYTES)
}

impl Slot {
    fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    fn kernel_path(self) -> &'static [u16] {
        match self {
            Self::A => KERNEL_A_PATH_UTF16,
            Self::B => KERNEL_B_PATH_UTF16,
        }
    }
}

enum BootCfgStatus {
    Ok,
    Missing,
    Malformed(&'static str),
}

struct BootCfg {
    active: Slot,
    status: BootCfgStatus,
}

/// Read and strictly validate the boot record, defaulting to slot A on any error.
fn read_boot_cfg(bs: &BootServices, root: &OpenFile) -> BootCfg {
    match read_esp_file_bounded(bs, root, BOOT_CFG_PATH_UTF16, MAX_BOOT_CFG_BYTES) {
        Ok((cfg_addr, cfg_pages, cfg_size)) => {
            // SAFETY: `read_esp_file_bounded` allocated `cfg_pages` zeroed pages and filled
            // `cfg_size` initialized bytes at `cfg_addr`.
            let bytes = unsafe { core::slice::from_raw_parts(cfg_addr as *const u8, cfg_size) };
            let parsed = parse_boot_cfg(bytes);
            free_pages_or_abort(bs, cfg_addr, cfg_pages, "boot_cfg_free_failed");
            match parsed {
                Ok(active) => BootCfg {
                    active,
                    status: BootCfgStatus::Ok,
                },
                Err(reason) => BootCfg {
                    active: Slot::A,
                    status: BootCfgStatus::Malformed(reason),
                },
            }
        }
        Err("file_open_failed") => BootCfg {
            active: Slot::A,
            status: BootCfgStatus::Missing,
        },
        Err("file_too_large") => BootCfg {
            active: Slot::A,
            status: BootCfgStatus::Malformed("boot_cfg_too_large"),
        },
        Err(reason) => BootCfg {
            active: Slot::A,
            status: BootCfgStatus::Malformed(reason),
        },
    }
}

fn emit_loader_cfg(cfg: &BootCfg) {
    serial_write_str("AUXOS_LOADER_CFG status=");
    match cfg.status {
        BootCfgStatus::Ok => serial_write_str("ok"),
        BootCfgStatus::Missing => serial_write_str("missing"),
        BootCfgStatus::Malformed(reason) => {
            serial_write_str("malformed");
            serial_write_str(" reason=");
            serial_write_str(reason);
        }
    }
    serial_write_str(" active=");
    serial_write_str(cfg.active.name());
    serial_write_str("\n");
}

fn emit_slot_fail(slot: Slot, reason: &'static str) {
    serial_write_str("AUXOS_LOADER_SLOT_FAIL slot=");
    serial_write_str(slot.name());
    serial_write_str(" reason=");
    serial_write_str(reason);
    serial_write_str("\n");
}

fn emit_slot_selected(active: Slot, selected: Slot, fallback: bool) {
    serial_write_str("AUXOS_LOADER_SLOT active=");
    serial_write_str(active.name());
    serial_write_str(" selected=");
    serial_write_str(selected.name());
    serial_write_str(" fallback=");
    serial_write_str(if fallback { "1" } else { "0" });
    serial_write_str("\n");
}

fn free_pages_or_abort(bs: &BootServices, addr: u64, pages: usize, reason: &'static str) {
    // SAFETY: `addr` was returned by `AllocatePages` for exactly `pages` pages and is no
    // longer referenced; boot services are active.
    if unsafe { (bs.free_pages)(addr, pages) } != Status::SUCCESS {
        loader_abort(reason);
    }
}

struct PreparedKernel {
    entry_point: u64,
    phys_base: u64,
    phys_size: u64,
    kernel_pages: usize,
    kernel_sha256: [u8; 32],
    kernel_loaded_sha256: [u8; 32],
}

fn load_slot_kernel(
    bs: &BootServices,
    root: &OpenFile,
    slot: Slot,
) -> Result<PreparedKernel, &'static str> {
    let (kernel_file_addr, kernel_file_pages, kernel_file_size) =
        match read_esp_file(bs, root, slot.kernel_path()) {
            Ok(loaded) => loaded,
            Err("file_open_failed") if slot == LEGACY_KERNEL_SLOT => {
                read_esp_file(bs, root, KERNEL_PATH_UTF16)?
            }
            Err(reason) => return Err(reason),
        };

    // SAFETY: `read_esp_file` allocated `kernel_file_pages` zeroed pages and filled
    // `kernel_file_size` initialized bytes at `kernel_file_addr`.
    let kernel_bytes =
        unsafe { core::slice::from_raw_parts(kernel_file_addr as *const u8, kernel_file_size) };
    let kernel_sha256 = Sha256::digest(kernel_bytes);

    let parsed = match elf::parse_kernel_elf(kernel_bytes) {
        Ok(parsed) => parsed,
        Err(reason) => {
            free_pages_or_abort(
                bs,
                kernel_file_addr,
                kernel_file_pages,
                "kernel_file_free_failed",
            );
            return Err(reason);
        }
    };

    // Allocate exact physical pages for the kernel using EfiLoaderCode so firmware NX
    // protection policies keep `.text` executable.
    let kernel_pages = pages_for_bytes(parsed.phys_size);
    let mut kernel_alloc_addr = parsed.phys_base;
    // SAFETY: Boot services are active; requesting exclusive ownership of `kernel_pages`
    // at fixed physical address `parsed.phys_base`.
    let status = unsafe {
        (bs.allocate_pages)(
            ALLOCATE_ADDRESS,
            EFI_LOADER_CODE,
            kernel_pages,
            &mut kernel_alloc_addr,
        )
    };
    if status != Status::SUCCESS {
        free_pages_or_abort(
            bs,
            kernel_file_addr,
            kernel_file_pages,
            "kernel_file_free_failed",
        );
        return Err("kernel_phys_alloc_failed");
    }
    if kernel_alloc_addr != parsed.phys_base {
        // Free the unexpectedly placed firmware pages before cleanup/fallback so no
        // EfiLoaderCode allocation leaks into the next slot attempt.
        free_pages_or_abort(
            bs,
            kernel_alloc_addr,
            kernel_pages,
            "kernel_pages_free_failed",
        );
        free_pages_or_abort(
            bs,
            kernel_file_addr,
            kernel_file_pages,
            "kernel_file_free_failed",
        );
        return Err("kernel_phys_alloc_failed");
    }

    // SAFETY: UEFI granted exclusive writable identity-mapped ownership of `kernel_pages`
    // at `parsed.phys_base`.
    unsafe {
        ptr::write_bytes(
            parsed.phys_base as *mut u8,
            0,
            kernel_pages * (PAGE_SIZE as usize),
        );
    }

    for seg in &parsed.segments[..parsed.segment_count] {
        if seg.file_size == 0 {
            continue;
        }
        // SAFETY: `parse_kernel_elf` verified `[seg.file_offset, +seg.file_size)` lies in
        // `kernel_bytes` and `[seg.phys_addr, +seg.file_size)` lies in `[parsed.phys_base,
        // +parsed.phys_size)`. Source (`AllocateAnyPages`) and destination (`AllocateAddress`)
        // are distinct UEFI page allocations, so the ranges are guaranteed non-overlapping.
        unsafe {
            ptr::copy_nonoverlapping(
                kernel_bytes.as_ptr().add(seg.file_offset),
                seg.phys_addr as *mut u8,
                seg.file_size,
            );
        }
    }

    // Measure the loaded immutable `.text`+`.rodata` bytes in physical RAM so the kernel can
    // independently recompute and verify them after boot handoff.
    // SAFETY: `parse_kernel_elf` verified `[immutable_base, +immutable_size)` lies inside the
    // initialized `[parsed.phys_base, +parsed.phys_size)` allocation just populated above.
    let loaded_immutable = unsafe {
        core::slice::from_raw_parts(
            parsed.immutable_base as *const u8,
            parsed.immutable_size as usize,
        )
    };
    let kernel_loaded_sha256 = Sha256::digest(loaded_immutable);

    // Release temporary ELF file buffer before sizing and capturing the final memory map.
    free_pages_or_abort(
        bs,
        kernel_file_addr,
        kernel_file_pages,
        "kernel_file_free_failed",
    );

    Ok(PreparedKernel {
        entry_point: parsed.entry_point,
        phys_base: parsed.phys_base,
        phys_size: parsed.phys_size,
        kernel_pages,
        kernel_sha256,
        kernel_loaded_sha256,
    })
}

fn free_kernel_pages(bs: &BootServices, kernel: &PreparedKernel) {
    free_pages_or_abort(
        bs,
        kernel.phys_base,
        kernel.kernel_pages,
        "kernel_pages_free_failed",
    );
}

fn find_acpi_rsdp(st: &SystemTable) -> u64 {
    if st.configuration_table.is_null() || st.number_of_table_entries == 0 {
        return 0;
    }
    // SAFETY: UEFI guarantees `configuration_table` points to `number_of_table_entries`
    // readable `ConfigurationTable` entries for the lifetime of boot services.
    let entries =
        unsafe { core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries) };

    let mut rsdp_v1 = 0u64;
    for entry in entries {
        if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID {
            return entry.vendor_table as u64;
        }
        if entry.vendor_guid == EFI_ACPI_10_TABLE_GUID && rsdp_v1 == 0 {
            rsdp_v1 = entry.vendor_table as u64;
        }
    }
    rsdp_v1
}

fn find_framebuffer(bs: &BootServices) -> Option<FramebufferInfo> {
    let mut gop_raw: *mut c_void = ptr::null_mut();
    // SAFETY: Boot services are active; GUID and out-pointer are valid for the FFI call.
    let status = unsafe {
        (bs.locate_protocol)(
            &EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID,
            ptr::null_mut(),
            &mut gop_raw,
        )
    };
    if status != Status::SUCCESS || gop_raw.is_null() {
        return None;
    }
    // SAFETY: UEFI returned SUCCESS for `GraphicsOutputProtocol`.
    let gop = unsafe { &*(gop_raw as *const GraphicsOutputProtocol) };
    if gop.mode.is_null() {
        return None;
    }
    // SAFETY: `gop.mode` is non-null and firmware-owned while boot services are active.
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() || mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        return None;
    }
    // SAFETY: `mode.info` is non-null and firmware-owned while boot services are active.
    let info = unsafe { &*mode.info };
    let pixel_format = match info.pixel_format {
        0 => PixelFormat::Rgb888,
        1 => PixelFormat::Bgr888,
        _ => return None,
    };
    if info.horizontal_resolution == 0
        || info.vertical_resolution == 0
        || info.pixels_per_scan_line < info.horizontal_resolution
    {
        return None;
    }
    let required = (info.pixels_per_scan_line as u64)
        .checked_mul(info.vertical_resolution as u64)?
        .checked_mul(4)?;
    if (mode.frame_buffer_size as u64) < required {
        return None;
    }

    Some(FramebufferInfo {
        base: mode.frame_buffer_base,
        size: mode.frame_buffer_size as u64,
        width: info.horizontal_resolution,
        height: info.vertical_resolution,
        stride_pixels: info.pixels_per_scan_line,
        pixel_format_raw: pixel_format as u32,
    })
}

fn classify_uefi_memory_type(uefi_type: u32) -> MemoryRegionKind {
    match uefi_type {
        EFI_CONVENTIONAL_MEMORY => MemoryRegionKind::Usable,
        EFI_ACPI_RECLAIM_MEMORY => MemoryRegionKind::AcpiReclaimable,
        EFI_LOADER_CODE | EFI_LOADER_DATA | EFI_BOOT_SERVICES_CODE | EFI_BOOT_SERVICES_DATA => {
            MemoryRegionKind::BootloaderReclaimable
        }
        _ => MemoryRegionKind::Reserved,
    }
}

fn push_region_raw(
    out: &mut [MemoryRegion],
    len: &mut usize,
    base: u64,
    length: u64,
    kind_raw: u32,
) -> Result<(), &'static str> {
    if length == 0 {
        return Ok(());
    }
    // Opportunistically coalesce with the immediately preceding region when adjacent and
    // identical in kind, preventing fragmented firmware maps from exhausting `MAX_MEMORY_REGIONS`.
    if *len > 0 {
        let prev = &mut out[*len - 1];
        if prev.kind_raw == kind_raw && prev.base + prev.length == base {
            prev.length += length;
            return Ok(());
        }
    }
    if *len >= out.len() {
        return Err("memory_map_overflow");
    }
    out[*len] = MemoryRegion {
        base,
        length,
        kind_raw,
        reserved: 0,
    };
    *len += 1;
    Ok(())
}

fn carve_range(
    regions: &mut [MemoryRegion],
    count: &mut usize,
    cut_base: u64,
    cut_end: u64,
) -> Result<(), &'static str> {
    let mut i = 0;
    while i < *count {
        let r = regions[i];
        let r_end = r.base + r.length;
        if r.base >= cut_end || cut_base >= r_end {
            i += 1;
            continue;
        }
        regions.copy_within(i + 1..*count, i);
        *count -= 1;
        if r.base < cut_base {
            push_region_raw(regions, count, r.base, cut_base - r.base, r.kind_raw)?;
        }
        if r_end > cut_end {
            push_region_raw(regions, count, cut_end, r_end - cut_end, r.kind_raw)?;
        }
    }
    Ok(())
}

/// Convert raw UEFI memory descriptors into a sorted, non-overlapping, coalesced AuxOS table,
/// tagging `[kernel_base, kernel_base + kernel_size)` as `KernelAndModules` and any active
/// linear framebuffer range as `Framebuffer`.
fn normalize_memory_map(
    raw_bytes: &[u8],
    desc_size: usize,
    kernel_base: u64,
    kernel_size: u64,
    framebuffer: Option<FramebufferInfo>,
    out: &mut [MemoryRegion],
) -> Result<usize, &'static str> {
    if desc_size < size_of::<MemoryDescriptor>() {
        return Err("uefi_desc_size_too_small");
    }
    let kernel_end = kernel_base
        .checked_add(kernel_size)
        .ok_or("kernel_span_overflow")?;

    let mut count = 0usize;
    let mut offset = 0usize;
    while offset + desc_size <= raw_bytes.len() {
        // SAFETY: `offset + desc_size <= raw_bytes.len()` and `desc_size >= size_of::<MemoryDescriptor>()`.
        let desc = unsafe {
            ptr::read_unaligned(raw_bytes.as_ptr().add(offset) as *const MemoryDescriptor)
        };
        offset += desc_size;

        if desc.number_of_pages == 0 {
            continue;
        }
        let len = desc
            .number_of_pages
            .checked_mul(PAGE_SIZE)
            .ok_or("uefi_region_len_overflow")?;
        let base = desc.physical_start;
        if base.checked_add(len).is_none() {
            return Err("uefi_region_end_overflow");
        }
        let kind = classify_uefi_memory_type(desc.mem_type);
        push_region_raw(out, &mut count, base, len, kind as u32)?;
    }

    carve_range(out, &mut count, kernel_base, kernel_end)?;
    push_region_raw(
        out,
        &mut count,
        kernel_base,
        kernel_size,
        MemoryRegionKind::KernelAndModules as u32,
    )?;

    if let Some(fb) = framebuffer {
        let fb_base = fb.base & !(PAGE_SIZE - 1);
        let fb_end = fb
            .base
            .checked_add(fb.size)
            .and_then(|e| e.checked_add(PAGE_SIZE - 1))
            .map(|e| e & !(PAGE_SIZE - 1))
            .ok_or("fb_span_overflow")?;
        if fb_end > fb_base {
            carve_range(out, &mut count, fb_base, fb_end)?;
            push_region_raw(
                out,
                &mut count,
                fb_base,
                fb_end - fb_base,
                MemoryRegionKind::Framebuffer as u32,
            )?;
        }
    }

    // Sort by base address ascending (insertion sort; zero heap allocation).
    for i in 1..count {
        let key = out[i];
        let mut j = i;
        while j > 0 && out[j - 1].base > key.base {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = key;
    }

    // Coalesce adjacent descriptors with identical region kind.
    let mut merged = 0usize;
    for i in 0..count {
        let current = out[i];
        if merged > 0 {
            let prev = &mut out[merged - 1];
            if prev.kind_raw == current.kind_raw && prev.base + prev.length == current.base {
                prev.length += current.length;
                continue;
            }
        }
        out[merged] = current;
        merged += 1;
    }

    Ok(merged)
}

#[cfg(feature = "test-malformed-handoff")]
#[derive(Clone, Copy)]
enum FaultKind {
    ChecksumMismatch,
    BadMagic,
    UnsupportedVersion,
    NullHandoff,
    OverlappingRegions,
    LoadedMeasurementMismatch,
    KernelOverlapMap,
}

#[cfg(feature = "test-malformed-handoff")]
fn read_fault_kind(bs: &BootServices, root: &OpenFile) -> FaultKind {
    let Ok((buf_addr, pages, size)) = read_esp_file(bs, root, FAULT_PATH_UTF16) else {
        return FaultKind::ChecksumMismatch;
    };
    // SAFETY: `read_esp_file` allocated `pages` zeroed pages and filled `size` bytes.
    let raw = unsafe { core::slice::from_raw_parts(buf_addr as *const u8, size) };
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let kind = match &raw[start..end] {
        b"bad_magic" => FaultKind::BadMagic,
        b"unsupported_version" => FaultKind::UnsupportedVersion,
        b"null_handoff" => FaultKind::NullHandoff,
        b"overlapping_regions" => FaultKind::OverlappingRegions,
        b"loaded_measurement_mismatch" => FaultKind::LoadedMeasurementMismatch,
        b"kernel_overlap_map" => FaultKind::KernelOverlapMap,
        _ => FaultKind::ChecksumMismatch,
    };
    // SAFETY: `buf_addr` is no longer referenced and was allocated with `pages` pages.
    if unsafe { (bs.free_pages)(buf_addr, pages) } != Status::SUCCESS {
        loader_abort("fault_buf_free_failed");
    }
    kind
}

#[cfg(feature = "test-malformed-handoff")]
fn inject_malformed_handoff(
    kind: FaultKind,
    handoff: &mut BootHandoff,
    regions: &mut [MemoryRegion],
) -> u64 {
    const BOGUS_UNMAPPED_PTR: u64 = 0x0000_DEAD_BEEF_0000;
    match kind {
        FaultKind::ChecksumMismatch => {
            handoff.header_checksum[0] ^= 0x01;
            handoff.memory_map_ptr = BOGUS_UNMAPPED_PTR;
            core::ptr::from_ref(handoff) as u64
        }
        FaultKind::BadMagic => {
            handoff.magic = *b"BADMAGIC";
            handoff.memory_map_ptr = BOGUS_UNMAPPED_PTR;
            core::ptr::from_ref(handoff) as u64
        }
        FaultKind::UnsupportedVersion => {
            handoff.abi_version = 99;
            handoff.memory_map_ptr = BOGUS_UNMAPPED_PTR;
            core::ptr::from_ref(handoff) as u64
        }
        FaultKind::NullHandoff => 0,
        FaultKind::OverlappingRegions => {
            if regions.len() >= 2 {
                regions[1].base = regions[0].base;
                handoff.finalize_checksums(regions);
            }
            core::ptr::from_ref(handoff) as u64
        }
        FaultKind::LoadedMeasurementMismatch => {
            // Recompute valid boot_measurement + header_checksum over a lied loaded-image digest
            // so ONLY the kernel's live `.text`+`.rodata` hash verification catches the mismatch.
            handoff.kernel_loaded_sha256[0] ^= 0xFF;
            handoff.finalize_checksums(regions);
            core::ptr::from_ref(handoff) as u64
        }
        FaultKind::KernelOverlapMap => {
            // Point memory_map_ptr inside the kernel image with valid header checksums so the
            // kernel catches KernelOverlap before dereferencing memory_map_ptr.
            handoff.memory_map_ptr = handoff.kernel_phys_base + PAGE_SIZE;
            handoff.finalize_checksums(regions);
            core::ptr::from_ref(handoff) as u64
        }
    }
}

#[cfg(feature = "test-malformed-handoff")]
type MaybeFault = FaultKind;
#[cfg(not(feature = "test-malformed-handoff"))]
type MaybeFault = ();

struct HandoffBuffers {
    handoff_addr: u64,
    region_table_addr: u64,
    region_table_pages: usize,
    raw_map_addr: u64,
    raw_map_pages: usize,
}

struct ReadyJump {
    entry_point: u64,
    handoff_arg: u64,
}

fn free_handoff_buffers(bs: &BootServices, buffers: &HandoffBuffers) {
    free_pages_or_abort(
        bs,
        buffers.raw_map_addr,
        buffers.raw_map_pages,
        "raw_map_free_failed",
    );
    free_pages_or_abort(
        bs,
        buffers.region_table_addr,
        buffers.region_table_pages,
        "region_table_free_failed",
    );
    free_pages_or_abort(bs, buffers.handoff_addr, 1, "handoff_free_failed");
}

fn allocate_handoff_buffers(bs: &BootServices) -> Result<HandoffBuffers, &'static str> {
    // Pre-allocate zero-initialized handoff struct, normalized region table, and raw UEFI
    // memory map buffer BEFORE entering the GetMemoryMap -> ExitBootServices retry loop.
    let handoff_addr = match allocate_zeroed_pages(bs, EFI_LOADER_DATA, 1) {
        Ok(addr) => addr,
        Err(_) => return Err("handoff_alloc_failed"),
    };

    let region_table_pages =
        pages_for_bytes((MAX_MEMORY_REGIONS * size_of::<MemoryRegion>()) as u64);
    let region_table_addr = match allocate_zeroed_pages(bs, EFI_LOADER_DATA, region_table_pages) {
        Ok(addr) => addr,
        Err(_) => {
            free_pages_or_abort(bs, handoff_addr, 1, "handoff_free_failed");
            return Err("region_table_alloc_failed");
        }
    };

    // Query required UEFI memory map size dynamically and add 4 pages of headroom so the
    // buffer accommodates descriptor splits on both QEMU and large physical workstations.
    let mut probed_size = 0usize;
    let mut probed_key = 0usize;
    let mut probed_desc_size = 0usize;
    let mut probed_desc_ver = 0u32;
    // SAFETY: Boot services are active; `get_memory_map` with `probed_size = 0` and null
    // buffer returns `BUFFER_TOO_SMALL` and populates `probed_size` per UEFI Spec §7.2.
    let probe_status = unsafe {
        (bs.get_memory_map)(
            &mut probed_size,
            ptr::null_mut(),
            &mut probed_key,
            &mut probed_desc_size,
            &mut probed_desc_ver,
        )
    };
    if probe_status != Status::BUFFER_TOO_SMALL || probed_size == 0 {
        free_pages_or_abort(
            bs,
            region_table_addr,
            region_table_pages,
            "region_table_free_failed",
        );
        free_pages_or_abort(bs, handoff_addr, 1, "handoff_free_failed");
        return Err("get_memory_map_probe_failed");
    }
    let raw_map_pages = pages_for_bytes(probed_size as u64) + 4;
    let raw_map_addr = match allocate_zeroed_pages(bs, EFI_LOADER_DATA, raw_map_pages) {
        Ok(addr) => addr,
        Err(_) => {
            free_pages_or_abort(
                bs,
                region_table_addr,
                region_table_pages,
                "region_table_free_failed",
            );
            free_pages_or_abort(bs, handoff_addr, 1, "handoff_free_failed");
            return Err("raw_map_alloc_failed");
        }
    };

    Ok(HandoffBuffers {
        handoff_addr,
        region_table_addr,
        region_table_pages,
        raw_map_addr,
        raw_map_pages,
    })
}

fn prepare_slot_and_exit(
    bs: &BootServices,
    image_handle: Handle,
    kernel: &PreparedKernel,
    framebuffer: Option<FramebufferInfo>,
    rsdp_addr: u64,
    _fault_kind: MaybeFault,
) -> Result<ReadyJump, &'static str> {
    let buffers = allocate_handoff_buffers(bs)?;
    let raw_map_bytes = buffers.raw_map_pages * (PAGE_SIZE as usize);

    let mut flags = 0u32;
    if rsdp_addr != 0 {
        flags |= HANDOFF_FLAG_HAS_RSDP;
    }
    let fb_info = match framebuffer {
        Some(fb) => {
            flags |= HANDOFF_FLAG_HAS_FRAMEBUFFER;
            fb
        }
        None => FramebufferInfo::empty(),
    };

    let mut attempt = 0usize;
    loop {
        let mut map_size = raw_map_bytes;
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_version = 0u32;

        // SAFETY: Boot services are active; `raw_map_addr` points to `raw_map_bytes`
        // writable bytes of exclusively owned `EfiLoaderData`.
        let status = unsafe {
            (bs.get_memory_map)(
                &mut map_size,
                buffers.raw_map_addr as *mut MemoryDescriptor,
                &mut map_key,
                &mut desc_size,
                &mut desc_version,
            )
        };
        if status != Status::SUCCESS {
            free_handoff_buffers(bs, &buffers);
            return Err("get_memory_map_failed");
        }

        // SAFETY: `get_memory_map` returned SUCCESS and populated `map_size` bytes at
        // `raw_map_addr`; boot services are active and the buffer is exclusively owned.
        let raw_slice =
            unsafe { core::slice::from_raw_parts(buffers.raw_map_addr as *const u8, map_size) };
        // SAFETY: `region_table_addr` is freshly zero-initialized, page-aligned, exclusively
        // owned, and spans at least `MAX_MEMORY_REGIONS * size_of::<MemoryRegion>()` bytes.
        let region_buf = unsafe {
            core::slice::from_raw_parts_mut(
                buffers.region_table_addr as *mut MemoryRegion,
                MAX_MEMORY_REGIONS,
            )
        };
        let region_count = match normalize_memory_map(
            raw_slice,
            desc_size,
            kernel.phys_base,
            kernel.phys_size,
            framebuffer,
            region_buf,
        ) {
            Ok(n) => n,
            Err(reason) => {
                free_handoff_buffers(bs, &buffers);
                return Err(reason);
            }
        };

        {
            // SAFETY: `handoff_addr` is a freshly zero-initialized, page-aligned, exclusively
            // owned `EfiLoaderData` page while boot services are active.
            let handoff = unsafe { &mut *(buffers.handoff_addr as *mut BootHandoff) };
            *handoff = BootHandoff {
                magic: BOOT_HANDOFF_MAGIC,
                abi_version: BOOT_HANDOFF_ABI_VERSION,
                total_size: size_of::<BootHandoff>() as u32,
                flags,
                reserved0: 0,
                memory_map_ptr: buffers.region_table_addr,
                memory_map_len: region_count as u32,
                memory_map_entry_size: size_of::<MemoryRegion>() as u32,
                rsdp_addr,
                kernel_phys_base: kernel.phys_base,
                kernel_phys_size: kernel.phys_size,
                framebuffer: fb_info,
                kernel_sha256: kernel.kernel_sha256,
                kernel_loaded_sha256: kernel.kernel_loaded_sha256,
                boot_measurement: [0u8; 32],
                memory_map_checksum: [0u8; 32],
                header_checksum: [0u8; 32],
            };
            handoff.finalize_checksums(&region_buf[..region_count]);
        }

        // SAFETY: No boot-services allocations occurred since `get_memory_map`; `map_key`
        // matches the latest memory map. On SUCCESS, no boot-services functions are called again.
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status == Status::SUCCESS {
            #[cfg(feature = "test-malformed-handoff")]
            let handoff_arg = {
                // SAFETY: `ExitBootServices` succeeded and these loader-owned pages remain
                // mapped kernel memory; the test feature deliberately corrupts the handoff.
                let handoff = unsafe { &mut *(buffers.handoff_addr as *mut BootHandoff) };
                let len = handoff.memory_map_len as usize;
                inject_malformed_handoff(_fault_kind, handoff, &mut region_buf[..len])
            };

            #[cfg(not(feature = "test-malformed-handoff"))]
            let handoff_arg = buffers.handoff_addr;

            return Ok(ReadyJump {
                entry_point: kernel.entry_point,
                handoff_arg,
            });
        }
        if exit_status != Status::INVALID_PARAMETER {
            free_handoff_buffers(bs, &buffers);
            return Err("exit_boot_services_failed");
        }
        if attempt == 7 {
            free_handoff_buffers(bs, &buffers);
            return Err("exit_boot_services_retries_exhausted");
        }
        attempt += 1;
    }
}

/// UEFI firmware entry point.
///
/// # Safety
/// Firmware invokes `efi_main` once in single-threaded Ring 0 with a valid `image_handle`
/// and `system_table`.
#[unsafe(no_mangle)]
unsafe extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *const SystemTable,
) -> Status {
    if system_table.is_null() {
        loader_abort("null_system_table");
    }
    // SAFETY: Caller (UEFI firmware) guarantees `system_table` is valid for boot services lifetime.
    let st = unsafe { &*system_table };
    if st.boot_services.is_null() {
        loader_abort("null_boot_services");
    }
    // SAFETY: BootServices pointer in `SystemTable` is valid until `ExitBootServices` succeeds.
    let bs = unsafe { &*st.boot_services };

    // Disable UEFI's 5-minute watchdog timer (best-effort; some firmware returns UNSUPPORTED).
    // SAFETY: Boot services are active; zero timeout with null data disables the watchdog per spec.
    let _ = unsafe { (bs.set_watchdog_timer)(0, 0, 0, ptr::null()) };

    let initial_root = match open_esp_root(image_handle, bs) {
        Ok(r) => r,
        Err(reason) => loader_abort(reason),
    };

    #[cfg(feature = "test-malformed-handoff")]
    let fault_kind = read_fault_kind(bs, &initial_root);
    #[cfg(not(feature = "test-malformed-handoff"))]
    let fault_kind = ();

    let cfg = read_boot_cfg(bs, &initial_root);
    emit_loader_cfg(&cfg);
    serial_flush();
    let mut root = Some(initial_root);

    let rsdp_addr = find_acpi_rsdp(st);
    let framebuffer = find_framebuffer(bs);

    for slot in [cfg.active, cfg.active.other()] {
        let fallback = slot != cfg.active;
        if root.is_none() {
            root = Some(match open_esp_root(image_handle, bs) {
                Ok(r) => r,
                Err(reason) => loader_abort(reason),
            });
        }
        let load_result = match root.as_ref() {
            Some(open_root) => load_slot_kernel(bs, open_root, slot),
            None => Err("root_handle_missing"),
        };
        let kernel = match load_result {
            Ok(kernel) => kernel,
            Err(reason) => {
                emit_slot_fail(slot, reason);
                serial_flush();
                continue;
            }
        };

        // Close the ESP volume before allocating/querying the final memory map (and before
        // ExitBootServices); if the other slot is needed, it is reopened on the next pass.
        root = None;

        match prepare_slot_and_exit(
            bs,
            image_handle,
            &kernel,
            framebuffer,
            rsdp_addr,
            fault_kind,
        ) {
            Ok(ready) => {
                emit_slot_selected(cfg.active, slot, fallback);
                serial_flush();
                // SAFETY: `ExitBootServices` succeeded; kernel ELF segments are loaded at
                // their linked identity-mapped physical addresses in `EfiLoaderCode` pages;
                // `ready.handoff_arg` is passed in `rdi` per System V AMD64 ABI; kernel
                // `_start` installs its own stack and never returns.
                unsafe {
                    asm!(
                        "cli",
                        "jmp {entry}",
                        entry = in(reg) ready.entry_point,
                        in("rdi") ready.handoff_arg,
                        options(noreturn),
                    );
                }
            }
            Err(reason) => {
                free_kernel_pages(bs, &kernel);
                emit_slot_fail(slot, reason);
                serial_flush();
            }
        }
    }
    drop(root);
    loader_abort("both_slots_failed");
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loader_abort("uefi_loader_rust_panic");
}
