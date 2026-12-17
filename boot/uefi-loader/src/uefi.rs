//! Minimal zero-dependency UEFI 2.x ABI definitions for x86-64 boot loading.
//!
//! All firmware function pointers are `unsafe extern "efiapi" fn` so every raw-pointer
//! FFI call requires an explicit `unsafe` block and `// SAFETY:` invariant at the call site.

use core::ffi::c_void;

pub(crate) type Handle = *mut c_void;

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Status(pub(crate) usize);

impl Status {
    pub(crate) const SUCCESS: Self = Self(0);
    pub(crate) const INVALID_PARAMETER: Self = Self((1usize << 63) | 2);
    pub(crate) const BUFFER_TOO_SMALL: Self = Self((1usize << 63) | 5);
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Guid {
    pub(crate) data1: u32,
    pub(crate) data2: u16,
    pub(crate) data3: u16,
    pub(crate) data4: [u8; 8],
}

pub(crate) const EFI_LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11d2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub(crate) const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: Guid = Guid {
    data1: 0x964e_5b22,
    data2: 0x6459,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

pub(crate) const EFI_FILE_INFO_ID: Guid = Guid {
    data1: 0x0957_6e92,
    data2: 0x6d3f,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

pub(crate) const EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID: Guid = Guid {
    data1: 0x9042_a9de,
    data2: 0x23dc,
    data3: 0x4a38,
    data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

pub(crate) const EFI_ACPI_20_TABLE_GUID: Guid = Guid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

pub(crate) const EFI_ACPI_10_TABLE_GUID: Guid = Guid {
    data1: 0xeb9d_2d30,
    data2: 0x2d88,
    data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

pub(crate) const ALLOCATE_ANY_PAGES: u32 = 0;
pub(crate) const ALLOCATE_ADDRESS: u32 = 2;

pub(crate) const EFI_LOADER_CODE: u32 = 1;
pub(crate) const EFI_LOADER_DATA: u32 = 2;
pub(crate) const EFI_BOOT_SERVICES_CODE: u32 = 3;
pub(crate) const EFI_BOOT_SERVICES_DATA: u32 = 4;
pub(crate) const EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub(crate) const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;

pub(crate) const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;

#[repr(C)]
pub(crate) struct TableHeader {
    pub(crate) signature: u64,
    pub(crate) revision: u32,
    pub(crate) header_size: u32,
    pub(crate) crc32: u32,
    pub(crate) reserved: u32,
}

#[repr(C)]
pub(crate) struct ConfigurationTable {
    pub(crate) vendor_guid: Guid,
    pub(crate) vendor_table: *const c_void,
}

#[repr(C)]
pub(crate) struct SystemTable {
    pub(crate) hdr: TableHeader,
    pub(crate) firmware_vendor: *const u16,
    pub(crate) firmware_revision: u32,
    pub(crate) console_in_handle: Handle,
    pub(crate) con_in: *const c_void,
    pub(crate) console_out_handle: Handle,
    pub(crate) con_out: *const c_void,
    pub(crate) standard_error_handle: Handle,
    pub(crate) std_err: *const c_void,
    pub(crate) runtime_services: *const c_void,
    pub(crate) boot_services: *const BootServices,
    pub(crate) number_of_table_entries: usize,
    pub(crate) configuration_table: *const ConfigurationTable,
}

#[repr(C)]
pub(crate) struct MemoryDescriptor {
    pub(crate) mem_type: u32,
    pub(crate) pad: u32,
    pub(crate) physical_start: u64,
    pub(crate) virtual_start: u64,
    pub(crate) number_of_pages: u64,
    pub(crate) attribute: u64,
}

#[repr(C)]
pub(crate) struct BootServices {
    pub(crate) hdr: TableHeader,
    // Task Priority Services (2)
    pub(crate) raise_tpl: *const c_void,
    pub(crate) restore_tpl: *const c_void,
    // Memory Services (5)
    pub(crate) allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    pub(crate) free_pages: unsafe extern "efiapi" fn(u64, usize) -> Status,
    pub(crate) get_memory_map: unsafe extern "efiapi" fn(
        *mut usize,
        *mut MemoryDescriptor,
        *mut usize,
        *mut usize,
        *mut u32,
    ) -> Status,
    pub(crate) allocate_pool: *const c_void,
    pub(crate) free_pool: *const c_void,
    // Event & Timer Services (6)
    pub(crate) create_event: *const c_void,
    pub(crate) set_timer: *const c_void,
    pub(crate) wait_for_event: *const c_void,
    pub(crate) signal_event: *const c_void,
    pub(crate) close_event: *const c_void,
    pub(crate) check_event: *const c_void,
    // Protocol Handler Services (9)
    pub(crate) install_protocol_interface: *const c_void,
    pub(crate) reinstall_protocol_interface: *const c_void,
    pub(crate) uninstall_protocol_interface: *const c_void,
    pub(crate) handle_protocol:
        unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    pub(crate) reserved: *const c_void,
    pub(crate) register_protocol_notify: *const c_void,
    pub(crate) locate_handle: *const c_void,
    pub(crate) locate_device_path: *const c_void,
    pub(crate) install_configuration_table: *const c_void,
    // Image Services (5)
    pub(crate) load_image: *const c_void,
    pub(crate) start_image: *const c_void,
    pub(crate) exit: *const c_void,
    pub(crate) unload_image: *const c_void,
    pub(crate) exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    // Miscellaneous Services (3)
    pub(crate) get_next_monotonic_count: *const c_void,
    pub(crate) stall: *const c_void,
    pub(crate) set_watchdog_timer:
        unsafe extern "efiapi" fn(usize, u64, usize, *const u16) -> Status,
    // DriverSupport Services (2)
    pub(crate) connect_controller: *const c_void,
    pub(crate) disconnect_controller: *const c_void,
    // Open and Close Protocol Services (3)
    pub(crate) open_protocol: *const c_void,
    pub(crate) close_protocol: *const c_void,
    pub(crate) open_protocol_information: *const c_void,
    // Library Services (3 through locate_protocol)
    pub(crate) protocols_per_handle: *const c_void,
    pub(crate) locate_handle_buffer: *const c_void,
    pub(crate) locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
pub(crate) struct LoadedImageProtocol {
    pub(crate) revision: u32,
    pub(crate) parent_handle: Handle,
    pub(crate) system_table: *const SystemTable,
    pub(crate) device_handle: Handle,
}

#[repr(C)]
pub(crate) struct SimpleFileSystemProtocol {
    pub(crate) revision: u64,
    pub(crate) open_volume: unsafe extern "efiapi" fn(*mut Self, *mut *mut FileProtocol) -> Status,
}

#[repr(C)]
pub(crate) struct FileProtocol {
    pub(crate) revision: u64,
    pub(crate) open:
        unsafe extern "efiapi" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    pub(crate) close: unsafe extern "efiapi" fn(*mut Self) -> Status,
    pub(crate) delete: *const c_void,
    pub(crate) read: unsafe extern "efiapi" fn(*mut Self, *mut usize, *mut u8) -> Status,
    pub(crate) write: *const c_void,
    pub(crate) get_position: *const c_void,
    pub(crate) set_position: *const c_void,
    pub(crate) get_info:
        unsafe extern "efiapi" fn(*mut Self, *const Guid, *mut usize, *mut u8) -> Status,
}

#[repr(C)]
pub(crate) struct FileInfoHeader {
    pub(crate) size: u64,
    pub(crate) file_size: u64,
    pub(crate) physical_size: u64,
}

#[repr(C)]
pub(crate) struct GraphicsOutputProtocol {
    pub(crate) query_mode: *const c_void,
    pub(crate) set_mode: *const c_void,
    pub(crate) blt: *const c_void,
    pub(crate) mode: *const GraphicsOutputProtocolMode,
}

#[repr(C)]
pub(crate) struct GraphicsOutputProtocolMode {
    pub(crate) max_mode: u32,
    pub(crate) mode: u32,
    pub(crate) info: *const GraphicsOutputModeInformation,
    pub(crate) size_of_info: usize,
    pub(crate) frame_buffer_base: u64,
    pub(crate) frame_buffer_size: usize,
}

#[repr(C)]
pub(crate) struct GraphicsOutputModeInformation {
    pub(crate) version: u32,
    pub(crate) horizontal_resolution: u32,
    pub(crate) vertical_resolution: u32,
    pub(crate) pixel_format: u32,
    pub(crate) pixel_information: [u32; 4],
    pub(crate) pixels_per_scan_line: u32,
}

// Verify critical UEFI 2.10 BootServices table offsets at compile time.
const _: () = assert!(core::mem::offset_of!(BootServices, allocate_pages) == 0x28);
const _: () = assert!(core::mem::offset_of!(BootServices, get_memory_map) == 0x38);
const _: () = assert!(core::mem::offset_of!(BootServices, handle_protocol) == 0x98);
const _: () = assert!(core::mem::offset_of!(BootServices, exit_boot_services) == 0xE8);
const _: () = assert!(core::mem::offset_of!(BootServices, set_watchdog_timer) == 0x100);
const _: () = assert!(core::mem::offset_of!(BootServices, locate_protocol) == 0x140);
