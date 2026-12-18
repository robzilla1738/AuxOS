//! Deterministic METAL bring-up evidence bundle parser and verifier.
//!
//! The verifier consumes a directory containing `manifest.txt`, `serial.log`,
//! `firmware.txt`, and `firmware_map.txt`. It validates raw evidence digests, the
//! UEFI-to-kernel boot measurement and layout records, firmware/board identity fields,
//! per-map integrity, and reconciliation between the recorded handoff memory map and
//! firmware memory regions. It never claims physical qualification for fixtures.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::report::{
    BundleKind, FailedReportFields, INDEPENDENT_REVIEW_BLOCKER, MetalReport,
    PHYSICAL_EVIDENCE_MISSING_BLOCKER, PhysicalEvidence, PhysicalQualification,
    REPORT_SCHEMA_VERSION, ReportStatus, ValidationError,
};
use crate::sha256::{sha256_bytes, sha256_hex};

const PAGE_SIZE: u64 = 4096;
const STACK_SIZE: u64 = 64 * 1024;
const MAX_MEMORY_REGIONS: usize = 4096;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_SERIAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_FIRMWARE_METADATA_BYTES: usize = 64 * 1024;
const MAX_FIRMWARE_MAP_BYTES: usize = 1024 * 1024;
const MEASUREMENT_DOMAIN: &[u8] = b"AUXOS-BOOT-MEASUREMENT-V1\0";
const HANDOFF_FLAG_HAS_RSDP: u32 = 1 << 0;
const HANDOFF_FLAG_HAS_FRAMEBUFFER: u32 = 1 << 1;
const HANDOFF_KNOWN_FLAGS: u32 = HANDOFF_FLAG_HAS_RSDP | HANDOFF_FLAG_HAS_FRAMEBUFFER;
const REQUIRED_SERIAL_SETTINGS: &str = "115200-8N1";

/// Board profile sourced from `platform/boards` physical candidate documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardProfile {
    /// Board identifier used by `platform/boards`.
    pub board_id: &'static str,
    /// Board manufacturer.
    pub manufacturer: &'static str,
    /// Board model name.
    pub model: &'static str,
    /// CPUID vendor string expected from `AUXOS_MACHINE`.
    pub cpu_vendor: &'static str,
    /// Serial transports documented for physical bring-up.
    pub serial_transports: &'static [&'static str],
}

const PRIMARY_SERIAL_TRANSPORTS: &[&str] = &["rs232", "amt_sol"];
const ALTERNATE_SERIAL_TRANSPORTS: &[&str] =
    &["pcie_16550_uart", "amd_fch_uart", "ec_uart", "usb_dbc"];

const BOARD_PROFILES: [BoardProfile; 2] = [
    BoardProfile {
        board_id: "primary-x86_64",
        manufacturer: "Lenovo",
        model: "ThinkStation P3 Tiny Gen 2",
        cpu_vendor: "GenuineIntel",
        serial_transports: PRIMARY_SERIAL_TRANSPORTS,
    },
    BoardProfile {
        board_id: "alternate-x86_64",
        manufacturer: "Framework",
        model: "Framework Desktop Mainboard (Mini-ITX)",
        cpu_vendor: "AuthenticAMD",
        serial_transports: ALTERNATE_SERIAL_TRANSPORTS,
    },
];

/// Return the physical board profiles recognized by the METAL verifier.
pub fn board_profiles() -> &'static [BoardProfile] {
    &BOARD_PROFILES
}

fn find_board_profile(board_id: &str) -> Option<&'static BoardProfile> {
    BOARD_PROFILES
        .iter()
        .find(|profile| profile.board_id == board_id)
}

fn error(code: &'static str, detail: impl Into<String>) -> ValidationError {
    ValidationError::new(code, detail)
}

fn validate_board_id(board_id: &str) -> Result<&'static BoardProfile, ValidationError> {
    if board_id == "qemu-q35-reference" {
        return Err(error(
            "emulated_board_rejected",
            "qemu-q35-reference is an emulated_vm reference and cannot supply physical METAL evidence",
        ));
    }
    find_board_profile(board_id).ok_or_else(|| {
        error(
            "unsupported_board",
            format!("unknown physical board_id '{board_id}'"),
        )
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_sha256(value: &str) -> Option<[u8; 32]> {
    if !is_sha256_hex(value) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index.checked_mul(2)?;
        let end = start.checked_add(2)?;
        let pair = value.as_bytes().get(start..end)?;
        let text = core::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

fn parse_hex_u64(value: &str) -> Option<u64> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn parse_dec_u64(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

fn parse_span(value: &str, code: &'static str, label: &str) -> Result<(u64, u64), ValidationError> {
    let (start_text, end_text) = value.split_once("..").ok_or_else(|| {
        error(
            code,
            format!("{label}: expected start..end span, got '{value}'"),
        )
    })?;
    let start = parse_hex_u64(start_text)
        .ok_or_else(|| error(code, format!("{label}: invalid span start '{start_text}'")))?;
    let end = parse_hex_u64(end_text)
        .ok_or_else(|| error(code, format!("{label}: invalid span end '{end_text}'")))?;
    if end < start {
        return Err(error(
            code,
            format!("{label}: span end {end:#x} precedes start {start:#x}"),
        ));
    }
    Ok((start, end))
}

fn read_bundle_file(
    bundle_dir: &Path,
    filename: &'static str,
    max_bytes: usize,
) -> Result<Vec<u8>, ValidationError> {
    let path = bundle_dir.join(filename);
    let bytes = fs::read(&path).map_err(|io_error| {
        if io_error.kind() == ErrorKind::NotFound {
            error(
                "missing_file",
                format!("bundle file '{filename}' is missing"),
            )
        } else {
            error(
                "io_error",
                format!(
                    "bundle file '{filename}' could not be read: {:?}",
                    io_error.kind()
                ),
            )
        }
    })?;
    if bytes.len() > max_bytes {
        return Err(error(
            "evidence_too_large",
            format!(
                "bundle file '{filename}' exceeds {max_bytes} byte limit (got {})",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

fn parse_config_map(
    bytes: &[u8],
    label: &'static str,
    allowed_keys: &[&str],
) -> Result<BTreeMap<String, String>, ValidationError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| error("invalid_utf8", format!("{label} is not valid UTF-8")))?;
    let mut map = BTreeMap::new();
    for (line_index, raw_line) in text.lines().enumerate() {
        let line_number = line_index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (raw_key, raw_value) = line.split_once('=').ok_or_else(|| {
            error(
                "malformed_evidence",
                format!("{label} line {line_number}: expected key=value"),
            )
        })?;
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(error(
                "malformed_evidence",
                format!("{label} line {line_number}: invalid field name '{key}'"),
            ));
        }
        if value.is_empty() {
            return Err(error(
                "malformed_evidence",
                format!("{label} line {line_number}: field '{key}' has an empty value"),
            ));
        }
        if !allowed_keys.contains(&key) {
            return Err(error(
                "unknown_field",
                format!("{label} line {line_number}: unknown field '{key}'"),
            ));
        }
        if map.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(error(
                "duplicate_field",
                format!("{label} line {line_number}: duplicate field '{key}'"),
            ));
        }
    }
    Ok(map)
}

fn required_value<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
    label: &'static str,
) -> Result<&'a str, ValidationError> {
    map.get(key).map(String::as_str).ok_or_else(|| {
        error(
            "missing_field",
            format!("{label}: missing required field '{key}'"),
        )
    })
}

fn require_all_fields(
    map: &BTreeMap<String, String>,
    required: &[&str],
    label: &'static str,
) -> Result<(), ValidationError> {
    for field in required {
        if !map.contains_key(*field) {
            return Err(error(
                "missing_field",
                format!("{label}: missing required field '{field}'"),
            ));
        }
    }
    Ok(())
}

fn map_value<'a>(map: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    map.get(key).map_or("", String::as_str)
}

fn validate_measured_text(
    value: &str,
    field: &str,
    placeholder_code: &'static str,
    invalid_code: &'static str,
) -> Result<(), ValidationError> {
    let lower = value.to_ascii_lowercase();
    for token in ["pending", "tbd", "todo", "unknown", "unverified", "n/a"] {
        if lower.contains(token) {
            return Err(error(
                placeholder_code,
                format!("{field} contains unmeasured placeholder token '{token}'"),
            ));
        }
    }
    let bytes = value.as_bytes();
    if !(2..=128).contains(&bytes.len()) {
        return Err(error(
            invalid_code,
            format!("{field} must be 2..=128 characters"),
        ));
    }
    let first = bytes.first().copied().unwrap_or_default();
    if !first.is_ascii_alphanumeric() {
        return Err(error(
            invalid_code,
            format!("{field} must start with an ASCII alphanumeric character"),
        ));
    }
    let valid = bytes.iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b' ' | b'-')
    });
    if !valid {
        return Err(error(
            invalid_code,
            format!("{field} contains unsupported characters"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct Manifest {
    bundle_kind: BundleKind,
    board_id: String,
    serial_log_sha256: String,
    firmware_metadata_sha256: String,
    firmware_map_sha256: String,
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, ValidationError> {
    let label = "manifest.txt";
    let allowed = [
        "schema_version",
        "bundle_kind",
        "board_id",
        "serial_log_sha256",
        "firmware_metadata_sha256",
        "firmware_map_sha256",
    ];
    let map = parse_config_map(bytes, label, &allowed)?;
    require_all_fields(&map, &allowed, label)?;

    if required_value(&map, "schema_version", label)? != "1" {
        return Err(error(
            "unsupported_schema",
            format!("{label}: only schema_version=1 is supported"),
        ));
    }
    let bundle_kind =
        BundleKind::parse(required_value(&map, "bundle_kind", label)?).ok_or_else(|| {
            error(
                "invalid_bundle_kind",
                format!("{label}: bundle_kind must be 'fixture' or 'physical'"),
            )
        })?;
    let board_id = required_value(&map, "board_id", label)?.to_owned();
    validate_board_id(&board_id).map(|_| ())?;
    for field in [
        "serial_log_sha256",
        "firmware_metadata_sha256",
        "firmware_map_sha256",
    ] {
        let digest = required_value(&map, field, label)?;
        if !is_sha256_hex(digest) {
            return Err(error(
                "invalid_sha256",
                format!("{label}: '{field}' must be 64 lowercase hex characters"),
            ));
        }
    }

    Ok(Manifest {
        bundle_kind,
        board_id,
        serial_log_sha256: required_value(&map, "serial_log_sha256", label)?.to_owned(),
        firmware_metadata_sha256: required_value(&map, "firmware_metadata_sha256", label)?
            .to_owned(),
        firmware_map_sha256: required_value(&map, "firmware_map_sha256", label)?.to_owned(),
    })
}

#[derive(Debug)]
struct FirmwareMetadata {
    board_id: String,
    board_revision: String,
    firmware_version: String,
    firmware_build_sha256: String,
    firmware_memory_digest: String,
    serial_transport: String,
    serial_settings: String,
}

fn parse_firmware_metadata(bytes: &[u8]) -> Result<FirmwareMetadata, ValidationError> {
    let label = "firmware.txt";
    let allowed = [
        "schema_version",
        "board_id",
        "board_manufacturer",
        "board_model",
        "board_revision",
        "firmware_vendor",
        "firmware_version",
        "firmware_build_sha256",
        "firmware_memory_digest",
        "serial_transport",
        "serial_settings",
    ];
    let map = parse_config_map(bytes, label, &allowed)?;
    require_all_fields(&map, &allowed, label)?;
    if required_value(&map, "schema_version", label)? != "1" {
        return Err(error(
            "unsupported_schema",
            format!("{label}: only schema_version=1 is supported"),
        ));
    }

    let board_id = required_value(&map, "board_id", label)?;
    let profile = validate_board_id(board_id)?;
    let manufacturer = required_value(&map, "board_manufacturer", label)?;
    let model = required_value(&map, "board_model", label)?;
    if manufacturer != profile.manufacturer || model != profile.model {
        return Err(error(
            "board_identity_mismatch",
            format!(
                "{label}: board identity does not match {board_id} profile ({}, {})",
                profile.manufacturer, profile.model
            ),
        ));
    }

    let board_revision = required_value(&map, "board_revision", label)?;
    validate_measured_text(
        board_revision,
        "board_revision",
        "placeholder_field",
        "invalid_board_revision",
    )?;
    let firmware_vendor = required_value(&map, "firmware_vendor", label)?;
    validate_measured_text(
        firmware_vendor,
        "firmware_vendor",
        "placeholder_field",
        "invalid_firmware_identity",
    )?;
    let firmware_version = required_value(&map, "firmware_version", label)?;
    validate_measured_text(
        firmware_version,
        "firmware_version",
        "placeholder_field",
        "invalid_firmware_version",
    )?;

    let firmware_build_sha256 = required_value(&map, "firmware_build_sha256", label)?;
    if !is_sha256_hex(firmware_build_sha256) {
        return Err(error(
            "invalid_sha256",
            format!("{label}: firmware_build_sha256 must be 64 lowercase hex characters"),
        ));
    }
    let firmware_memory_digest = required_value(&map, "firmware_memory_digest", label)?;
    if !is_sha256_hex(firmware_memory_digest) {
        return Err(error(
            "invalid_sha256",
            format!("{label}: firmware_memory_digest must be 64 lowercase hex characters"),
        ));
    }
    let serial_transport = required_value(&map, "serial_transport", label)?;
    if !profile.serial_transports.contains(&serial_transport) {
        return Err(error(
            "unsupported_serial_transport",
            format!(
                "{label}: serial_transport '{serial_transport}' is not documented for {board_id}"
            ),
        ));
    }
    let serial_settings = required_value(&map, "serial_settings", label)?;
    if serial_settings != REQUIRED_SERIAL_SETTINGS {
        return Err(error(
            "invalid_serial_settings",
            format!("{label}: serial_settings must be '{REQUIRED_SERIAL_SETTINGS}'"),
        ));
    }

    Ok(FirmwareMetadata {
        board_id: board_id.to_owned(),
        board_revision: board_revision.to_owned(),
        firmware_version: firmware_version.to_owned(),
        firmware_build_sha256: firmware_build_sha256.to_owned(),
        firmware_memory_digest: firmware_memory_digest.to_owned(),
        serial_transport: serial_transport.to_owned(),
        serial_settings: serial_settings.to_owned(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryRegionKind {
    Usable,
    AcpiReclaimable,
    Reserved,
    KernelAndModules,
    Framebuffer,
    BootloaderReclaimable,
}

impl MemoryRegionKind {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "usable" => Some(Self::Usable),
            "acpi_reclaimable" => Some(Self::AcpiReclaimable),
            "reserved" => Some(Self::Reserved),
            "kernel_and_modules" => Some(Self::KernelAndModules),
            "framebuffer" => Some(Self::Framebuffer),
            "bootloader_reclaimable" => Some(Self::BootloaderReclaimable),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Usable => "usable",
            Self::AcpiReclaimable => "acpi_reclaimable",
            Self::Reserved => "reserved",
            Self::KernelAndModules => "kernel_and_modules",
            Self::Framebuffer => "framebuffer",
            Self::BootloaderReclaimable => "bootloader_reclaimable",
        }
    }

    fn raw(self) -> u32 {
        match self {
            Self::Usable => 1,
            Self::AcpiReclaimable => 2,
            Self::Reserved => 3,
            Self::KernelAndModules => 4,
            Self::Framebuffer => 5,
            Self::BootloaderReclaimable => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemoryRegion {
    base: u64,
    length: u64,
    kind: MemoryRegionKind,
}

impl MemoryRegion {
    fn end(self) -> Option<u64> {
        self.base.checked_add(self.length)
    }
}

fn memory_map_digest_bytes(regions: &[MemoryRegion]) -> [u8; 32] {
    let mut canonical = Vec::with_capacity(regions.len() * 24);
    for region in regions {
        canonical.extend_from_slice(&region.base.to_le_bytes());
        canonical.extend_from_slice(&region.length.to_le_bytes());
        canonical.extend_from_slice(&region.kind.raw().to_le_bytes());
        canonical.extend_from_slice(&0u32.to_le_bytes());
    }
    sha256_bytes(&canonical)
}

fn validate_region_list(
    regions: &[MemoryRegion],
    label: &str,
    overlap_code: &'static str,
    unsorted_code: &'static str,
    unaligned_code: &'static str,
    invalid_code: &'static str,
) -> Result<(), ValidationError> {
    if regions.is_empty() {
        return Err(error(invalid_code, format!("{label}: memory map is empty")));
    }
    let mut previous_base = 0u64;
    let mut previous_end = 0u64;
    let mut saw_previous = false;
    for region in regions {
        if region.length == 0 {
            return Err(error(
                invalid_code,
                format!("{label}: region at base {:#x} is empty", region.base),
            ));
        }
        if region.base % PAGE_SIZE != 0 || region.length % PAGE_SIZE != 0 {
            return Err(error(
                unaligned_code,
                format!(
                    "{label}: region base={:#x} len={:#x} is not page-aligned",
                    region.base, region.length
                ),
            ));
        }
        let end = region.end().ok_or_else(|| {
            error(
                "region_overflow",
                format!(
                    "{label}: region at base {:#x} overflows address space",
                    region.base
                ),
            )
        })?;
        if saw_previous {
            if region.base < previous_base {
                return Err(error(
                    unsorted_code,
                    format!(
                        "{label}: region base {:#x} precedes previous base {:#x}",
                        region.base, previous_base
                    ),
                ));
            }
            if region.base < previous_end {
                return Err(error(
                    overlap_code,
                    format!(
                        "{label}: region base={:#x} len={:#x} overlaps previous end {:#x}",
                        region.base, region.length, previous_end
                    ),
                ));
            }
        }
        previous_base = region.base;
        previous_end = end;
        saw_previous = true;
    }
    Ok(())
}

fn parse_firmware_map(bytes: &[u8]) -> Result<Vec<MemoryRegion>, ValidationError> {
    let label = "firmware_map.txt";
    let text = core::str::from_utf8(bytes)
        .map_err(|_| error("invalid_utf8", format!("{label} is not valid UTF-8")))?;
    let mut saw_schema = false;
    let mut regions = Vec::new();
    for (line_index, raw_line) in text.lines().enumerate() {
        let line_number = line_index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !saw_schema {
            let (key, value) = line.split_once('=').ok_or_else(|| {
                error(
                    "malformed_evidence",
                    format!("{label} line {line_number}: expected schema_version=1"),
                )
            })?;
            if key.trim() != "schema_version" || value.trim() != "1" {
                return Err(error(
                    "unsupported_schema",
                    format!("{label}: first entry must be schema_version=1"),
                ));
            }
            saw_schema = true;
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some("firmware_region") {
            return Err(error(
                "malformed_evidence",
                format!("{label} line {line_number}: expected firmware_region entry"),
            ));
        }
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        for token in parts {
            let (key, value) = token.split_once('=').ok_or_else(|| {
                error(
                    "malformed_evidence",
                    format!("{label} line {line_number}: expected key=value token"),
                )
            })?;
            if !matches!(key, "base" | "len" | "kind") {
                return Err(error(
                    "unknown_field",
                    format!("{label} line {line_number}: unknown field '{key}'"),
                ));
            }
            if fields.insert(key, value).is_some() {
                return Err(error(
                    "duplicate_field",
                    format!("{label} line {line_number}: duplicate field '{key}'"),
                ));
            }
        }
        if fields.len() != 3 {
            return Err(error(
                "missing_field",
                format!("{label} line {line_number}: firmware_region requires base, len, kind"),
            ));
        }
        let base_text = fields.get("base").copied().unwrap_or("");
        let length_text = fields.get("len").copied().unwrap_or("");
        let kind_text = fields.get("kind").copied().unwrap_or("");
        let base = parse_hex_u64(base_text).ok_or_else(|| {
            error(
                "invalid_firmware_region",
                format!("{label} line {line_number}: invalid base '{base_text}'"),
            )
        })?;
        let length = parse_hex_u64(length_text).ok_or_else(|| {
            error(
                "invalid_firmware_region",
                format!("{label} line {line_number}: invalid len '{length_text}'"),
            )
        })?;
        let kind = MemoryRegionKind::parse(kind_text).ok_or_else(|| {
            error(
                "invalid_firmware_region",
                format!("{label} line {line_number}: invalid kind '{kind_text}'"),
            )
        })?;
        if regions.len() >= MAX_MEMORY_REGIONS {
            return Err(error(
                "too_many_regions",
                format!("{label}: exceeds {MAX_MEMORY_REGIONS} region limit"),
            ));
        }
        regions.push(MemoryRegion { base, length, kind });
    }
    if !saw_schema {
        return Err(error(
            "unsupported_schema",
            format!("{label}: missing schema_version=1 entry"),
        ));
    }
    validate_region_list(
        &regions,
        label,
        "overlapping_firmware_regions",
        "unsorted_firmware_regions",
        "unaligned_firmware_region",
        "invalid_firmware_region",
    )?;
    if !regions
        .iter()
        .any(|region| region.kind == MemoryRegionKind::Usable)
    {
        return Err(error(
            "invalid_firmware_region",
            format!("{label}: firmware map contains no usable memory"),
        ));
    }
    Ok(regions)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PixelFormat {
    None,
    Rgb888,
    Bgr888,
}

impl PixelFormat {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "rgb888" => Some(Self::Rgb888),
            "bgr888" => Some(Self::Bgr888),
            _ => None,
        }
    }

    fn raw(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Rgb888 => 1,
            Self::Bgr888 => 2,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct KernelLayout {
    start: u64,
    text: (u64, u64),
    rodata: (u64, u64),
    data: (u64, u64),
    bss: (u64, u64),
    stack_guard: (u64, u64),
    stack: (u64, u64),
    end: u64,
}

#[derive(Debug, Clone, Copy)]
struct HandoffInfo {
    flags: u32,
    rsdp: u64,
    kernel_start: u64,
    kernel_size: u64,
    fb_base: u64,
    fb_size: u64,
    fb_width: u32,
    fb_height: u32,
    fb_stride: u32,
    fb_format: PixelFormat,
}

#[derive(Debug, Default, Clone, Copy)]
struct MemorySummary {
    region_count: usize,
    usable_regions: usize,
    total_bytes: u64,
    usable_bytes: u64,
    acpi_reclaimable_bytes: u64,
    reserved_bytes: u64,
    kernel_and_modules_bytes: u64,
    framebuffer_bytes: u64,
    bootloader_reclaimable_bytes: u64,
}

#[derive(Debug)]
struct SerialEvidence {
    machine_vendor: String,
    memory_regions: Vec<MemoryRegion>,
    total_bytes: u64,
    usable_bytes: u64,
    boot_measurement: String,
    mmap_sha256: String,
    kernel_sha256: String,
}

fn summarize_memory(regions: &[MemoryRegion]) -> Result<MemorySummary, ValidationError> {
    let mut summary = MemorySummary {
        region_count: regions.len(),
        ..MemorySummary::default()
    };
    for region in regions {
        summary.total_bytes = summary
            .total_bytes
            .checked_add(region.length)
            .ok_or_else(|| error("region_overflow", "memory summary total_bytes overflow"))?;
        match region.kind {
            MemoryRegionKind::Usable => {
                summary.usable_regions += 1;
                summary.usable_bytes = summary
                    .usable_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "usable_bytes overflow"))?;
            }
            MemoryRegionKind::AcpiReclaimable => {
                summary.acpi_reclaimable_bytes = summary
                    .acpi_reclaimable_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "acpi_bytes overflow"))?;
            }
            MemoryRegionKind::Reserved => {
                summary.reserved_bytes = summary
                    .reserved_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "reserved_bytes overflow"))?;
            }
            MemoryRegionKind::KernelAndModules => {
                summary.kernel_and_modules_bytes = summary
                    .kernel_and_modules_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "kernel_bytes overflow"))?;
            }
            MemoryRegionKind::Framebuffer => {
                summary.framebuffer_bytes = summary
                    .framebuffer_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "fb_bytes overflow"))?;
            }
            MemoryRegionKind::BootloaderReclaimable => {
                summary.bootloader_reclaimable_bytes = summary
                    .bootloader_reclaimable_bytes
                    .checked_add(region.length)
                    .ok_or_else(|| error("region_overflow", "boot_reclaim_bytes overflow"))?;
            }
        }
    }
    Ok(summary)
}

fn require_record_fields(
    fields: &BTreeMap<String, String>,
    tag: &str,
    expected: &[&str],
) -> Result<(), ValidationError> {
    if fields.len() != expected.len() || expected.iter().any(|key| !fields.contains_key(*key)) {
        return Err(error(
            "serial_record_fields",
            format!("serial record {tag} fields do not match schema v1"),
        ));
    }
    Ok(())
}

fn parse_record_fields(
    line: &str,
    line_number: usize,
) -> Result<(String, BTreeMap<String, String>), ValidationError> {
    let mut tokens = line.split_whitespace();
    let tag = tokens.next().ok_or_else(|| {
        error(
            "serial_malformed_line",
            format!("serial line {line_number}: empty record"),
        )
    })?;
    let mut fields = BTreeMap::new();
    for token in tokens {
        let (key, value) = token.split_once('=').ok_or_else(|| {
            error(
                "serial_malformed_line",
                format!("serial line {line_number}: expected key=value token"),
            )
        })?;
        if key.is_empty() || value.is_empty() {
            return Err(error(
                "serial_malformed_line",
                format!("serial line {line_number}: empty key or value"),
            ));
        }
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(error(
                "serial_malformed_line",
                format!("serial line {line_number}: duplicate key '{key}'"),
            ));
        }
    }
    Ok((tag.to_owned(), fields))
}

fn require_serial_record<'a>(
    records: &'a BTreeMap<String, BTreeMap<String, String>>,
    tag: &str,
) -> Result<&'a BTreeMap<String, String>, ValidationError> {
    records.get(tag).ok_or_else(|| {
        error(
            "serial_missing_record",
            format!("serial output is missing required record {tag}"),
        )
    })
}

fn validate_kernel_layout(layout: &KernelLayout) -> Result<(), ValidationError> {
    let spans = [
        ("text", layout.text),
        ("rodata", layout.rodata),
        ("data", layout.data),
        ("bss", layout.bss),
        ("stack_guard", layout.stack_guard),
        ("stack", layout.stack),
    ];
    for (name, (start, end)) in spans {
        if end <= start {
            return Err(error(
                "invalid_kernel_layout",
                format!("kernel layout section {name} is empty or reversed"),
            ));
        }
        if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
            return Err(error(
                "invalid_kernel_layout",
                format!("kernel layout section {name} is not page-aligned"),
            ));
        }
    }
    if layout.start != layout.text.0 || layout.end != layout.stack.1 {
        return Err(error(
            "invalid_kernel_layout",
            "kernel layout bounds do not match text/stack sections",
        ));
    }
    if layout.text.1 != layout.rodata.0
        || layout.rodata.1 != layout.data.0
        || layout.data.1 != layout.bss.0
        || layout.bss.1 != layout.stack_guard.0
        || layout.stack_guard.1 != layout.stack.0
    {
        return Err(error(
            "invalid_kernel_layout",
            "kernel layout sections are not contiguous",
        ));
    }
    let guard_size = layout
        .stack_guard
        .1
        .checked_sub(layout.stack_guard.0)
        .ok_or_else(|| error("invalid_kernel_layout", "stack guard size underflow"))?;
    if guard_size != PAGE_SIZE {
        return Err(error(
            "invalid_kernel_layout",
            format!("kernel stack guard must be {PAGE_SIZE} bytes"),
        ));
    }
    let stack_size = layout
        .stack
        .1
        .checked_sub(layout.stack.0)
        .ok_or_else(|| error("invalid_kernel_layout", "stack size underflow"))?;
    if stack_size != STACK_SIZE {
        return Err(error(
            "invalid_kernel_layout",
            format!("kernel boot stack must be {STACK_SIZE} bytes"),
        ));
    }
    Ok(())
}

fn parse_kernel_layout(fields: &BTreeMap<String, String>) -> Result<KernelLayout, ValidationError> {
    require_record_fields(
        fields,
        "AUXOS_KERNEL_LAYOUT",
        &[
            "start",
            "text",
            "rodata",
            "data",
            "bss",
            "stack_guard",
            "stack",
            "end",
        ],
    )?;
    let start = parse_hex_u64(map_value(fields, "start")).ok_or_else(|| {
        error(
            "invalid_kernel_layout",
            format!(
                "invalid kernel layout start '{}'",
                map_value(fields, "start")
            ),
        )
    })?;
    let end = parse_hex_u64(map_value(fields, "end")).ok_or_else(|| {
        error(
            "invalid_kernel_layout",
            format!("invalid kernel layout end '{}'", map_value(fields, "end")),
        )
    })?;
    let layout = KernelLayout {
        start,
        text: parse_span(map_value(fields, "text"), "invalid_kernel_layout", "text")?,
        rodata: parse_span(
            map_value(fields, "rodata"),
            "invalid_kernel_layout",
            "rodata",
        )?,
        data: parse_span(map_value(fields, "data"), "invalid_kernel_layout", "data")?,
        bss: parse_span(map_value(fields, "bss"), "invalid_kernel_layout", "bss")?,
        stack_guard: parse_span(
            map_value(fields, "stack_guard"),
            "invalid_kernel_layout",
            "stack_guard",
        )?,
        stack: parse_span(map_value(fields, "stack"), "invalid_kernel_layout", "stack")?,
        end,
    };
    validate_kernel_layout(&layout)?;
    Ok(layout)
}

fn parse_handoff(
    fields: &BTreeMap<String, String>,
    layout: &KernelLayout,
) -> Result<HandoffInfo, ValidationError> {
    require_record_fields(
        fields,
        "AUXOS_HANDOFF",
        &[
            "abi",
            "flags",
            "rsdp",
            "kernel_phys",
            "fb_base",
            "fb_size",
            "fb_w",
            "fb_h",
            "fb_stride",
            "fb_fmt",
        ],
    )?;
    let abi = parse_dec_u64(map_value(fields, "abi"))
        .ok_or_else(|| error("invalid_handoff", "handoff abi is not decimal"))?;
    if abi != 1 {
        return Err(error(
            "invalid_handoff",
            format!("unsupported handoff abi {abi}"),
        ));
    }
    let flags_raw = parse_hex_u64(map_value(fields, "flags")).ok_or_else(|| {
        error(
            "invalid_handoff",
            format!("invalid handoff flags '{}'", map_value(fields, "flags")),
        )
    })?;
    let flags = u32::try_from(flags_raw)
        .map_err(|_| error("invalid_handoff", "handoff flags exceed u32"))?;
    if flags & !HANDOFF_KNOWN_FLAGS != 0 {
        return Err(error(
            "invalid_handoff",
            format!("handoff flags contain unknown bits: {flags:#x}"),
        ));
    }
    let rsdp = parse_hex_u64(map_value(fields, "rsdp"))
        .ok_or_else(|| error("invalid_handoff", "handoff rsdp is not hexadecimal"))?;
    let has_rsdp = flags & HANDOFF_FLAG_HAS_RSDP != 0;
    if has_rsdp != (rsdp != 0) {
        return Err(error(
            "invalid_handoff",
            "handoff RSDP flag and address disagree",
        ));
    }
    if !has_rsdp || rsdp == 0 {
        return Err(error(
            "invalid_handoff",
            "handoff is missing an ACPI RSDP record",
        ));
    }
    let kernel_phys = parse_span(
        map_value(fields, "kernel_phys"),
        "invalid_handoff",
        "kernel_phys",
    )?;
    if kernel_phys.0 != layout.start || kernel_phys.1 != layout.end {
        return Err(error(
            "kernel_layout_mismatch",
            format!(
                "handoff kernel_phys {:#x}..{:#x} disagrees with layout {:#x}..{:#x}",
                kernel_phys.0, kernel_phys.1, layout.start, layout.end
            ),
        ));
    }
    let kernel_size = kernel_phys
        .1
        .checked_sub(kernel_phys.0)
        .ok_or_else(|| error("kernel_layout_mismatch", "kernel span underflow"))?;

    let fb_base = parse_hex_u64(map_value(fields, "fb_base"))
        .ok_or_else(|| error("invalid_framebuffer", "fb_base is not hexadecimal"))?;
    let fb_size = parse_hex_u64(map_value(fields, "fb_size"))
        .ok_or_else(|| error("invalid_framebuffer", "fb_size is not hexadecimal"))?;
    let fb_w = parse_dec_u64(map_value(fields, "fb_w"))
        .ok_or_else(|| error("invalid_framebuffer", "fb_w is not decimal"))?;
    let fb_h = parse_dec_u64(map_value(fields, "fb_h"))
        .ok_or_else(|| error("invalid_framebuffer", "fb_h is not decimal"))?;
    let fb_stride = parse_dec_u64(map_value(fields, "fb_stride"))
        .ok_or_else(|| error("invalid_framebuffer", "fb_stride is not decimal"))?;
    let fb_width =
        u32::try_from(fb_w).map_err(|_| error("invalid_framebuffer", "fb_w exceeds u32"))?;
    let fb_height =
        u32::try_from(fb_h).map_err(|_| error("invalid_framebuffer", "fb_h exceeds u32"))?;
    let fb_stride_pixels = u32::try_from(fb_stride)
        .map_err(|_| error("invalid_framebuffer", "fb_stride exceeds u32"))?;
    let fb_fmt_text = map_value(fields, "fb_fmt");
    let fb_format = PixelFormat::parse(fb_fmt_text).ok_or_else(|| {
        error(
            "invalid_framebuffer",
            format!("unknown pixel format '{fb_fmt_text}'"),
        )
    })?;
    let has_framebuffer = flags & HANDOFF_FLAG_HAS_FRAMEBUFFER != 0;
    if !has_framebuffer {
        if fb_base != 0
            || fb_size != 0
            || fb_width != 0
            || fb_height != 0
            || fb_stride_pixels != 0
            || fb_format != PixelFormat::None
        {
            return Err(error(
                "invalid_framebuffer",
                "framebuffer fields must be empty when flag is unset",
            ));
        }
    } else {
        if fb_format == PixelFormat::None
            || fb_base == 0
            || fb_width == 0
            || fb_height == 0
            || fb_stride_pixels < fb_width
        {
            return Err(error(
                "invalid_framebuffer",
                "framebuffer descriptor is invalid",
            ));
        }
        let required_bytes = u64::from(fb_stride_pixels)
            .checked_mul(u64::from(fb_height))
            .and_then(|pixels| pixels.checked_mul(4))
            .ok_or_else(|| error("invalid_framebuffer", "framebuffer byte size overflow"))?;
        if fb_size < required_bytes {
            return Err(error(
                "invalid_framebuffer",
                format!(
                    "framebuffer size {fb_size:#x} is smaller than required {required_bytes:#x}"
                ),
            ));
        }
        if fb_base.checked_add(fb_size).is_none() {
            return Err(error(
                "invalid_handoff",
                "framebuffer range overflows address space",
            ));
        }
    }

    Ok(HandoffInfo {
        flags,
        rsdp,
        kernel_start: kernel_phys.0,
        kernel_size,
        fb_base,
        fb_size,
        fb_width,
        fb_height,
        fb_stride: fb_stride_pixels,
        fb_format,
    })
}

fn parse_serial(bytes: &[u8]) -> Result<SerialEvidence, ValidationError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| error("invalid_utf8", "serial.log is not valid UTF-8"))?;
    let mut records: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut region_fields: Vec<BTreeMap<String, String>> = Vec::new();
    for (line_index, raw_line) in text.lines().enumerate() {
        let line_number = line_index + 1;
        let line = raw_line.trim();
        if line.is_empty() || !line.starts_with("AUXOS_") {
            continue;
        }
        let (tag, fields) = parse_record_fields(line, line_number)?;
        match tag.as_str() {
            "AUXOS_PANIC" | "AUXOS_HANDOFF_REJECTED" | "AUXOS_VM_FAIL" => {
                return Err(error(
                    "serial_failure_record",
                    format!("serial output contains failure record {tag} at line {line_number}"),
                ));
            }
            "AUXOS_MEMORY_REGION" => {
                if region_fields.len() >= MAX_MEMORY_REGIONS {
                    return Err(error(
                        "too_many_regions",
                        format!("serial output exceeds {MAX_MEMORY_REGIONS} memory regions"),
                    ));
                }
                region_fields.push(fields);
            }
            "AUXOS_BOOT_RECORD"
            | "AUXOS_MACHINE"
            | "AUXOS_KERNEL_LAYOUT"
            | "AUXOS_HANDOFF"
            | "AUXOS_MEASUREMENT"
            | "AUXOS_MEMORY_SUMMARY"
            | "AUXOS_IDT_SELFTEST"
            | "AUXOS_BOOT_READY" => {
                let previous = records.insert(tag.clone(), fields);
                if previous.is_some() {
                    return Err(error(
                        "serial_duplicate_record",
                        format!("serial output contains duplicate {tag} record"),
                    ));
                }
            }
            _ => {}
        }
    }

    let boot_record = require_serial_record(&records, "AUXOS_BOOT_RECORD")?;
    require_record_fields(
        boot_record,
        "AUXOS_BOOT_RECORD",
        &["version", "arch", "abi"],
    )?;
    if map_value(boot_record, "version") != "1"
        || map_value(boot_record, "arch") != "x86_64"
        || map_value(boot_record, "abi") != "1"
    {
        return Err(error(
            "serial_boot_record_invalid",
            "AUXOS_BOOT_RECORD must be version=1 arch=x86_64 abi=1",
        ));
    }

    let machine = require_serial_record(&records, "AUXOS_MACHINE")?;
    require_record_fields(
        machine,
        "AUXOS_MACHINE",
        &[
            "arch", "vendor", "family", "model", "stepping", "smep", "smap", "nx",
        ],
    )?;
    if map_value(machine, "arch") != "x86_64"
        || map_value(machine, "vendor").is_empty()
        || parse_dec_u64(map_value(machine, "family")).is_none()
        || parse_dec_u64(map_value(machine, "model")).is_none()
        || parse_dec_u64(map_value(machine, "stepping")).is_none()
        || map_value(machine, "smep") != "1"
        || map_value(machine, "smap") != "1"
        || map_value(machine, "nx") != "1"
    {
        return Err(error(
            "serial_machine_invalid",
            "AUXOS_MACHINE record is invalid or lacks required CPU protections",
        ));
    }
    let machine_vendor = map_value(machine, "vendor").to_owned();

    let layout_record = require_serial_record(&records, "AUXOS_KERNEL_LAYOUT")?;
    let layout = parse_kernel_layout(layout_record)?;
    let handoff_record = require_serial_record(&records, "AUXOS_HANDOFF")?;
    let handoff = parse_handoff(handoff_record, &layout)?;

    if region_fields.is_empty() {
        return Err(error(
            "serial_missing_record",
            "serial output is missing AUXOS_MEMORY_REGION records",
        ));
    }
    let mut regions = Vec::with_capacity(region_fields.len());
    for (index, fields) in region_fields.iter().enumerate() {
        require_record_fields(
            fields,
            "AUXOS_MEMORY_REGION",
            &["index", "base", "len", "kind"],
        )?;
        let parsed_index = parse_dec_u64(map_value(fields, "index")).ok_or_else(|| {
            error(
                "invalid_memory_region",
                format!(
                    "memory region {index}: invalid index '{}'",
                    map_value(fields, "index")
                ),
            )
        })?;
        if parsed_index != index as u64 {
            return Err(error(
                "invalid_memory_region",
                format!("memory region index {parsed_index} is not sequential (expected {index})"),
            ));
        }
        let base = parse_hex_u64(map_value(fields, "base")).ok_or_else(|| {
            error(
                "invalid_memory_region",
                format!("memory region {index}: invalid base"),
            )
        })?;
        let length = parse_hex_u64(map_value(fields, "len")).ok_or_else(|| {
            error(
                "invalid_memory_region",
                format!("memory region {index}: invalid len"),
            )
        })?;
        let kind = MemoryRegionKind::parse(map_value(fields, "kind")).ok_or_else(|| {
            error(
                "invalid_memory_region",
                format!(
                    "memory region {index}: invalid kind '{}'",
                    map_value(fields, "kind")
                ),
            )
        })?;
        regions.push(MemoryRegion { base, length, kind });
    }
    validate_region_list(
        &regions,
        "AUXOS_MEMORY_REGION",
        "overlapping_memory_regions",
        "unsorted_memory_regions",
        "unaligned_memory_region",
        "invalid_memory_region",
    )?;
    let summary = summarize_memory(&regions)?;
    let kernel_covered = regions.iter().any(|region| {
        region.kind == MemoryRegionKind::KernelAndModules
            && region.base <= layout.start
            && region.end().is_some_and(|end| end >= layout.end)
    });
    if !kernel_covered {
        return Err(error(
            "kernel_layout_mismatch",
            "kernel span is not covered by a kernel_and_modules memory region",
        ));
    }

    let summary_record = require_serial_record(&records, "AUXOS_MEMORY_SUMMARY")?;
    require_record_fields(
        summary_record,
        "AUXOS_MEMORY_SUMMARY",
        &[
            "regions",
            "usable_regions",
            "total_bytes",
            "usable_bytes",
            "acpi_bytes",
            "reserved_bytes",
            "kernel_bytes",
            "fb_bytes",
            "boot_reclaim_bytes",
        ],
    )?;
    let expected_summary = [
        ("regions", summary.region_count as u64),
        ("usable_regions", summary.usable_regions as u64),
        ("total_bytes", summary.total_bytes),
        ("usable_bytes", summary.usable_bytes),
        ("acpi_bytes", summary.acpi_reclaimable_bytes),
        ("reserved_bytes", summary.reserved_bytes),
        ("kernel_bytes", summary.kernel_and_modules_bytes),
        ("fb_bytes", summary.framebuffer_bytes),
        ("boot_reclaim_bytes", summary.bootloader_reclaimable_bytes),
    ];
    for (field, expected) in expected_summary {
        let actual_text = map_value(summary_record, field);
        let actual = parse_dec_u64(actual_text).ok_or_else(|| {
            error(
                "memory_summary_mismatch",
                format!("AUXOS_MEMORY_SUMMARY.{field} is not decimal"),
            )
        })?;
        if actual != expected {
            return Err(error(
                "memory_summary_mismatch",
                format!("AUXOS_MEMORY_SUMMARY.{field} expected {expected}, got {actual}"),
            ));
        }
    }

    let measurement = require_serial_record(&records, "AUXOS_MEASUREMENT")?;
    require_record_fields(
        measurement,
        "AUXOS_MEASUREMENT",
        &[
            "kernel_sha256",
            "kernel_loaded_sha256",
            "boot_measurement",
            "mmap_sha256",
        ],
    )?;
    let kernel_sha256 = map_value(measurement, "kernel_sha256");
    let kernel_loaded_sha256 = map_value(measurement, "kernel_loaded_sha256");
    let recorded_boot_measurement = map_value(measurement, "boot_measurement");
    let recorded_mmap_sha256 = map_value(measurement, "mmap_sha256");
    let kernel_digest = decode_sha256(kernel_sha256).ok_or_else(|| {
        error(
            "invalid_sha256",
            "AUXOS_MEASUREMENT.kernel_sha256 must be 64 lowercase hex characters",
        )
    })?;
    let loaded_digest = decode_sha256(kernel_loaded_sha256).ok_or_else(|| {
        error(
            "invalid_sha256",
            "AUXOS_MEASUREMENT.kernel_loaded_sha256 must be 64 lowercase hex characters",
        )
    })?;
    let recorded_mmap_digest = decode_sha256(recorded_mmap_sha256).ok_or_else(|| {
        error(
            "invalid_sha256",
            "AUXOS_MEASUREMENT.mmap_sha256 must be 64 lowercase hex characters",
        )
    })?;
    let recorded_boot_digest = decode_sha256(recorded_boot_measurement).ok_or_else(|| {
        error(
            "invalid_sha256",
            "AUXOS_MEASUREMENT.boot_measurement must be 64 lowercase hex characters",
        )
    })?;

    let computed_mmap_digest = memory_map_digest_bytes(&regions);
    if computed_mmap_digest != recorded_mmap_digest {
        return Err(error(
            "mmap_sha256_mismatch",
            format!(
                "AUXOS_MEASUREMENT.mmap_sha256 does not match canonical memory map digest {}",
                sha256_hex(&canonical_memory_map_bytes(&regions))
            ),
        ));
    }

    let mut measurement_input = Vec::new();
    measurement_input.extend_from_slice(MEASUREMENT_DOMAIN);
    measurement_input.extend_from_slice(&kernel_digest);
    measurement_input.extend_from_slice(&loaded_digest);
    measurement_input.extend_from_slice(&1u32.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.flags.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.rsdp.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.kernel_start.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.kernel_size.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_base.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_size.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_width.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_height.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_stride.to_le_bytes());
    measurement_input.extend_from_slice(&handoff.fb_format.raw().to_le_bytes());
    measurement_input.extend_from_slice(&computed_mmap_digest);
    let computed_boot_digest = sha256_bytes(&measurement_input);
    if computed_boot_digest != recorded_boot_digest {
        return Err(error(
            "boot_measurement_mismatch",
            format!(
                "AUXOS_MEASUREMENT.boot_measurement does not match recomputed digest {}",
                sha256_hex(&measurement_input)
            ),
        ));
    }

    let idt_record = require_serial_record(&records, "AUXOS_IDT_SELFTEST")?;
    require_record_fields(idt_record, "AUXOS_IDT_SELFTEST", &["status", "bp_hits"])?;
    if map_value(idt_record, "status") != "pass" || map_value(idt_record, "bp_hits") != "1" {
        return Err(error(
            "idt_selftest_failed",
            "AUXOS_IDT_SELFTEST must report status=pass bp_hits=1",
        ));
    }

    let ready_record = require_serial_record(&records, "AUXOS_BOOT_READY")?;
    require_record_fields(ready_record, "AUXOS_BOOT_READY", &["status"])?;
    if map_value(ready_record, "status") != "ok" {
        return Err(error(
            "boot_not_ready",
            "AUXOS_BOOT_READY must report status=ok",
        ));
    }

    Ok(SerialEvidence {
        machine_vendor,
        memory_regions: regions,
        total_bytes: summary.total_bytes,
        usable_bytes: summary.usable_bytes,
        boot_measurement: recorded_boot_measurement.to_owned(),
        mmap_sha256: recorded_mmap_sha256.to_owned(),
        kernel_sha256: kernel_sha256.to_owned(),
    })
}

fn canonical_memory_map_bytes(regions: &[MemoryRegion]) -> Vec<u8> {
    let mut canonical = Vec::with_capacity(regions.len() * 24);
    for region in regions {
        canonical.extend_from_slice(&region.base.to_le_bytes());
        canonical.extend_from_slice(&region.length.to_le_bytes());
        canonical.extend_from_slice(&region.kind.raw().to_le_bytes());
        canonical.extend_from_slice(&0u32.to_le_bytes());
    }
    canonical
}

fn kernel_kind_compatible_with_firmware(
    kernel: MemoryRegionKind,
    firmware: MemoryRegionKind,
) -> bool {
    matches!(
        (kernel, firmware),
        (MemoryRegionKind::Usable, MemoryRegionKind::Usable)
            | (
                MemoryRegionKind::AcpiReclaimable,
                MemoryRegionKind::AcpiReclaimable
            )
            | (MemoryRegionKind::Reserved, MemoryRegionKind::Reserved)
            | (MemoryRegionKind::KernelAndModules, MemoryRegionKind::Usable)
            | (MemoryRegionKind::Framebuffer, MemoryRegionKind::Reserved)
            | (
                MemoryRegionKind::BootloaderReclaimable,
                MemoryRegionKind::Usable
            )
    )
}

fn merged_compatible_intervals(
    source: &[MemoryRegion],
    predicate: impl Fn(MemoryRegionKind) -> bool,
) -> Vec<(u64, u64)> {
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for region in source {
        if !predicate(region.kind) {
            continue;
        }
        let Some(end) = region.end() else {
            continue;
        };
        if let Some(last) = merged.last_mut()
            && last.1 == region.base
        {
            last.1 = end;
            continue;
        }
        merged.push((region.base, end));
    }
    merged
}

fn interval_covers(intervals: &[(u64, u64)], start: u64, end: u64) -> bool {
    intervals
        .iter()
        .any(|&(interval_start, interval_end)| interval_start <= start && interval_end >= end)
}

fn reconcile_memory_maps(
    kernel_regions: &[MemoryRegion],
    firmware_regions: &[MemoryRegion],
) -> Result<(), ValidationError> {
    for region in kernel_regions {
        let end = region.end().ok_or_else(|| {
            error(
                "region_overflow",
                format!("kernel region at {:#x} overflows", region.base),
            )
        })?;
        let compatible = merged_compatible_intervals(firmware_regions, |firmware_kind| {
            kernel_kind_compatible_with_firmware(region.kind, firmware_kind)
        });
        if !interval_covers(&compatible, region.base, end) {
            return Err(error(
                "memory_map_mismatch",
                format!(
                    "kernel region base={:#x} len={:#x} kind={} is not covered by compatible firmware regions",
                    region.base,
                    region.length,
                    region.kind.as_str()
                ),
            ));
        }
    }
    for region in firmware_regions {
        let end = region.end().ok_or_else(|| {
            error(
                "region_overflow",
                format!("firmware region at {:#x} overflows", region.base),
            )
        })?;
        let compatible = merged_compatible_intervals(kernel_regions, |kernel_kind| {
            kernel_kind_compatible_with_firmware(kernel_kind, region.kind)
        });
        if !interval_covers(&compatible, region.base, end) {
            return Err(error(
                "memory_map_mismatch",
                format!(
                    "firmware region base={:#x} len={:#x} kind={} is not covered by compatible recorded regions",
                    region.base,
                    region.length,
                    region.kind.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// Verify a METAL evidence bundle and return a deterministic structured report.
///
/// This function never fabricates pass evidence: valid fixture bundles report
/// `status=pass_fixture`, `physical_evidence=missing`, and
/// `physical_qualification=blocked`. Even a valid bundle declared `physical` remains
/// `independent_review_required`.
pub fn verify_bundle(bundle_dir: &Path) -> MetalReport {
    let mut errors = Vec::new();
    let mut fields = FailedReportFields::default();

    let manifest = match read_bundle_file(bundle_dir, "manifest.txt", MAX_MANIFEST_BYTES)
        .and_then(|bytes| parse_manifest(&bytes))
    {
        Ok(manifest) => {
            fields.bundle_kind = Some(manifest.bundle_kind);
            fields.board_id = manifest.board_id.clone();
            Some(manifest)
        }
        Err(error) => {
            errors.push(error);
            None
        }
    };

    let mut serial_actual_sha: Option<String> = None;
    let mut serial_evidence: Option<SerialEvidence> = None;
    match read_bundle_file(bundle_dir, "serial.log", MAX_SERIAL_BYTES) {
        Ok(bytes) => {
            let digest = sha256_hex(&bytes);
            fields.serial_log_sha256 = digest.clone();
            serial_actual_sha = Some(digest);
            match parse_serial(&bytes) {
                Ok(serial) => {
                    fields.memory_regions = serial.memory_regions.len();
                    fields.total_bytes = serial.total_bytes;
                    fields.usable_bytes = serial.usable_bytes;
                    fields.boot_measurement = serial.boot_measurement.clone();
                    fields.mmap_sha256 = serial.mmap_sha256.clone();
                    fields.kernel_sha256 = serial.kernel_sha256.clone();
                    serial_evidence = Some(serial);
                }
                Err(error) => errors.push(error),
            }
        }
        Err(error) => errors.push(error),
    }

    let mut firmware_metadata: Option<FirmwareMetadata> = None;
    let mut firmware_metadata_actual_sha: Option<String> = None;
    match read_bundle_file(bundle_dir, "firmware.txt", MAX_FIRMWARE_METADATA_BYTES) {
        Ok(bytes) => {
            let digest = sha256_hex(&bytes);
            fields.firmware_metadata_sha256 = digest.clone();
            firmware_metadata_actual_sha = Some(digest);
            match parse_firmware_metadata(&bytes) {
                Ok(metadata) => {
                    fields.board_revision = metadata.board_revision.clone();
                    fields.firmware_version = metadata.firmware_version.clone();
                    fields.firmware_build_sha256 = metadata.firmware_build_sha256.clone();
                    fields.serial_transport = metadata.serial_transport.clone();
                    fields.serial_settings = metadata.serial_settings.clone();
                    firmware_metadata = Some(metadata);
                }
                Err(error) => errors.push(error),
            }
        }
        Err(error) => errors.push(error),
    }

    let mut firmware_regions: Option<Vec<MemoryRegion>> = None;
    let mut firmware_map_actual_sha: Option<String> = None;
    match read_bundle_file(bundle_dir, "firmware_map.txt", MAX_FIRMWARE_MAP_BYTES) {
        Ok(bytes) => {
            let digest = sha256_hex(&bytes);
            fields.firmware_map_sha256 = digest.clone();
            firmware_map_actual_sha = Some(digest);
            match parse_firmware_map(&bytes) {
                Ok(regions) => {
                    fields.firmware_regions = regions.len();
                    fields.firmware_memory_digest =
                        sha256_hex(&canonical_memory_map_bytes(&regions));
                    firmware_regions = Some(regions);
                }
                Err(error) => errors.push(error),
            }
        }
        Err(error) => errors.push(error),
    }

    if let Some(manifest) = &manifest {
        if let Some(actual) = &serial_actual_sha
            && manifest.serial_log_sha256 != *actual
        {
            errors.push(error(
                "manifest_digest_mismatch",
                "serial.log SHA-256 does not match manifest.txt",
            ));
        }
        if let Some(actual) = &firmware_metadata_actual_sha
            && manifest.firmware_metadata_sha256 != *actual
        {
            errors.push(error(
                "manifest_digest_mismatch",
                "firmware.txt SHA-256 does not match manifest.txt",
            ));
        }
        if let Some(actual) = &firmware_map_actual_sha
            && manifest.firmware_map_sha256 != *actual
        {
            errors.push(error(
                "manifest_digest_mismatch",
                "firmware_map.txt SHA-256 does not match manifest.txt",
            ));
        }
    }

    if let (Some(manifest), Some(metadata)) = (&manifest, &firmware_metadata)
        && manifest.board_id != metadata.board_id
    {
        errors.push(error(
            "board_id_mismatch",
            format!(
                "manifest board_id '{}' disagrees with firmware board_id '{}'",
                manifest.board_id, metadata.board_id
            ),
        ));
    }

    if let (Some(metadata), Some(regions)) = (&firmware_metadata, &firmware_regions) {
        let computed = sha256_hex(&canonical_memory_map_bytes(regions));
        if metadata.firmware_memory_digest != computed {
            errors.push(error(
                "firmware_memory_digest_mismatch",
                "firmware.txt firmware_memory_digest does not match parsed firmware_map.txt",
            ));
        }
    }

    if let (Some(metadata), Some(serial)) = (&firmware_metadata, &serial_evidence)
        && let Some(profile) = find_board_profile(&metadata.board_id)
        && serial.machine_vendor != profile.cpu_vendor
    {
        errors.push(error(
            "board_cpu_mismatch",
            format!(
                "AUXOS_MACHINE vendor '{}' does not match {} profile '{}'",
                serial.machine_vendor, metadata.board_id, profile.cpu_vendor
            ),
        ));
    }

    if let (Some(serial), Some(regions)) = (&serial_evidence, &firmware_regions)
        && let Err(error) = reconcile_memory_maps(&serial.memory_regions, regions)
    {
        errors.push(error);
    }

    let complete = errors.is_empty()
        && manifest.is_some()
        && firmware_metadata.is_some()
        && serial_evidence.is_some()
        && firmware_regions.is_some()
        && serial_actual_sha.is_some()
        && firmware_metadata_actual_sha.is_some()
        && firmware_map_actual_sha.is_some();

    if complete && let Some(manifest) = &manifest {
        let (status, physical_evidence, physical_qualification, blockers) =
            match manifest.bundle_kind {
                BundleKind::Fixture => (
                    ReportStatus::PassFixture,
                    PhysicalEvidence::Missing,
                    PhysicalQualification::Blocked,
                    vec![PHYSICAL_EVIDENCE_MISSING_BLOCKER.to_owned()],
                ),
                BundleKind::Physical => (
                    ReportStatus::ValidatedPhysicalBundle,
                    PhysicalEvidence::DeclaredUnverified,
                    PhysicalQualification::IndependentReviewRequired,
                    vec![INDEPENDENT_REVIEW_BLOCKER.to_owned()],
                ),
            };
        return MetalReport {
            schema_version: REPORT_SCHEMA_VERSION,
            status,
            bundle_kind: Some(manifest.bundle_kind),
            board_id: fields.board_id,
            board_revision: fields.board_revision,
            firmware_version: fields.firmware_version,
            firmware_build_sha256: fields.firmware_build_sha256,
            serial_transport: fields.serial_transport,
            serial_settings: fields.serial_settings,
            memory_regions: fields.memory_regions,
            firmware_regions: fields.firmware_regions,
            total_bytes: fields.total_bytes,
            usable_bytes: fields.usable_bytes,
            boot_measurement: fields.boot_measurement,
            mmap_sha256: fields.mmap_sha256,
            kernel_sha256: fields.kernel_sha256,
            serial_log_sha256: fields.serial_log_sha256,
            firmware_metadata_sha256: fields.firmware_metadata_sha256,
            firmware_map_sha256: fields.firmware_map_sha256,
            firmware_memory_digest: fields.firmware_memory_digest,
            physical_evidence,
            physical_qualification,
            blockers,
            errors: Vec::new(),
        };
    }

    if errors.is_empty() {
        errors.push(error(
            "incomplete_bundle",
            "evidence bundle did not produce all required artifacts",
        ));
    }
    fields.errors = errors;
    MetalReport::failed(fields)
}
