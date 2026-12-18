#![forbid(unsafe_code)]
#![allow(unused_results)]

use std::error::Error;
use std::fs;
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::Command;

use auxos_metal_bringup::{
    INDEPENDENT_REVIEW_BLOCKER, MetalReport, PHYSICAL_EVIDENCE_MISSING_BLOCKER, PhysicalEvidence,
    PhysicalQualification, ReportStatus, board_profiles, sha256_hex, verify_bundle,
};

type TestResult = Result<(), Box<dyn Error>>;

const FIXTURE_FILES: [&str; 4] = [
    "manifest.txt",
    "serial.log",
    "firmware.txt",
    "firmware_map.txt",
];

#[derive(Debug)]
struct TempBundle {
    path: PathBuf,
}

impl Drop for TempBundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fresh_bundle(name: &str, fixture: &str) -> Result<TempBundle, Box<dyn Error>> {
    let path =
        std::env::temp_dir().join(format!("auxos-metal-bringup-{}-{name}", std::process::id()));
    if path.exists() {
        fs::remove_dir_all(&path)?;
    }
    fs::create_dir_all(&path)?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    for file in FIXTURE_FILES {
        fs::copy(source.join(file), path.join(file))?;
    }
    Ok(TempBundle { path })
}

fn fixture_dir(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
}

fn set_key(text: &str, key: &str, value: &str) -> Result<String, IoError> {
    let prefix = format!("{key}=");
    let mut found = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.starts_with(&prefix) {
            lines.push(format!("{prefix}{value}"));
            found = true;
        } else {
            lines.push(line.to_owned());
        }
    }
    if !found {
        return Err(IoError::new(
            ErrorKind::NotFound,
            format!("field {key} not found"),
        ));
    }
    Ok(format!("{}\n", lines.join("\n")))
}

fn replace_once(text: &str, needle: &str, replacement: &str) -> Result<String, IoError> {
    if !text.contains(needle) {
        return Err(IoError::new(
            ErrorKind::NotFound,
            format!("token {needle} not found"),
        ));
    }
    Ok(text.replacen(needle, replacement, 1))
}

fn rewrite_manifest_digests(bundle_dir: &Path) -> Result<(), IoError> {
    let manifest_path = bundle_dir.join("manifest.txt");
    let mut manifest = fs::read_to_string(&manifest_path)?;
    for (key, file) in [
        ("serial_log_sha256", "serial.log"),
        ("firmware_metadata_sha256", "firmware.txt"),
        ("firmware_map_sha256", "firmware_map.txt"),
    ] {
        let bytes = fs::read(bundle_dir.join(file))?;
        manifest = set_key(&manifest, key, &sha256_hex(&bytes))?;
    }
    fs::write(manifest_path, manifest)
}

fn parse_hex(text: &str) -> Result<u64, IoError> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(digits, 16)
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "invalid hex value"))
}

fn kind_raw(kind: &str) -> Result<u32, IoError> {
    match kind {
        "usable" => Ok(1),
        "acpi_reclaimable" => Ok(2),
        "reserved" => Ok(3),
        "kernel_and_modules" => Ok(4),
        "framebuffer" => Ok(5),
        "bootloader_reclaimable" => Ok(6),
        _ => Err(IoError::new(
            ErrorKind::InvalidData,
            format!("unknown kind {kind}"),
        )),
    }
}

fn rewrite_firmware_memory_digest(bundle_dir: &Path) -> Result<(), IoError> {
    let map_text = fs::read_to_string(bundle_dir.join("firmware_map.txt"))?;
    let mut canonical = Vec::new();
    for line in map_text.lines() {
        let line = line.trim();
        if !line.starts_with("firmware_region ") {
            continue;
        }
        let mut base = None;
        let mut length = None;
        let mut kind = None;
        for token in line.split_whitespace().skip(1) {
            let (key, value) = token.split_once('=').ok_or_else(|| {
                IoError::new(ErrorKind::InvalidData, "malformed firmware region token")
            })?;
            match key {
                "base" => base = Some(parse_hex(value)?),
                "len" => length = Some(parse_hex(value)?),
                "kind" => kind = Some(kind_raw(value)?),
                _ => {}
            }
        }
        let base = base.ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing base"))?;
        let length = length.ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing len"))?;
        let kind = kind.ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing kind"))?;
        canonical.extend_from_slice(&base.to_le_bytes());
        canonical.extend_from_slice(&length.to_le_bytes());
        canonical.extend_from_slice(&kind.to_le_bytes());
        canonical.extend_from_slice(&0u32.to_le_bytes());
    }
    let digest = sha256_hex(&canonical);
    let firmware_path = bundle_dir.join("firmware.txt");
    let firmware = fs::read_to_string(&firmware_path)?;
    let firmware = set_key(&firmware, "firmware_memory_digest", &digest)?;
    fs::write(firmware_path, firmware)
}

fn error_codes(report: &MetalReport) -> Vec<&'static str> {
    report.errors.iter().map(|error| error.code).collect()
}

fn has_code(report: &MetalReport, code: &str) -> bool {
    report.errors.iter().any(|error| error.code == code)
}

fn assert_honest_failure(report: &MetalReport, expected_code: &str) -> TestResult {
    assert_eq!(report.status, ReportStatus::Fail);
    assert!(!report.is_valid());
    assert!(
        has_code(report, expected_code),
        "expected error code {expected_code}, got {:?}",
        error_codes(report)
    );
    assert_eq!(report.physical_evidence, PhysicalEvidence::Missing);
    assert_eq!(
        report.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert_eq!(
        report.blockers,
        vec![PHYSICAL_EVIDENCE_MISSING_BLOCKER.to_owned()]
    );
    let text = report.render_text();
    assert!(text.contains("status=fail"));
    assert!(text.contains("physical_evidence=missing"));
    assert!(text.contains("physical_qualification=blocked"));
    let json = report.render_json();
    assert!(json.contains("\"status\": \"fail\""));
    assert!(json.contains("\"physical_evidence\": \"missing\""));
    Ok(())
}

#[test]
fn verify_fixture_bundles_and_report_determinism() -> TestResult {
    let profiles = board_profiles();
    assert_eq!(profiles.len(), 2);
    assert!(profiles.iter().any(|p| p.board_id == "primary-x86_64"));
    assert!(profiles.iter().any(|p| p.board_id == "alternate-x86_64"));

    let primary = verify_bundle(&fixture_dir("primary-x86_64"));
    assert!(primary.is_valid());
    assert_eq!(primary.status, ReportStatus::PassFixture);
    assert_eq!(primary.board_id, "primary-x86_64");
    assert_eq!(primary.board_revision, "FIXTURE-P3T-G2-REV-A");
    assert_eq!(primary.firmware_version, "FIXTURE-LENOVO-N3WK-1.0");
    assert_eq!(primary.serial_transport, "rs232");
    assert_eq!(primary.serial_settings, "115200-8N1");
    assert_eq!(primary.memory_regions, 10);
    assert_eq!(primary.firmware_regions, 7);
    assert_eq!(primary.total_bytes, 2_147_483_648);
    assert_eq!(primary.usable_bytes, 2_111_827_968);
    assert_eq!(primary.physical_evidence, PhysicalEvidence::Missing);
    assert_eq!(
        primary.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert_eq!(
        primary.blockers,
        vec![PHYSICAL_EVIDENCE_MISSING_BLOCKER.to_owned()]
    );
    assert!(primary.errors.is_empty());
    assert_eq!(
        primary.boot_measurement,
        "d52be2060e284b76bbee43a5aded25b2c2acd8734b2334a386d856479e076e67"
    );
    assert_eq!(
        primary.mmap_sha256,
        "7e4387927a8c82866ea152bcf024bcb2d59facd1aec633fc9a8fe3af61d29abe"
    );

    let text = primary.render_text();
    assert!(text.contains("status=pass_fixture"));
    assert!(text.contains("physical_evidence=missing"));
    assert!(text.contains("physical_qualification=blocked"));
    assert!(text.contains("blockers=physical_evidence=missing"));
    let json = primary.render_json();
    assert!(json.contains("\"status\": \"pass_fixture\""));
    assert!(json.contains("\"physical_evidence\": \"missing\""));
    assert!(json.contains("\"physical_qualification\": \"blocked\""));

    let primary_again = verify_bundle(&fixture_dir("primary-x86_64"));
    assert_eq!(primary.render_text(), primary_again.render_text());
    assert_eq!(primary.render_json(), primary_again.render_json());

    let alternate = verify_bundle(&fixture_dir("alternate-x86_64"));
    assert!(alternate.is_valid());
    assert_eq!(alternate.status, ReportStatus::PassFixture);
    assert_eq!(alternate.board_id, "alternate-x86_64");
    assert_eq!(alternate.board_revision, "FIXTURE-FW-DESK-REV-A");
    assert_eq!(alternate.firmware_version, "FIXTURE-FW-INSYDE-1.0");
    assert_eq!(alternate.serial_transport, "pcie_16550_uart");
    assert_eq!(alternate.memory_regions, 10);
    assert_eq!(alternate.firmware_regions, 7);
    assert_eq!(alternate.physical_evidence, PhysicalEvidence::Missing);
    assert_eq!(
        alternate.physical_qualification,
        PhysicalQualification::Blocked
    );
    assert!(alternate.errors.is_empty());

    println!(
        "METAL_DRILL status=pass_fixture valid_fixtures=2 boot_measurement_verified=2 memory_map_reconciled=2 firmware_identity_verified=2 physical_evidence=missing physical_qualification=blocked"
    );
    Ok(())
}

#[test]
fn rejects_boot_measurement_and_kernel_layout_mismatch() -> TestResult {
    let measurement_bundle = fresh_bundle("measurement", "primary-x86_64")?;
    let serial_path = measurement_bundle.path.join("serial.log");
    let serial = fs::read_to_string(&serial_path)?;
    let marker = "boot_measurement=";
    let marker_index = serial
        .find(marker)
        .ok_or_else(|| IoError::new(ErrorKind::NotFound, "missing boot_measurement"))?
        + marker.len();
    let mut bytes = serial.into_bytes();
    bytes[marker_index] = if bytes[marker_index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let mutated = String::from_utf8(bytes)
        .map_err(|_| IoError::new(ErrorKind::InvalidData, "invalid utf8"))?;
    fs::write(&serial_path, mutated)?;
    rewrite_manifest_digests(&measurement_bundle.path)?;
    let report = verify_bundle(&measurement_bundle.path);
    assert_honest_failure(&report, "boot_measurement_mismatch")?;
    assert_eq!(report.errors.len(), 1);

    let layout_bundle = fresh_bundle("layout", "primary-x86_64")?;
    let layout_serial_path = layout_bundle.path.join("serial.log");
    let layout_serial = fs::read_to_string(&layout_serial_path)?;
    let mutated_layout = replace_once(
        &layout_serial,
        "rodata=0x0000000002020000",
        "rodata=0x0000000002021000",
    )?;
    fs::write(&layout_serial_path, mutated_layout)?;
    rewrite_manifest_digests(&layout_bundle.path)?;
    let layout_report = verify_bundle(&layout_bundle.path);
    assert_honest_failure(&layout_report, "invalid_kernel_layout")
}

#[test]
fn rejects_memory_map_reconciliation_and_overlap_errors() -> TestResult {
    let mismatch_bundle = fresh_bundle("reconcile", "primary-x86_64")?;
    let firmware_map_path = mismatch_bundle.path.join("firmware_map.txt");
    let firmware_map = fs::read_to_string(&firmware_map_path)?;
    let mutated_map = replace_once(
        &firmware_map,
        "firmware_region base=0x0000000000100000 len=0x0000000001f00000 kind=usable",
        "firmware_region base=0x0000000000100000 len=0x0000000001f00000 kind=reserved",
    )?;
    fs::write(&firmware_map_path, mutated_map)?;
    rewrite_firmware_memory_digest(&mismatch_bundle.path)?;
    rewrite_manifest_digests(&mismatch_bundle.path)?;
    let mismatch_report = verify_bundle(&mismatch_bundle.path);
    assert_honest_failure(&mismatch_report, "memory_map_mismatch")?;
    assert_eq!(mismatch_report.errors.len(), 1);

    let overlap_bundle = fresh_bundle("overlap", "primary-x86_64")?;
    let overlap_serial_path = overlap_bundle.path.join("serial.log");
    let overlap_serial = fs::read_to_string(&overlap_serial_path)?;
    let mutated_overlap = replace_once(
        &overlap_serial,
        "AUXOS_MEMORY_REGION index=2 base=0x0000000000100000 len=0x1f00000 kind=usable",
        "AUXOS_MEMORY_REGION index=2 base=0x00000000000a0000 len=0x1f00000 kind=usable",
    )?;
    fs::write(&overlap_serial_path, mutated_overlap)?;
    rewrite_manifest_digests(&overlap_bundle.path)?;
    let overlap_report = verify_bundle(&overlap_bundle.path);
    assert_honest_failure(&overlap_report, "overlapping_memory_regions")?;

    let firmware_overlap_bundle = fresh_bundle("fw-overlap", "primary-x86_64")?;
    let fw_overlap_map_path = firmware_overlap_bundle.path.join("firmware_map.txt");
    let fw_overlap_map = fs::read_to_string(&fw_overlap_map_path)?;
    let mutated_fw_overlap = replace_once(
        &fw_overlap_map,
        "firmware_region base=0x00000000000a0000 len=0x0000000000060000 kind=usable",
        "firmware_region base=0x0000000000000000 len=0x0000000000060000 kind=usable",
    )?;
    fs::write(&fw_overlap_map_path, mutated_fw_overlap)?;
    rewrite_manifest_digests(&firmware_overlap_bundle.path)?;
    let fw_overlap_report = verify_bundle(&firmware_overlap_bundle.path);
    assert_honest_failure(&fw_overlap_report, "overlapping_firmware_regions")
}

#[test]
fn rejects_corrupt_tampered_and_emulated_evidence() -> TestResult {
    let corrupt_bundle = fresh_bundle("corrupt", "primary-x86_64")?;
    let serial_path = corrupt_bundle.path.join("serial.log");
    let mut serial = fs::read(&serial_path)?;
    let last_index = serial
        .len()
        .checked_sub(2)
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "serial too short"))?;
    serial[last_index] ^= 0x01;
    fs::write(&serial_path, serial)?;
    let corrupt_report = verify_bundle(&corrupt_bundle.path);
    assert_honest_failure(&corrupt_report, "manifest_digest_mismatch")?;

    let malformed_bundle = fresh_bundle("malformed", "primary-x86_64")?;
    let manifest_path = malformed_bundle.path.join("manifest.txt");
    let manifest = fs::read_to_string(&manifest_path)?;
    fs::write(&manifest_path, format!("{manifest}not-a-key-value-line\n"))?;
    let malformed_report = verify_bundle(&malformed_bundle.path);
    assert_honest_failure(&malformed_report, "malformed_evidence")?;

    let emulated_bundle = fresh_bundle("emulated", "primary-x86_64")?;
    let em_manifest_path = emulated_bundle.path.join("manifest.txt");
    let em_manifest = set_key(
        &fs::read_to_string(&em_manifest_path)?,
        "board_id",
        "qemu-q35-reference",
    )?;
    fs::write(&em_manifest_path, em_manifest)?;
    let em_firmware_path = emulated_bundle.path.join("firmware.txt");
    let em_firmware = set_key(
        &fs::read_to_string(&em_firmware_path)?,
        "board_id",
        "qemu-q35-reference",
    )?;
    fs::write(&em_firmware_path, em_firmware)?;
    rewrite_manifest_digests(&emulated_bundle.path)?;
    let emulated_report = verify_bundle(&emulated_bundle.path);
    assert_honest_failure(&emulated_report, "emulated_board_rejected")?;
    Ok(())
}

#[test]
fn rejects_placeholder_identity_cpu_and_firmware_digest_errors() -> TestResult {
    let placeholder_bundle = fresh_bundle("placeholder", "primary-x86_64")?;
    let firmware_path = placeholder_bundle.path.join("firmware.txt");
    let firmware = fs::read_to_string(&firmware_path)?;
    let mutated = set_key(&firmware, "board_revision", "pending_physical_probe")?;
    fs::write(&firmware_path, mutated)?;
    rewrite_manifest_digests(&placeholder_bundle.path)?;
    let placeholder_report = verify_bundle(&placeholder_bundle.path);
    assert_honest_failure(&placeholder_report, "placeholder_field")?;

    let firmware_version_bundle = fresh_bundle("fw-version", "primary-x86_64")?;
    let fw_version_path = firmware_version_bundle.path.join("firmware.txt");
    let fw_version = fs::read_to_string(&fw_version_path)?;
    let mutated_version = set_key(&fw_version, "firmware_version", "TBD")?;
    fs::write(&fw_version_path, mutated_version)?;
    rewrite_manifest_digests(&firmware_version_bundle.path)?;
    let fw_version_report = verify_bundle(&firmware_version_bundle.path);
    assert_honest_failure(&fw_version_report, "placeholder_field")?;

    let identity_bundle = fresh_bundle("identity", "primary-x86_64")?;
    let identity_fw_path = identity_bundle.path.join("firmware.txt");
    let identity_fw = fs::read_to_string(&identity_fw_path)?;
    let mutated_identity = set_key(&identity_fw, "board_manufacturer", "OtherVendor")?;
    fs::write(&identity_fw_path, mutated_identity)?;
    rewrite_manifest_digests(&identity_bundle.path)?;
    let identity_report = verify_bundle(&identity_bundle.path);
    assert_honest_failure(&identity_report, "board_identity_mismatch")?;

    let cpu_bundle = fresh_bundle("cpu", "primary-x86_64")?;
    let cpu_serial_path = cpu_bundle.path.join("serial.log");
    let cpu_serial = fs::read_to_string(&cpu_serial_path)?;
    let mutated_cpu = replace_once(&cpu_serial, "vendor=GenuineIntel", "vendor=AuthenticAMD")?;
    fs::write(&cpu_serial_path, mutated_cpu)?;
    rewrite_manifest_digests(&cpu_bundle.path)?;
    let cpu_report = verify_bundle(&cpu_bundle.path);
    assert_honest_failure(&cpu_report, "board_cpu_mismatch")?;

    let digest_bundle = fresh_bundle("fw-digest", "primary-x86_64")?;
    let digest_fw_path = digest_bundle.path.join("firmware.txt");
    let digest_fw = fs::read_to_string(&digest_fw_path)?;
    let mutated_digest = set_key(
        &digest_fw,
        "firmware_memory_digest",
        "0000000000000000000000000000000000000000000000000000000000000000",
    )?;
    fs::write(&digest_fw_path, mutated_digest)?;
    rewrite_manifest_digests(&digest_bundle.path)?;
    let digest_report = verify_bundle(&digest_bundle.path);
    assert_honest_failure(&digest_report, "firmware_memory_digest_mismatch")?;
    Ok(())
}

#[test]
fn physical_declared_bundle_still_requires_independent_review() -> TestResult {
    let bundle = fresh_bundle("physical-declared", "primary-x86_64")?;
    let manifest_path = bundle.path.join("manifest.txt");
    let manifest = fs::read_to_string(&manifest_path)?;
    let mutated = set_key(&manifest, "bundle_kind", "physical")?;
    fs::write(&manifest_path, mutated)?;
    let report = verify_bundle(&bundle.path);
    assert!(report.is_valid());
    assert_eq!(report.status, ReportStatus::ValidatedPhysicalBundle);
    assert_eq!(
        report.physical_evidence,
        PhysicalEvidence::DeclaredUnverified
    );
    assert_eq!(
        report.physical_qualification,
        PhysicalQualification::IndependentReviewRequired
    );
    assert_eq!(report.blockers, vec![INDEPENDENT_REVIEW_BLOCKER.to_owned()]);
    assert_ne!(report.status, ReportStatus::PassFixture);
    assert_ne!(
        report.physical_qualification,
        PhysicalQualification::Blocked
    );
    let text = report.render_text();
    assert!(text.contains("status=validated_physical_bundle"));
    assert!(text.contains("physical_evidence=declared_unverified"));
    assert!(!text.contains("physical_qualification=blocked"));
    Ok(())
}

#[test]
fn cli_emits_structured_reports_and_fails_on_bad_bundle() -> TestResult {
    let fixture = fixture_dir("primary-x86_64");
    let output = Command::new(env!("CARGO_BIN_EXE_auxos-metal-bringup"))
        .arg("verify")
        .arg(&fixture)
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("METAL_REPORT status=pass_fixture"));
    assert!(stdout.contains("physical_evidence=missing"));
    assert!(stdout.contains("physical_qualification=blocked"));

    let json_output = Command::new(env!("CARGO_BIN_EXE_auxos-metal-bringup"))
        .arg("verify")
        .arg(&fixture)
        .arg("--format")
        .arg("json")
        .output()?;
    assert!(json_output.status.success());
    let json_stdout = String::from_utf8(json_output.stdout)?;
    assert!(json_stdout.contains("\"status\": \"pass_fixture\""));
    assert!(json_stdout.contains("\"physical_evidence\": \"missing\""));

    let bad_bundle = fresh_bundle("cli-bad", "primary-x86_64")?;
    let serial_path = bad_bundle.path.join("serial.log");
    let mut serial = fs::read(&serial_path)?;
    serial[0] ^= 0x01;
    fs::write(&serial_path, serial)?;
    let bad_output = Command::new(env!("CARGO_BIN_EXE_auxos-metal-bringup"))
        .arg("verify")
        .arg(&bad_bundle.path)
        .output()?;
    assert_eq!(bad_output.status.code(), Some(1));
    let bad_stdout = String::from_utf8(bad_output.stdout)?;
    assert!(bad_stdout.contains("METAL_REPORT status=fail"));
    assert!(bad_stdout.contains("physical_evidence=missing"));
    assert!(bad_stdout.contains("METAL_ERROR code=manifest_digest_mismatch"));
    Ok(())
}

#[test]
fn rejects_serial_failures_duplicates_and_mmap_digest_mismatch() -> TestResult {
    let failure_bundle = fresh_bundle("serial-failure", "primary-x86_64")?;
    let failure_path = failure_bundle.path.join("serial.log");
    let failure_serial = fs::read_to_string(&failure_path)?;
    fs::write(
        &failure_path,
        format!("{failure_serial}AUXOS_VM_FAIL reason=fixture_failure\n"),
    )?;
    rewrite_manifest_digests(&failure_bundle.path)?;
    assert_honest_failure(
        &verify_bundle(&failure_bundle.path),
        "serial_failure_record",
    )?;

    let duplicate_bundle = fresh_bundle("serial-duplicate", "primary-x86_64")?;
    let duplicate_path = duplicate_bundle.path.join("serial.log");
    let duplicate_serial = fs::read_to_string(&duplicate_path)?;
    fs::write(
        &duplicate_path,
        format!("{duplicate_serial}AUXOS_BOOT_READY status=ok\n"),
    )?;
    rewrite_manifest_digests(&duplicate_bundle.path)?;
    assert_honest_failure(
        &verify_bundle(&duplicate_bundle.path),
        "serial_duplicate_record",
    )?;

    let mmap_bundle = fresh_bundle("mmap-digest", "primary-x86_64")?;
    let mmap_path = mmap_bundle.path.join("serial.log");
    let mmap_serial = fs::read_to_string(&mmap_path)?;
    let mutated_mmap = replace_once(
        &mmap_serial,
        "mmap_sha256=7e4387927a8c82866ea152bcf024bcb2d59facd1aec633fc9a8fe3af61d29abe",
        "mmap_sha256=8e4387927a8c82866ea152bcf024bcb2d59facd1aec633fc9a8fe3af61d29abe",
    )?;
    fs::write(&mmap_path, mutated_mmap)?;
    rewrite_manifest_digests(&mmap_bundle.path)?;
    assert_honest_failure(&verify_bundle(&mmap_bundle.path), "mmap_sha256_mismatch")?;
    Ok(())
}

#[test]
fn rejects_identity_schema_framebuffer_and_missing_evidence() -> TestResult {
    let transport_bundle = fresh_bundle("transport", "primary-x86_64")?;
    let transport_path = transport_bundle.path.join("firmware.txt");
    let transport_fw = fs::read_to_string(&transport_path)?;
    fs::write(
        &transport_path,
        set_key(&transport_fw, "serial_transport", "usb_dbc")?,
    )?;
    rewrite_manifest_digests(&transport_bundle.path)?;
    assert_honest_failure(
        &verify_bundle(&transport_bundle.path),
        "unsupported_serial_transport",
    )?;

    let settings_bundle = fresh_bundle("settings", "primary-x86_64")?;
    let settings_path = settings_bundle.path.join("firmware.txt");
    let settings_fw = fs::read_to_string(&settings_path)?;
    fs::write(
        &settings_path,
        set_key(&settings_fw, "serial_settings", "9600-8N1")?,
    )?;
    rewrite_manifest_digests(&settings_bundle.path)?;
    assert_honest_failure(
        &verify_bundle(&settings_bundle.path),
        "invalid_serial_settings",
    )?;

    let vendor_bundle = fresh_bundle("firmware-vendor", "primary-x86_64")?;
    let vendor_path = vendor_bundle.path.join("firmware.txt");
    let vendor_fw = fs::read_to_string(&vendor_path)?;
    fs::write(&vendor_path, set_key(&vendor_fw, "firmware_vendor", "TBD")?)?;
    rewrite_manifest_digests(&vendor_bundle.path)?;
    assert_honest_failure(&verify_bundle(&vendor_bundle.path), "placeholder_field")?;

    let board_mismatch_bundle = fresh_bundle("board-mismatch", "primary-x86_64")?;
    let board_mismatch_manifest_path = board_mismatch_bundle.path.join("manifest.txt");
    let board_mismatch_manifest = fs::read_to_string(&board_mismatch_manifest_path)?;
    fs::write(
        &board_mismatch_manifest_path,
        set_key(&board_mismatch_manifest, "board_id", "alternate-x86_64")?,
    )?;
    assert_honest_failure(
        &verify_bundle(&board_mismatch_bundle.path),
        "board_id_mismatch",
    )?;

    let framebuffer_bundle = fresh_bundle("framebuffer", "primary-x86_64")?;
    let framebuffer_path = framebuffer_bundle.path.join("serial.log");
    let framebuffer_serial = fs::read_to_string(&framebuffer_path)?;
    fs::write(
        &framebuffer_path,
        replace_once(&framebuffer_serial, "fb_stride=1280", "fb_stride=1000")?,
    )?;
    rewrite_manifest_digests(&framebuffer_bundle.path)?;
    assert_honest_failure(
        &verify_bundle(&framebuffer_bundle.path),
        "invalid_framebuffer",
    )?;

    let schema_bundle = fresh_bundle("schema", "primary-x86_64")?;
    let schema_path = schema_bundle.path.join("manifest.txt");
    let schema_manifest = fs::read_to_string(&schema_path)?;
    fs::write(
        &schema_path,
        set_key(&schema_manifest, "schema_version", "2")?,
    )?;
    assert_honest_failure(&verify_bundle(&schema_bundle.path), "unsupported_schema")?;

    let unknown_bundle = fresh_bundle("unknown-board", "primary-x86_64")?;
    let unknown_path = unknown_bundle.path.join("manifest.txt");
    let unknown_manifest = fs::read_to_string(&unknown_path)?;
    fs::write(
        &unknown_path,
        set_key(&unknown_manifest, "board_id", "unknown-board")?,
    )?;
    assert_honest_failure(&verify_bundle(&unknown_bundle.path), "unsupported_board")?;

    let missing_bundle = fresh_bundle("missing-file", "primary-x86_64")?;
    fs::remove_file(missing_bundle.path.join("firmware_map.txt"))?;
    assert_honest_failure(&verify_bundle(&missing_bundle.path), "missing_file")?;
    Ok(())
}

#[test]
fn failed_physical_declared_bundle_stays_blocked() -> TestResult {
    let bundle = fresh_bundle("physical-failure", "primary-x86_64")?;
    let manifest_path = bundle.path.join("manifest.txt");
    let manifest = fs::read_to_string(&manifest_path)?;
    fs::write(
        &manifest_path,
        set_key(&manifest, "bundle_kind", "physical")?,
    )?;
    let serial_path = bundle.path.join("serial.log");
    let mut serial = fs::read(&serial_path)?;
    serial[0] ^= 0x01;
    fs::write(&serial_path, serial)?;
    let report = verify_bundle(&bundle.path);
    assert_honest_failure(&report, "manifest_digest_mismatch")?;
    let text = report.render_text();
    assert!(text.contains("bundle_kind=physical"));
    assert!(text.contains("physical_qualification=blocked"));
    assert!(!text.contains("physical_evidence=declared_unverified"));
    assert!(!text.contains("status=validated_physical_bundle"));
    Ok(())
}
