//! Structured report types and deterministic text/JSON renderers for METAL evidence checks.

use core::fmt;

/// Report schema version emitted by the verifier.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Machine-readable blocker token recorded when no physical capture is present.
pub const PHYSICAL_EVIDENCE_MISSING_BLOCKER: &str = "physical_evidence=missing";

/// Blocker token recorded when a self-declared physical bundle still needs independent review.
pub const INDEPENDENT_REVIEW_BLOCKER: &str = "independent_physical_review_required";

/// A single deterministic validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// Deterministic human-readable detail.
    pub detail: String,
}

impl ValidationError {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

/// Declared evidence class from `manifest.txt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    /// Synthetic or software-generated fixture bundle; never physical evidence.
    Fixture,
    /// Bundle declared as a native physical hardware capture; still requires independent review.
    Physical,
}

impl BundleKind {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "fixture" => Some(Self::Fixture),
            "physical" => Some(Self::Physical),
            _ => None,
        }
    }

    /// Lowercase wire name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixture => "fixture",
            Self::Physical => "physical",
        }
    }
}

/// Overall verifier outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportStatus {
    /// All deterministic checks passed for a fixture bundle; physical qualification is blocked.
    PassFixture,
    /// All deterministic checks passed for a bundle declared physical; independent review remains.
    ValidatedPhysicalBundle,
    /// One or more evidence checks failed.
    Fail,
}

impl ReportStatus {
    /// Lowercase wire name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PassFixture => "pass_fixture",
            Self::ValidatedPhysicalBundle => "validated_physical_bundle",
            Self::Fail => "fail",
        }
    }
}

/// Whether native physical evidence is present in the evaluated bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalEvidence {
    /// Fixture-only or failed records; no accepted physical capture is present.
    Missing,
    /// A bundle self-declared as physical passed deterministic checks; the bytes are not
    /// authenticated as hardware provenance and still require independent review.
    DeclaredUnverified,
}

impl PhysicalEvidence {
    /// Lowercase wire name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::DeclaredUnverified => "declared_unverified",
        }
    }
}

/// Physical qualification disposition. This verifier never claims METAL completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalQualification {
    /// Physical acceptance is blocked by missing or unverified native evidence.
    Blocked,
    /// Deterministic checks passed for a physical-declared bundle; human/independent review remains.
    IndependentReviewRequired,
}

impl PhysicalQualification {
    /// Lowercase wire name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::IndependentReviewRequired => "independent_review_required",
        }
    }
}

/// Deterministic structured METAL bring-up evidence report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Overall verifier outcome.
    pub status: ReportStatus,
    /// Declared evidence class, or `None` if the manifest was unreadable.
    pub bundle_kind: Option<BundleKind>,
    /// Board identifier from the bundle.
    pub board_id: String,
    /// Measured board revision from firmware metadata.
    pub board_revision: String,
    /// Measured firmware version from firmware metadata.
    pub firmware_version: String,
    /// Measured firmware build digest from firmware metadata.
    pub firmware_build_sha256: String,
    /// Serial transport used for native boot output.
    pub serial_transport: String,
    /// Serial framing settings (must be 115200-8N1).
    pub serial_settings: String,
    /// Number of parsed handoff/recorded memory regions.
    pub memory_regions: usize,
    /// Number of firmware memory map regions.
    pub firmware_regions: usize,
    /// Total bytes across recorded memory regions.
    pub total_bytes: u64,
    /// Usable bytes across recorded memory regions.
    pub usable_bytes: u64,
    /// Recomputed canonical boot measurement digest.
    pub boot_measurement: String,
    /// Recomputed canonical handoff memory map digest.
    pub mmap_sha256: String,
    /// Kernel ELF digest recorded in serial measurement.
    pub kernel_sha256: String,
    /// SHA-256 of raw `serial.log` bytes.
    pub serial_log_sha256: String,
    /// SHA-256 of raw `firmware.txt` bytes.
    pub firmware_metadata_sha256: String,
    /// SHA-256 of raw `firmware_map.txt` bytes.
    pub firmware_map_sha256: String,
    /// Canonical digest over parsed firmware memory regions.
    pub firmware_memory_digest: String,
    /// Physical evidence availability.
    pub physical_evidence: PhysicalEvidence,
    /// Physical qualification disposition.
    pub physical_qualification: PhysicalQualification,
    /// Blocker tokens explaining why physical qualification is not claimed.
    pub blockers: Vec<String>,
    /// Deterministic validation errors (empty on pass).
    pub errors: Vec<ValidationError>,
}

impl MetalReport {
    pub(crate) fn failed(bottom: FailedReportFields) -> Self {
        let blockers = vec![PHYSICAL_EVIDENCE_MISSING_BLOCKER.to_owned()];
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            status: ReportStatus::Fail,
            bundle_kind: bottom.bundle_kind,
            board_id: bottom.board_id,
            board_revision: bottom.board_revision,
            firmware_version: bottom.firmware_version,
            firmware_build_sha256: bottom.firmware_build_sha256,
            serial_transport: bottom.serial_transport,
            serial_settings: bottom.serial_settings,
            memory_regions: bottom.memory_regions,
            firmware_regions: bottom.firmware_regions,
            total_bytes: bottom.total_bytes,
            usable_bytes: bottom.usable_bytes,
            boot_measurement: bottom.boot_measurement,
            mmap_sha256: bottom.mmap_sha256,
            kernel_sha256: bottom.kernel_sha256,
            serial_log_sha256: bottom.serial_log_sha256,
            firmware_metadata_sha256: bottom.firmware_metadata_sha256,
            firmware_map_sha256: bottom.firmware_map_sha256,
            firmware_memory_digest: bottom.firmware_memory_digest,
            physical_evidence: PhysicalEvidence::Missing,
            physical_qualification: PhysicalQualification::Blocked,
            blockers,
            errors: bottom.errors,
        }
    }

    /// Whether all deterministic evidence checks passed.
    pub fn is_valid(&self) -> bool {
        self.status != ReportStatus::Fail && self.errors.is_empty()
    }

    /// Render the deterministic key=value report line plus optional error lines.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("METAL_REPORT");
        out.push_str(" status=");
        out.push_str(self.status.as_str());
        out.push_str(" schema=");
        out.push_str(&self.schema_version.to_string());
        out.push_str(" bundle_kind=");
        out.push_str(self.bundle_kind.map_or("unknown", BundleKind::as_str));
        out.push_str(" board_id=");
        out.push_str(field_or_unavailable(&self.board_id));
        out.push_str(" board_revision=");
        out.push_str(field_or_unavailable(&self.board_revision));
        out.push_str(" firmware_version=");
        out.push_str(field_or_unavailable(&self.firmware_version));
        out.push_str(" firmware_build_sha256=");
        out.push_str(field_or_unavailable(&self.firmware_build_sha256));
        out.push_str(" serial_transport=");
        out.push_str(field_or_unavailable(&self.serial_transport));
        out.push_str(" serial_settings=");
        out.push_str(field_or_unavailable(&self.serial_settings));
        out.push_str(" memory_regions=");
        out.push_str(&self.memory_regions.to_string());
        out.push_str(" firmware_regions=");
        out.push_str(&self.firmware_regions.to_string());
        out.push_str(" total_bytes=");
        out.push_str(&self.total_bytes.to_string());
        out.push_str(" usable_bytes=");
        out.push_str(&self.usable_bytes.to_string());
        out.push_str(" boot_measurement=");
        out.push_str(field_or_unavailable(&self.boot_measurement));
        out.push_str(" mmap_sha256=");
        out.push_str(field_or_unavailable(&self.mmap_sha256));
        out.push_str(" kernel_sha256=");
        out.push_str(field_or_unavailable(&self.kernel_sha256));
        out.push_str(" serial_log_sha256=");
        out.push_str(field_or_unavailable(&self.serial_log_sha256));
        out.push_str(" firmware_metadata_sha256=");
        out.push_str(field_or_unavailable(&self.firmware_metadata_sha256));
        out.push_str(" firmware_map_sha256=");
        out.push_str(field_or_unavailable(&self.firmware_map_sha256));
        out.push_str(" firmware_memory_digest=");
        out.push_str(field_or_unavailable(&self.firmware_memory_digest));
        out.push_str(" physical_evidence=");
        out.push_str(self.physical_evidence.as_str());
        out.push_str(" physical_qualification=");
        out.push_str(self.physical_qualification.as_str());
        out.push_str(" blockers=");
        if self.blockers.is_empty() {
            out.push_str("none");
        } else {
            out.push_str(&self.blockers.join(","));
        }
        out.push('\n');
        for error in &self.errors {
            out.push_str("METAL_ERROR code=");
            out.push_str(error.code);
            out.push_str(" detail=\"");
            out.push_str(&text_escape(&error.detail));
            out.push_str("\"\n");
        }
        out
    }

    /// Render the deterministic pretty JSON report.
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"schema_version\": ");
        out.push_str(&self.schema_version.to_string());
        out.push_str(",\n");
        out.push_str("  \"status\": \"");
        out.push_str(self.status.as_str());
        out.push_str("\",\n");
        out.push_str("  \"bundle_kind\": ");
        match self.bundle_kind {
            Some(kind) => {
                out.push('"');
                out.push_str(kind.as_str());
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        push_json_string(&mut out, "board_id", &self.board_id);
        push_json_string(&mut out, "board_revision", &self.board_revision);
        push_json_string(&mut out, "firmware_version", &self.firmware_version);
        push_json_string(
            &mut out,
            "firmware_build_sha256",
            &self.firmware_build_sha256,
        );
        push_json_string(&mut out, "serial_transport", &self.serial_transport);
        push_json_string(&mut out, "serial_settings", &self.serial_settings);
        push_json_number(&mut out, "memory_regions", self.memory_regions as u64);
        push_json_number(&mut out, "firmware_regions", self.firmware_regions as u64);
        push_json_number(&mut out, "total_bytes", self.total_bytes);
        push_json_number(&mut out, "usable_bytes", self.usable_bytes);
        push_json_string(&mut out, "boot_measurement", &self.boot_measurement);
        push_json_string(&mut out, "mmap_sha256", &self.mmap_sha256);
        push_json_string(&mut out, "kernel_sha256", &self.kernel_sha256);
        push_json_string(&mut out, "serial_log_sha256", &self.serial_log_sha256);
        push_json_string(
            &mut out,
            "firmware_metadata_sha256",
            &self.firmware_metadata_sha256,
        );
        push_json_string(&mut out, "firmware_map_sha256", &self.firmware_map_sha256);
        push_json_string(
            &mut out,
            "firmware_memory_digest",
            &self.firmware_memory_digest,
        );
        out.push_str("  \"physical_evidence\": \"");
        out.push_str(self.physical_evidence.as_str());
        out.push_str("\",\n");
        out.push_str("  \"physical_qualification\": \"");
        out.push_str(self.physical_qualification.as_str());
        out.push_str("\",\n");
        out.push_str("  \"blockers\": [");
        if !self.blockers.is_empty() {
            out.push('\n');
            for (index, blocker) in self.blockers.iter().enumerate() {
                out.push_str("    \"");
                out.push_str(&json_escape(blocker));
                out.push('"');
                if index + 1 < self.blockers.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("  ");
        }
        out.push_str("],\n");
        out.push_str("  \"errors\": [");
        if !self.errors.is_empty() {
            out.push('\n');
            for (index, error) in self.errors.iter().enumerate() {
                out.push_str("    {\n");
                out.push_str("      \"code\": \"");
                out.push_str(error.code);
                out.push_str("\",\n");
                out.push_str("      \"detail\": \"");
                out.push_str(&json_escape(&error.detail));
                out.push_str("\"\n");
                out.push_str("    }");
                if index + 1 < self.errors.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("  ");
        }
        out.push_str("]\n");
        out.push_str("}\n");
        out
    }
}

/// Internal fields carried into a failed report so partial evidence remains visible.
#[derive(Debug, Default)]
pub(crate) struct FailedReportFields {
    pub(crate) bundle_kind: Option<BundleKind>,
    pub(crate) board_id: String,
    pub(crate) board_revision: String,
    pub(crate) firmware_version: String,
    pub(crate) firmware_build_sha256: String,
    pub(crate) serial_transport: String,
    pub(crate) serial_settings: String,
    pub(crate) memory_regions: usize,
    pub(crate) firmware_regions: usize,
    pub(crate) total_bytes: u64,
    pub(crate) usable_bytes: u64,
    pub(crate) boot_measurement: String,
    pub(crate) mmap_sha256: String,
    pub(crate) kernel_sha256: String,
    pub(crate) serial_log_sha256: String,
    pub(crate) firmware_metadata_sha256: String,
    pub(crate) firmware_map_sha256: String,
    pub(crate) firmware_memory_digest: String,
    pub(crate) errors: Vec<ValidationError>,
}

fn field_or_unavailable(value: &str) -> &str {
    if value.is_empty() {
        "unavailable"
    } else {
        value
    }
}

fn text_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if ch.is_control() => escaped.push(' '),
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if ch.is_control() => {
                escaped.push_str("\\u");
                let code = u32::from(ch);
                for shift in (0..4).rev() {
                    let nibble = (code >> (shift * 4)) & 0x0f;
                    escaped.push(char::from_digit(nibble, 16).unwrap_or('0'));
                }
            }
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn push_json_string(out: &mut String, key: &str, value: &str) {
    out.push_str("  \"");
    out.push_str(key);
    out.push_str("\": \"");
    out.push_str(&json_escape(value));
    out.push_str("\",\n");
}

fn push_json_number(out: &mut String, key: &str, value: u64) {
    out.push_str("  \"");
    out.push_str(key);
    out.push_str("\": ");
    out.push_str(&value.to_string());
    out.push_str(",\n");
}
