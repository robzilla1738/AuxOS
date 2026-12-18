//! Bounded, deterministic app-package manifest model for AuxOS Ring-3 apps.
//!
//! The text format is LF-delimited `key=value` lines preceded by the exact header `auxapp v1`.
//! Blank lines and lines whose first byte is `#` are ignored. Required keys are `name`, `title`,
//! `elf`, `version`, `hash`, `caps`, `restart`, and `autostart`; `size` and `entry` are optional.
//! [`AppManifest::encode`] always emits the canonical key order, lowercase hex digest, sorted
//! capabilities, and a trailing LF so packaging and runtime loading are byte-for-byte stable.

use alloc::string::String;
use alloc::vec::Vec;

/// Maximum accepted manifest encoding, in bytes.
pub(crate) const MAX_MANIFEST_BYTES: usize = 4096;
/// Maximum accepted line length, in bytes.
pub(crate) const MAX_LINE_BYTES: usize = 256;
/// Maximum application name length, in bytes.
pub(crate) const MAX_NAME_BYTES: usize = 31;
/// Minimum application title length, in bytes.
pub(crate) const MIN_TITLE_BYTES: usize = 1;
/// Maximum application title length, in bytes.
pub(crate) const MAX_TITLE_BYTES: usize = 64;
/// Maximum ELF path length, in bytes.
pub(crate) const MAX_ELF_PATH_BYTES: usize = 63;
/// Maximum entry point length, in bytes.
pub(crate) const MAX_ENTRY_BYTES: usize = 63;
/// Maximum number of capabilities per manifest.
pub(crate) const MAX_CAPS: usize = 8;

const HASH_BYTES: usize = 32;
const HASH_HEX_BYTES: usize = 64;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Capabilities grantable to an unprivileged Ring-3 app package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Capability {
    StorageRead,
    StorageWrite,
    DisplayPresent,
    InputRead,
    InputMouse,
    NetClient,
    Clock,
    Log,
}

impl Capability {
    /// Lowercase wire token for this capability.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::StorageRead => "storage.read",
            Self::StorageWrite => "storage.write",
            Self::DisplayPresent => "display.present",
            Self::InputRead => "input.read",
            Self::InputMouse => "input.mouse",
            Self::NetClient => "net.client",
            Self::Clock => "clock",
            Self::Log => "log",
        }
    }

    /// Parse one capability token, rejecting unknown and ambient/admin-like names.
    pub(crate) fn from_token(token: &str) -> Result<Self, ManifestError> {
        match token {
            "storage.read" => Ok(Self::StorageRead),
            "storage.write" => Ok(Self::StorageWrite),
            "display.present" => Ok(Self::DisplayPresent),
            "input.read" => Ok(Self::InputRead),
            "input.mouse" => Ok(Self::InputMouse),
            "net.client" => Ok(Self::NetClient),
            "clock" => Ok(Self::Clock),
            "log" => Ok(Self::Log),
            _ => Err(ManifestError::InvalidCapability),
        }
    }
}

/// App restart policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

impl RestartPolicy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnFailure => "on_failure",
            Self::Always => "always",
        }
    }

    pub(crate) fn from_token(token: &str) -> Result<Self, ManifestError> {
        match token {
            "never" => Ok(Self::Never),
            "on_failure" => Ok(Self::OnFailure),
            "always" => Ok(Self::Always),
            _ => Err(ManifestError::InvalidRestart),
        }
    }
}

/// App version: either a bare `u64` or `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppVersion {
    Numeric(u64),
    Semver { major: u64, minor: u64, patch: u64 },
}

impl AppVersion {
    pub(crate) fn parse(text: &str) -> Result<Self, ManifestError> {
        let mut parts = text.split('.');
        let first = parts.next().ok_or(ManifestError::InvalidVersion)?;
        let first_value = parse_decimal_u64(first)?;
        let Some(second) = parts.next() else {
            return Ok(Self::Numeric(first_value));
        };
        let minor = parse_decimal_u64(second)?;
        let patch_text = parts.next().ok_or(ManifestError::InvalidVersion)?;
        let patch = parse_decimal_u64(patch_text)?;
        if parts.next().is_some() {
            return Err(ManifestError::InvalidVersion);
        }
        Ok(Self::Semver {
            major: first_value,
            minor,
            patch,
        })
    }

    fn push_into(self, out: &mut String) {
        match self {
            Self::Numeric(value) => push_decimal_u64(out, value),
            Self::Semver {
                major,
                minor,
                patch,
            } => {
                push_decimal_u64(out, major);
                out.push('.');
                push_decimal_u64(out, minor);
                out.push('.');
                push_decimal_u64(out, patch);
            }
        }
    }
}

/// One validated app-package manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppManifest {
    pub(crate) name: String,
    pub(crate) title: String,
    pub(crate) elf: String,
    pub(crate) version: AppVersion,
    pub(crate) hash: [u8; HASH_BYTES],
    pub(crate) size: Option<u64>,
    pub(crate) caps: Vec<Capability>,
    pub(crate) restart: RestartPolicy,
    pub(crate) autostart: bool,
    pub(crate) entry: Option<String>,
}

impl AppManifest {
    /// Parse and validate a manifest from raw bytes.
    pub(crate) fn parse(input: &[u8]) -> Result<Self, ManifestError> {
        if input.is_empty() {
            return Err(ManifestError::Empty);
        }
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        if input.iter().any(|&byte| byte == b'\r' || byte == 0) {
            return Err(ManifestError::InvalidLine);
        }
        let text = core::str::from_utf8(input).map_err(|_| ManifestError::InvalidUtf8)?;

        let mut header_seen = false;
        let mut name: Option<String> = None;
        let mut title: Option<String> = None;
        let mut elf: Option<String> = None;
        let mut version: Option<AppVersion> = None;
        let mut hash: Option<[u8; HASH_BYTES]> = None;
        let mut size: Option<u64> = None;
        let mut caps: Option<Vec<Capability>> = None;
        let mut restart: Option<RestartPolicy> = None;
        let mut autostart: Option<bool> = None;
        let mut entry: Option<String> = None;

        for raw_line in text.split('\n') {
            if raw_line.len() > MAX_LINE_BYTES {
                return Err(ManifestError::LineTooLong);
            }
            if raw_line.is_empty() || raw_line.starts_with('#') {
                continue;
            }
            if !header_seen {
                if raw_line != "auxapp v1" {
                    return Err(ManifestError::InvalidHeader);
                }
                header_seen = true;
                continue;
            }
            let Some((key, value)) = raw_line.split_once('=') else {
                return Err(ManifestError::InvalidLine);
            };
            if key.is_empty() || value.contains('\n') {
                return Err(ManifestError::InvalidLine);
            }
            match key {
                "name" => {
                    set_once(&mut name, parse_name(value)?)?;
                }
                "title" => {
                    set_once(&mut title, parse_title(value)?)?;
                }
                "elf" => {
                    set_once(&mut elf, parse_elf_path(value)?)?;
                }
                "version" => {
                    set_once(&mut version, AppVersion::parse(value)?)?;
                }
                "hash" => {
                    set_once(&mut hash, parse_sha256_hex(value)?)?;
                }
                "size" => {
                    let parsed =
                        parse_decimal_u64(value).map_err(|_| ManifestError::InvalidSize)?;
                    if parsed == 0 {
                        return Err(ManifestError::InvalidSize);
                    }
                    set_once(&mut size, parsed)?;
                }
                "caps" => {
                    set_once(&mut caps, parse_caps(value)?)?;
                }
                "restart" => {
                    set_once(&mut restart, RestartPolicy::from_token(value)?)?;
                }
                "autostart" => {
                    let parsed = match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(ManifestError::InvalidAutostart),
                    };
                    set_once(&mut autostart, parsed)?;
                }
                "entry" => {
                    set_once(&mut entry, parse_entry(value)?)?;
                }
                _ => return Err(ManifestError::UnknownKey),
            }
        }
        if !header_seen {
            return Err(ManifestError::MissingHeader);
        }

        let manifest = Self {
            name: name.ok_or(ManifestError::MissingKey("name"))?,
            title: title.ok_or(ManifestError::MissingKey("title"))?,
            elf: elf.ok_or(ManifestError::MissingKey("elf"))?,
            version: version.ok_or(ManifestError::MissingKey("version"))?,
            hash: hash.ok_or(ManifestError::MissingKey("hash"))?,
            size,
            caps: caps.ok_or(ManifestError::MissingKey("caps"))?,
            restart: restart.ok_or(ManifestError::MissingKey("restart"))?,
            autostart: autostart.ok_or(ManifestError::MissingKey("autostart"))?,
            entry,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Emit the canonical, deterministic manifest encoding with a trailing LF.
    pub(crate) fn encode(&self) -> Result<String, ManifestError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str("auxapp v1\n");
        out.push_str("name=");
        out.push_str(&self.name);
        out.push('\n');
        out.push_str("title=");
        out.push_str(&self.title);
        out.push('\n');
        out.push_str("elf=");
        out.push_str(&self.elf);
        out.push('\n');
        out.push_str("version=");
        self.version.push_into(&mut out);
        out.push('\n');
        out.push_str("hash=");
        out.push_str(&encode_sha256_hex(&self.hash));
        out.push('\n');
        if let Some(size) = self.size {
            out.push_str("size=");
            push_decimal_u64(&mut out, size);
            out.push('\n');
        }
        out.push_str("caps=");
        for (index, cap) in self.caps.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(cap.as_str());
        }
        out.push('\n');
        out.push_str("restart=");
        out.push_str(self.restart.as_str());
        out.push('\n');
        out.push_str("autostart=");
        out.push_str(if self.autostart { "true" } else { "false" });
        out.push('\n');
        if let Some(entry) = &self.entry {
            out.push_str("entry=");
            out.push_str(entry);
            out.push('\n');
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), ManifestError> {
        validate_name(&self.name)?;
        validate_title(&self.title)?;
        validate_elf_path(&self.elf)?;
        if let Some(size) = self.size {
            if size == 0 {
                return Err(ManifestError::InvalidSize);
            }
        }
        if self.caps.len() > MAX_CAPS {
            return Err(ManifestError::InvalidCapability);
        }
        let mut previous: Option<Capability> = None;
        for &cap in &self.caps {
            if let Some(prev) = previous {
                if prev >= cap {
                    return Err(ManifestError::InvalidCapability);
                }
            }
            previous = Some(cap);
        }
        if let Some(entry) = &self.entry {
            validate_entry(entry)?;
        }
        Ok(())
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), ManifestError> {
    if slot.is_some() {
        return Err(ManifestError::DuplicateKey);
    }
    *slot = Some(value);
    Ok(())
}

fn parse_name(value: &str) -> Result<String, ManifestError> {
    validate_name(value)?;
    Ok(String::from(value))
}

fn validate_name(name: &str) -> Result<(), ManifestError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return Err(ManifestError::InvalidName);
    }
    if !bytes.iter().all(|&byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'_'
            || byte == b'-'
    }) {
        return Err(ManifestError::InvalidName);
    }
    if name == "." || name == ".." {
        return Err(ManifestError::InvalidName);
    }
    Ok(())
}

fn parse_title(value: &str) -> Result<String, ManifestError> {
    validate_title(value)?;
    Ok(String::from(value))
}

fn validate_title(title: &str) -> Result<(), ManifestError> {
    let bytes = title.as_bytes();
    if bytes.len() < MIN_TITLE_BYTES || bytes.len() > MAX_TITLE_BYTES {
        return Err(ManifestError::InvalidTitle);
    }
    if !bytes.iter().all(|&byte| (0x20..=0x7e).contains(&byte)) {
        return Err(ManifestError::InvalidTitle);
    }
    Ok(())
}

fn parse_elf_path(value: &str) -> Result<String, ManifestError> {
    validate_elf_path(value)?;
    Ok(String::from(value))
}

fn validate_elf_path(path: &str) -> Result<(), ManifestError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ELF_PATH_BYTES || bytes.len() <= 4 {
        return Err(ManifestError::InvalidElfPath);
    }
    if bytes.first() == Some(&b'/') || bytes.last() == Some(&b'/') {
        return Err(ManifestError::InvalidElfPath);
    }
    if !bytes.ends_with(b".elf") {
        return Err(ManifestError::InvalidElfPath);
    }
    if !bytes.iter().all(|&byte| {
        byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-' || byte == b'/'
    }) {
        return Err(ManifestError::InvalidElfPath);
    }
    let mut last_segment = "";
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ManifestError::InvalidElfPath);
        }
        last_segment = segment;
    }
    if last_segment.len() <= 4 {
        return Err(ManifestError::InvalidElfPath);
    }
    Ok(())
}

fn parse_entry(value: &str) -> Result<String, ManifestError> {
    validate_entry(value)?;
    Ok(String::from(value))
}

fn validate_entry(entry: &str) -> Result<(), ManifestError> {
    let bytes = entry.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENTRY_BYTES {
        return Err(ManifestError::InvalidEntry);
    }
    if bytes.first() == Some(&b'/') || bytes.last() == Some(&b'/') {
        return Err(ManifestError::InvalidEntry);
    }
    if !bytes.iter().all(|&byte| {
        byte.is_ascii_alphanumeric()
            || byte == b'.'
            || byte == b'_'
            || byte == b'-'
            || byte == b':'
            || byte == b'/'
    }) {
        return Err(ManifestError::InvalidEntry);
    }
    for segment in entry.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ManifestError::InvalidEntry);
        }
    }
    Ok(())
}

fn parse_caps(value: &str) -> Result<Vec<Capability>, ManifestError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut caps = Vec::new();
    for token in value.split(',') {
        if caps.len() >= MAX_CAPS {
            return Err(ManifestError::InvalidCapability);
        }
        let cap = Capability::from_token(token)?;
        if caps.contains(&cap) {
            return Err(ManifestError::DuplicateCapability);
        }
        caps.push(cap);
    }
    caps.sort();
    Ok(caps)
}

fn parse_decimal_u64(text: &str) -> Result<u64, ManifestError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(ManifestError::InvalidVersion);
    }
    if !bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return Err(ManifestError::InvalidVersion);
    }
    if bytes.len() > 1 && bytes.first() == Some(&b'0') {
        return Err(ManifestError::InvalidVersion);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ManifestError::InvalidVersion)?;
    text.parse::<u64>()
        .map_err(|_| ManifestError::InvalidVersion)
}

fn push_decimal_u64(out: &mut String, mut value: u64) {
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    loop {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    if let Ok(text) = core::str::from_utf8(&buffer[index..]) {
        out.push_str(text);
    }
}

/// Parse a 64-character hexadecimal SHA-256 digest into raw bytes.
pub(crate) fn parse_sha256_hex(text: &str) -> Result<[u8; HASH_BYTES], ManifestError> {
    let bytes = text.as_bytes();
    if bytes.len() != HASH_HEX_BYTES {
        return Err(ManifestError::InvalidHash);
    }
    let mut out = [0u8; HASH_BYTES];
    let mut index = 0;
    while index < HASH_BYTES {
        let high = hex_nibble(bytes[index * 2]).ok_or(ManifestError::InvalidHash)?;
        let low = hex_nibble(bytes[index * 2 + 1]).ok_or(ManifestError::InvalidHash)?;
        out[index] = (high << 4) | low;
        index += 1;
    }
    Ok(out)
}

/// Encode a raw SHA-256 digest as 64 lowercase hexadecimal characters.
pub(crate) fn encode_sha256_hex(hash: &[u8; HASH_BYTES]) -> String {
    let mut out = String::with_capacity(HASH_HEX_BYTES);
    for &byte in hash {
        let high = HEX_DIGITS[usize::from(byte >> 4)];
        let low = HEX_DIGITS[usize::from(byte & 0x0f)];
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Machine-readable manifest parse/validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManifestError {
    Empty,
    TooLarge,
    LineTooLong,
    InvalidUtf8,
    InvalidLine,
    MissingHeader,
    InvalidHeader,
    UnknownKey,
    DuplicateKey,
    MissingKey(&'static str),
    InvalidName,
    InvalidTitle,
    InvalidElfPath,
    InvalidVersion,
    InvalidHash,
    InvalidSize,
    InvalidCapability,
    DuplicateCapability,
    InvalidRestart,
    InvalidAutostart,
    InvalidEntry,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const VALID_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    const SAMPLE: &str = "\
# AuxOS app package manifest
auxapp v1
name=notes
title=Notes
elf=apps/notes.elf
version=1.2.3
hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
size=4096
caps=storage.read,storage.write,display.present,input.read
restart=on_failure
autostart=true
entry=main/_start
";

    #[test]
    fn parses_full_sample_and_canonical_roundtrips() {
        let manifest = AppManifest::parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(manifest.name, "notes");
        assert_eq!(manifest.title, "Notes");
        assert_eq!(manifest.elf, "apps/notes.elf");
        assert_eq!(
            manifest.version,
            AppVersion::Semver {
                major: 1,
                minor: 2,
                patch: 3
            }
        );
        assert_eq!(manifest.size, Some(4096));
        assert_eq!(
            manifest.caps,
            alloc::vec![
                Capability::StorageRead,
                Capability::StorageWrite,
                Capability::DisplayPresent,
                Capability::InputRead
            ]
        );
        assert_eq!(manifest.restart, RestartPolicy::OnFailure);
        assert!(manifest.autostart);
        assert_eq!(manifest.entry.as_deref(), Some("main/_start"));

        let encoded = manifest.encode().unwrap();
        assert!(encoded.starts_with("auxapp v1\nname=notes\n"));
        assert!(encoded.ends_with("entry=main/_start\n"));
        assert_eq!(AppManifest::parse(encoded.as_bytes()).unwrap(), manifest);
    }

    #[test]
    fn parses_minimal_and_canonicalizes_order_and_caps() {
        let input = "\
auxapp v1
autostart=false
restart=never
caps=log,display.present,clock
version=7
hash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
elf=bin/tool.elf
title=Tool
name=tool
";
        let manifest = AppManifest::parse(input.as_bytes()).unwrap();
        assert_eq!(manifest.version, AppVersion::Numeric(7));
        assert_eq!(manifest.size, None);
        assert_eq!(manifest.entry, None);
        assert_eq!(
            manifest.caps,
            alloc::vec![
                Capability::DisplayPresent,
                Capability::Clock,
                Capability::Log
            ]
        );
        assert_eq!(manifest.hash, [0xaa; HASH_BYTES]);

        let canonical = manifest.encode().unwrap();
        let expected = "\
auxapp v1
name=tool
title=Tool
elf=bin/tool.elf
version=7
hash=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
caps=display.present,clock,log
restart=never
autostart=false
";
        assert_eq!(canonical, expected);
        assert_eq!(AppManifest::parse(canonical.as_bytes()).unwrap(), manifest);
    }

    #[test]
    fn accepts_empty_caps_and_no_trailing_lf() {
        let input = "auxapp v1\nname=blank\ntitle=Blank\nelf=blank.elf\nversion=1.0.0\nhash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\ncaps=\nrestart=always\nautostart=true";
        let manifest = AppManifest::parse(input.as_bytes()).unwrap();
        assert!(manifest.caps.is_empty());
        let encoded = manifest.encode().unwrap();
        assert_eq!(AppManifest::parse(encoded.as_bytes()).unwrap(), manifest);
    }

    #[test]
    fn hex_helpers_roundtrip() {
        let raw = parse_sha256_hex(VALID_HASH).unwrap();
        assert_eq!(raw[0], 0x01);
        assert_eq!(raw[31], 0xef);
        assert_eq!(encode_sha256_hex(&raw), VALID_HASH);
        let upper = VALID_HASH.to_ascii_uppercase();
        assert_eq!(parse_sha256_hex(&upper).unwrap(), raw);
    }

    fn base() -> &'static str {
        "auxapp v1\nname=notes\ntitle=Notes\nelf=apps/notes.elf\nversion=1.2.3\nhash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\ncaps=log\nrestart=never\nautostart=false\n"
    }

    fn expect_err(input: &str, expected: ManifestError) {
        assert_eq!(AppManifest::parse(input.as_bytes()), Err(expected));
    }

    #[test]
    fn rejects_bad_envelopes() {
        expect_err("", ManifestError::Empty);
        let oversized = alloc::format!("auxapp v1\n#{}", "x".repeat(MAX_MANIFEST_BYTES));
        assert_eq!(
            AppManifest::parse(oversized.as_bytes()),
            Err(ManifestError::TooLarge)
        );
        let long_line = alloc::format!("#{}", "x".repeat(MAX_LINE_BYTES));
        expect_err(&long_line, ManifestError::LineTooLong);
        let crlf = base().replace('\n', "\r\n");
        expect_err(&crlf, ManifestError::InvalidLine);
        expect_err("auxapp v2\n", ManifestError::InvalidHeader);
        expect_err("# only a comment\n", ManifestError::MissingHeader);
        expect_err("auxapp v1\nno_equals\n", ManifestError::InvalidLine);
        expect_err(
            &alloc::format!("auxapp v1\n{}", "="),
            ManifestError::InvalidLine,
        );
        let invalid_utf8 = [b'a', 0xff];
        assert_eq!(
            AppManifest::parse(&invalid_utf8),
            Err(ManifestError::InvalidUtf8)
        );
    }

    #[test]
    fn rejects_missing_duplicate_and_unknown_keys() {
        for key in [
            "name",
            "title",
            "elf",
            "version",
            "hash",
            "caps",
            "restart",
            "autostart",
        ] {
            let mut filtered = String::new();
            for line in base().lines() {
                if !line.starts_with(&alloc::format!("{key}=")) {
                    filtered.push_str(line);
                    filtered.push('\n');
                }
            }
            expect_err(&filtered, ManifestError::MissingKey(key));
        }
        let duplicate = base().replace("title=Notes\n", "title=Notes\ntitle=Again\n");
        expect_err(&duplicate, ManifestError::DuplicateKey);
        let duplicate_size = base().to_string() + "size=10\nsize=20\n";
        expect_err(&duplicate_size, ManifestError::DuplicateKey);
        let unknown = base().replace("restart=", "admin=root\nrestart=");
        expect_err(&unknown, ManifestError::UnknownKey);
    }

    #[test]
    fn rejects_invalid_field_values() {
        let cases = [
            (
                base().replace("name=notes", "name="),
                ManifestError::InvalidName,
            ),
            (
                base().replace("name=notes", "name=UpperCase"),
                ManifestError::InvalidName,
            ),
            (
                base().replace("name=notes", &alloc::format!("name={}", "a".repeat(32))),
                ManifestError::InvalidName,
            ),
            (
                base().replace("title=Notes", "title="),
                ManifestError::InvalidTitle,
            ),
            (
                base().replace("title=Notes", "title=Bad\tTitle"),
                ManifestError::InvalidTitle,
            ),
            (
                base().replace("title=Notes", &alloc::format!("title={}", "T".repeat(65))),
                ManifestError::InvalidTitle,
            ),
            (
                base().replace("elf=apps/notes.elf", "elf=/apps/notes.elf"),
                ManifestError::InvalidElfPath,
            ),
            (
                base().replace("elf=apps/notes.elf", "elf=apps/../notes.elf"),
                ManifestError::InvalidElfPath,
            ),
            (
                base().replace("elf=apps/notes.elf", "elf=apps/notes.bin"),
                ManifestError::InvalidElfPath,
            ),
            (
                base().replace("elf=apps/notes.elf", "elf=apps//notes.elf"),
                ManifestError::InvalidElfPath,
            ),
            (
                base().replace(
                    "elf=apps/notes.elf",
                    &alloc::format!("elf={}.elf", "p".repeat(60)),
                ),
                ManifestError::InvalidElfPath,
            ),
            (
                base().replace("version=1.2.3", "version=1.2"),
                ManifestError::InvalidVersion,
            ),
            (
                base().replace("version=1.2.3", "version=01.2.3"),
                ManifestError::InvalidVersion,
            ),
            (
                base().replace("version=1.2.3", "version=abc"),
                ManifestError::InvalidVersion,
            ),
            (
                base().replace(
                    "hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "hash=xyz",
                ),
                ManifestError::InvalidHash,
            ),
            (
                base().replace(
                    "hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
                ),
                ManifestError::InvalidHash,
            ),
            (
                base().replace("restart=never", "restart=sometimes"),
                ManifestError::InvalidRestart,
            ),
            (
                base().replace("autostart=false", "autostart=yes"),
                ManifestError::InvalidAutostart,
            ),
            (
                base().replace("caps=log", "caps=admin.root"),
                ManifestError::InvalidCapability,
            ),
            (
                base().replace("caps=log", "caps=log,log"),
                ManifestError::DuplicateCapability,
            ),
            (
                base().replace("caps=log", "caps=log,"),
                ManifestError::InvalidCapability,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(
                AppManifest::parse(input.as_bytes()),
                Err(expected),
                "input: {input}"
            );
        }
    }

    #[test]
    fn rejects_bad_size_and_entry() {
        expect_err(
            &(base().to_string() + "size=0\n"),
            ManifestError::InvalidSize,
        );
        expect_err(
            &(base().to_string() + "size=12x\n"),
            ManifestError::InvalidSize,
        );
        expect_err(
            &(base().to_string() + "entry=\n"),
            ManifestError::InvalidEntry,
        );
        expect_err(
            &(base().to_string() + "entry=../escape\n"),
            ManifestError::InvalidEntry,
        );
        expect_err(
            &(base().to_string() + "entry=has space\n"),
            ManifestError::InvalidEntry,
        );
    }

    #[test]
    fn rejects_invalid_constructed_manifest_on_encode() {
        let mut manifest = AppManifest::parse(base().as_bytes()).unwrap();
        manifest.caps = alloc::vec![Capability::Log, Capability::Clock];
        assert_eq!(manifest.encode(), Err(ManifestError::InvalidCapability));
        manifest.caps = alloc::vec![Capability::Log, Capability::Log];
        assert_eq!(manifest.encode(), Err(ManifestError::InvalidCapability));
    }
}
