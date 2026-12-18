//! Bounded app launcher and package registry model for the AuxOS VM preview desktop.
//!
//! The launcher combines the desktop's eight built-in preview views with app packages installed
//! through [`crate::vm_app_manifest`]. Built-in entries are always reported as [`LaunchKind::View`]
//! with the status `in-desktop preview view`: they are in-desktop preview screens, not packaged
//! Ring-3 apps. Installed manifests are reported as [`LaunchKind::Service`], and unreadable,
//! malformed, oversized, or name-mismatched manifest files stay visible as
//! [`LaunchKind::Unavailable`] entries with bounded diagnostics instead of disappearing.
//!
//! Each installed package is stored as the canonical manifest encoding under
//! `app_<name>.manifest`. Because VaultFs/AuxFS names are limited to 31 bytes, the
//! `app_` prefix and `.manifest` suffix leave at most 18 bytes for the app name. The module
//! depends only on caller-supplied [`LauncherStorage`] operations, is `no_std` + `alloc`,
//! contains no `unsafe`, and never panics on untrusted manifests or storage contents.

use alloc::string::String;
use alloc::vec::Vec;

use crate::vm_app_manifest::{
    encode_sha256_hex, AppManifest, AppVersion, Capability, ManifestError, RestartPolicy,
};
use crate::vm_crypto::sha256;

/// Maximum number of manifest files the launcher scans or accepts as installed packages.
pub(crate) const MAX_INSTALLED_MANIFESTS: usize = 32;
/// Maximum accepted manifest encoding, matching the app manifest parser bound.
pub(crate) const MAX_MANIFEST_BYTES: usize = crate::vm_app_manifest::MAX_MANIFEST_BYTES;
/// Maximum storage file name length accepted by VaultFs/AuxFS.
pub(crate) const MAX_STORAGE_NAME_BYTES: usize = 31;
/// Prefix for installed package manifest files.
pub(crate) const MANIFEST_PREFIX: &str = "app_";
/// Suffix for installed package manifest files.
pub(crate) const MANIFEST_SUFFIX: &str = ".manifest";
/// Maximum app name length that still fits an `app_<name>.manifest` storage name.
pub(crate) const MAX_APP_NAME_BYTES: usize =
    MAX_STORAGE_NAME_BYTES - MANIFEST_PREFIX.len() - MANIFEST_SUFFIX.len();
/// Maximum number of diagnostics returned by one scan (one per scanned manifest plus overflow).
pub(crate) const MAX_DIAGNOSTICS: usize = MAX_INSTALLED_MANIFESTS + 1;

/// Status label for built-in desktop preview views.
pub(crate) const BUILTIN_STATUS: &str = "in-desktop preview view";
/// Status label for installed manifest-backed entries.
pub(crate) const INSTALLED_STATUS: &str = "installed package manifest";

const BUILTIN_VIEWS: [(&str, &str); 8] = [
    ("home", "Home"),
    ("notes", "Notes"),
    ("files", "Files"),
    ("terminal", "Terminal"),
    ("draft", "Draft"),
    ("settings", "Settings"),
    ("system", "System"),
    ("grant", "Grant"),
];

/// Storage surface backing the launcher registry.
///
/// Implementations adapt an existing filesystem (for example VaultFs or AuxFS) to simple
/// whole-file operations. Names passed to [`LauncherStorage::read`], `write`, and `delete` are
/// already validated `app_<name>.manifest` names.
pub(crate) trait LauncherStorage {
    /// List all stored file names. Order is not significant.
    fn list_names(&self) -> Vec<String>;
    /// Return the full contents of `name`, or `None` when it does not exist.
    fn read(&self, name: &str) -> Option<Vec<u8>>;
    /// Replace or create `name` with `data`.
    fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str>;
    /// Delete `name`.
    fn delete(&mut self, name: &str) -> Result<(), &'static str>;
}

/// What kind of launcher entry this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchKind {
    /// In-desktop preview view owned by the desktop itself.
    View,
    /// Manifest-backed app package intended for service supervision.
    Service,
    /// Manifest file that failed validation and cannot be launched.
    Unavailable,
}

/// Where a launcher entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchSource {
    /// Built-in desktop preview view, not an installed package.
    BuiltinPreviewView,
    /// Validated manifest file in launcher storage.
    InstalledManifest,
    /// Manifest file present in storage but rejected by validation.
    InvalidManifest,
}

/// One launcher entry: either a built-in preview view or a manifest-derived package entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchEntry {
    /// Stable entry name.
    pub(crate) name: String,
    /// Human-readable title.
    pub(crate) title: String,
    /// Package version, absent for built-in preview views.
    pub(crate) version: Option<AppVersion>,
    /// Package ELF path, absent for built-in preview views.
    pub(crate) elf: Option<String>,
    /// Requested capabilities; empty for built-in preview views and invalid manifests.
    pub(crate) caps: Vec<Capability>,
    /// Supervisor restart policy, absent for built-in preview views.
    pub(crate) restart: Option<RestartPolicy>,
    /// Whether the package requests supervisor autostart.
    pub(crate) autostart: bool,
    /// Entry kind.
    pub(crate) kind: LaunchKind,
    /// Entry provenance.
    pub(crate) source: LaunchSource,
    /// Bounded human-readable status or rejection reason.
    pub(crate) status: String,
}

/// One bounded diagnostic for a manifest file that could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherDiagnostic {
    /// Manifest file name, bounded to the storage name limit.
    pub(crate) file: String,
    /// Static rejection reason.
    pub(crate) reason: &'static str,
}

/// Result of checking a manifest against optional ELF artifact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackageCheck {
    /// Manifest app name.
    pub(crate) name: String,
    /// Manifest title.
    pub(crate) title: String,
    /// Manifest version.
    pub(crate) version: AppVersion,
    /// Manifest digest as 64 lowercase hexadecimal characters.
    pub(crate) hash_hex: String,
    /// Size declared by the manifest, if any.
    pub(crate) declared_size: Option<u64>,
    /// Actual ELF size, present only when ELF bytes were supplied.
    pub(crate) actual_size: Option<u64>,
    /// Whether a declared size was compared and matched.
    pub(crate) size_verified: bool,
    /// Whether an ELF digest was computed and matched the manifest hash.
    pub(crate) hash_verified: bool,
}

/// Why a launcher operation or package check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LauncherError {
    /// Manifest parsing or validation failed.
    Manifest(ManifestError),
    /// App name has invalid characters or shape.
    InvalidName,
    /// App name is too long for an `app_<name>.manifest` storage name.
    NameTooLong,
    /// A manifest with the same app name is already installed.
    AlreadyInstalled,
    /// No installed manifest matches the requested app name.
    NotFound,
    /// The registry already holds the maximum number of manifest files.
    CapacityFull,
    /// Underlying storage rejected an operation.
    Storage(&'static str),
    /// ELF length does not match the size declared by the manifest.
    SizeMismatch { expected: u64, actual: u64 },
    /// ELF SHA-256 digest does not match the manifest hash.
    HashMismatch,
    /// ELF length cannot be represented as a `u64`.
    PackageTooLarge,
}

/// Stateless app launcher and package registry handle.
#[derive(Debug, Default)]
pub(crate) struct Launcher;

impl Launcher {
    /// Create a launcher handle. Entries are always read fresh from storage.
    pub(crate) fn new() -> Self {
        Self
    }

    /// Validate and install one manifest into storage.
    ///
    /// The canonical manifest encoding is written to `app_<name>.manifest`, replacing any
    /// non-canonical formatting supplied by the caller. Duplicate names and capacity overflow
    /// are rejected before storage is modified.
    pub(crate) fn install<S: LauncherStorage + ?Sized>(
        &mut self,
        manifest_bytes: &[u8],
        storage: &mut S,
    ) -> Result<LaunchEntry, LauncherError> {
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(LauncherError::Manifest(ManifestError::TooLarge));
        }
        let manifest = AppManifest::parse(manifest_bytes).map_err(LauncherError::Manifest)?;
        let file_name = manifest_file_name(&manifest.name)?;

        let existing = manifest_file_names(storage);
        if existing.iter().any(|name| name == &file_name) {
            return Err(LauncherError::AlreadyInstalled);
        }
        if existing.len() >= MAX_INSTALLED_MANIFESTS {
            return Err(LauncherError::CapacityFull);
        }

        let canonical = manifest.encode().map_err(LauncherError::Manifest)?;
        storage
            .write(&file_name, canonical.as_bytes())
            .map_err(LauncherError::Storage)?;
        Ok(entry_from_manifest(manifest))
    }

    /// Remove an installed manifest by app name.
    pub(crate) fn remove<S: LauncherStorage + ?Sized>(
        &mut self,
        name: &str,
        storage: &mut S,
    ) -> Result<(), LauncherError> {
        let file_name = manifest_file_name(name)?;
        if storage.read(&file_name).is_none() {
            return Err(LauncherError::NotFound);
        }
        storage.delete(&file_name).map_err(LauncherError::Storage)
    }

    /// Return built-in preview views followed by installed manifest entries sorted by name.
    ///
    /// Invalid manifest files are included as [`LaunchKind::Unavailable`] entries so a broken
    /// install stays visible. Scanning stops after [`MAX_INSTALLED_MANIFESTS`] manifest files;
    /// overflow is reported through [`Launcher::diagnostics`].
    pub(crate) fn entries<S: LauncherStorage + ?Sized>(&self, storage: &S) -> Vec<LaunchEntry> {
        let mut entries = Vec::with_capacity(BUILTIN_VIEWS.len() + MAX_INSTALLED_MANIFESTS);
        for &(name, title) in &BUILTIN_VIEWS {
            entries.push(LaunchEntry {
                name: String::from(name),
                title: String::from(title),
                version: None,
                elf: None,
                caps: Vec::new(),
                restart: None,
                autostart: false,
                kind: LaunchKind::View,
                source: LaunchSource::BuiltinPreviewView,
                status: String::from(BUILTIN_STATUS),
            });
        }

        for scanned in scan_manifests(storage).manifests {
            match scanned.result {
                Ok(manifest) => entries.push(entry_from_manifest(manifest)),
                Err(reason) => {
                    let title = scanned.name.clone();
                    entries.push(LaunchEntry {
                        name: scanned.name,
                        title,
                        version: None,
                        elf: None,
                        caps: Vec::new(),
                        restart: None,
                        autostart: false,
                        kind: LaunchKind::Unavailable,
                        source: LaunchSource::InvalidManifest,
                        status: alloc::format!("invalid manifest: {reason}"),
                    });
                }
            }
        }
        entries
    }

    /// Return names of valid installed manifests that request autostart, sorted by name.
    pub(crate) fn autostart_services<S: LauncherStorage + ?Sized>(
        &self,
        storage: &S,
    ) -> Vec<String> {
        let mut names = Vec::new();
        for scanned in scan_manifests(storage).manifests {
            if let Ok(manifest) = scanned.result {
                if manifest.autostart {
                    names.push(manifest.name);
                }
            }
        }
        names
    }

    /// Return bounded diagnostics for every rejected manifest file and capacity overflow.
    pub(crate) fn diagnostics<S: LauncherStorage + ?Sized>(
        &self,
        storage: &S,
    ) -> Vec<LauncherDiagnostic> {
        let scan = scan_manifests(storage);
        let mut diagnostics = Vec::new();
        for scanned in scan.manifests {
            if let Err(reason) = scanned.result {
                if diagnostics.len() >= MAX_DIAGNOSTICS {
                    break;
                }
                diagnostics.push(LauncherDiagnostic {
                    file: scanned.file,
                    reason,
                });
            }
        }
        if let Some(file) = scan.overflow_file {
            if diagnostics.len() < MAX_DIAGNOSTICS {
                diagnostics.push(LauncherDiagnostic {
                    file,
                    reason: "manifest capacity exceeded; extra manifests ignored",
                });
            }
        }
        diagnostics
    }

    /// Validate a manifest and, when ELF bytes are supplied, verify declared size and SHA-256.
    ///
    /// With `elf_bytes == None` the manifest structure and launcher naming bounds are still
    /// checked, but `size_verified` and `hash_verified` are `false` because no artifact bytes
    /// were available to compare.
    pub(crate) fn validate_package(
        manifest_bytes: &[u8],
        elf_bytes: Option<&[u8]>,
    ) -> Result<PackageCheck, LauncherError> {
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(LauncherError::Manifest(ManifestError::TooLarge));
        }
        let manifest = AppManifest::parse(manifest_bytes).map_err(LauncherError::Manifest)?;
        manifest_file_name(&manifest.name)?;

        let hash_hex = encode_sha256_hex(&manifest.hash);
        let declared_size = manifest.size;
        match elf_bytes {
            Some(elf) => {
                let actual_size = match u64::try_from(elf.len()) {
                    Ok(value) => value,
                    Err(_) => return Err(LauncherError::PackageTooLarge),
                };
                if let Some(expected) = declared_size {
                    if expected != actual_size {
                        return Err(LauncherError::SizeMismatch {
                            expected,
                            actual: actual_size,
                        });
                    }
                }
                if sha256(elf) != manifest.hash {
                    return Err(LauncherError::HashMismatch);
                }
                Ok(PackageCheck {
                    name: manifest.name,
                    title: manifest.title,
                    version: manifest.version,
                    hash_hex,
                    declared_size,
                    actual_size: Some(actual_size),
                    size_verified: declared_size.is_some(),
                    hash_verified: true,
                })
            }
            None => Ok(PackageCheck {
                name: manifest.name,
                title: manifest.title,
                version: manifest.version,
                hash_hex,
                declared_size,
                actual_size: None,
                size_verified: false,
                hash_verified: false,
            }),
        }
    }
}

struct ScannedManifest {
    file: String,
    name: String,
    result: Result<AppManifest, &'static str>,
}

struct ManifestScan {
    manifests: Vec<ScannedManifest>,
    overflow_file: Option<String>,
}

fn scan_manifests<S: LauncherStorage + ?Sized>(storage: &S) -> ManifestScan {
    let mut files = manifest_file_names(storage);
    let overflow_file = if files.len() > MAX_INSTALLED_MANIFESTS {
        let overflow = files.get(MAX_INSTALLED_MANIFESTS).cloned();
        files.truncate(MAX_INSTALLED_MANIFESTS);
        overflow
    } else {
        None
    };

    let mut manifests = Vec::with_capacity(files.len());
    for file in files {
        let Some(name) = app_name_from_file(&file) else {
            continue;
        };
        let name = String::from(name);
        let result = match storage.read(&file) {
            None => Err("manifest file is unreadable"),
            Some(bytes) => match AppManifest::parse(&bytes) {
                Ok(manifest) => {
                    if manifest.name == name {
                        Ok(manifest)
                    } else {
                        Err("manifest name does not match file name")
                    }
                }
                Err(error) => Err(manifest_error_reason(error)),
            },
        };
        manifests.push(ScannedManifest { file, name, result });
    }
    ManifestScan {
        manifests,
        overflow_file,
    }
}

fn manifest_file_names<S: LauncherStorage + ?Sized>(storage: &S) -> Vec<String> {
    let mut files: Vec<String> = storage
        .list_names()
        .into_iter()
        .filter(|name| app_name_from_file(name).is_some())
        .collect();
    files.sort();
    files.dedup();
    files
}

fn app_name_from_file(file_name: &str) -> Option<&str> {
    if file_name.len() > MAX_STORAGE_NAME_BYTES {
        return None;
    }
    let rest = file_name.strip_prefix(MANIFEST_PREFIX)?;
    let name = rest.strip_suffix(MANIFEST_SUFFIX)?;
    if name.is_empty() {
        return None;
    }
    Some(name)
}

fn valid_name_chars(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || name == "." || name == ".." {
        return false;
    }
    bytes.iter().all(|&byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'_'
            || byte == b'-'
    })
}

fn manifest_file_name(name: &str) -> Result<String, LauncherError> {
    if !valid_name_chars(name) {
        return Err(LauncherError::InvalidName);
    }
    if name.len() > MAX_APP_NAME_BYTES {
        return Err(LauncherError::NameTooLong);
    }
    let mut file_name =
        String::with_capacity(MANIFEST_PREFIX.len() + name.len() + MANIFEST_SUFFIX.len());
    file_name.push_str(MANIFEST_PREFIX);
    file_name.push_str(name);
    file_name.push_str(MANIFEST_SUFFIX);
    Ok(file_name)
}

fn entry_from_manifest(manifest: AppManifest) -> LaunchEntry {
    LaunchEntry {
        name: manifest.name,
        title: manifest.title,
        version: Some(manifest.version),
        elf: Some(manifest.elf),
        caps: manifest.caps,
        restart: Some(manifest.restart),
        autostart: manifest.autostart,
        kind: LaunchKind::Service,
        source: LaunchSource::InstalledManifest,
        status: String::from(INSTALLED_STATUS),
    }
}

fn manifest_error_reason(error: ManifestError) -> &'static str {
    match error {
        ManifestError::Empty => "manifest is empty",
        ManifestError::TooLarge => "manifest exceeds size limit",
        ManifestError::LineTooLong => "manifest line exceeds length limit",
        ManifestError::InvalidUtf8 => "manifest is not valid UTF-8",
        ManifestError::InvalidLine => "manifest line is malformed",
        ManifestError::MissingHeader => "manifest is missing the auxapp v1 header",
        ManifestError::InvalidHeader => "manifest has an invalid header",
        ManifestError::UnknownKey => "manifest has an unknown key",
        ManifestError::DuplicateKey => "manifest repeats a key",
        ManifestError::MissingKey(key) => match key {
            "name" => "manifest is missing name",
            "title" => "manifest is missing title",
            "elf" => "manifest is missing elf",
            "version" => "manifest is missing version",
            "hash" => "manifest is missing hash",
            "caps" => "manifest is missing caps",
            "restart" => "manifest is missing restart",
            "autostart" => "manifest is missing autostart",
            _ => "manifest is missing a required key",
        },
        ManifestError::InvalidName => "manifest has an invalid name",
        ManifestError::InvalidTitle => "manifest has an invalid title",
        ManifestError::InvalidElfPath => "manifest has an invalid elf path",
        ManifestError::InvalidVersion => "manifest has an invalid version",
        ManifestError::InvalidHash => "manifest has an invalid hash",
        ManifestError::InvalidSize => "manifest has an invalid size",
        ManifestError::InvalidCapability => "manifest has an invalid capability list",
        ManifestError::DuplicateCapability => "manifest repeats a capability",
        ManifestError::InvalidRestart => "manifest has an invalid restart policy",
        ManifestError::InvalidAutostart => "manifest has an invalid autostart value",
        ManifestError::InvalidEntry => "manifest has an invalid entry point",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const VALID_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct MemoryStorage {
        files: Vec<(String, Vec<u8>)>,
        fail_writes: bool,
    }

    impl MemoryStorage {
        fn new() -> Self {
            Self {
                files: Vec::new(),
                fail_writes: false,
            }
        }
    }

    impl LauncherStorage for MemoryStorage {
        fn list_names(&self) -> Vec<String> {
            self.files.iter().map(|(name, _)| name.clone()).collect()
        }

        fn read(&self, name: &str) -> Option<Vec<u8>> {
            self.files
                .iter()
                .find(|(file_name, _)| file_name == name)
                .map(|(_, data)| data.clone())
        }

        fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
            if self.fail_writes {
                return Err("write_failed");
            }
            if let Some((_, existing)) = self
                .files
                .iter_mut()
                .find(|(file_name, _)| file_name == name)
            {
                *existing = data.to_vec();
                return Ok(());
            }
            self.files.push((String::from(name), data.to_vec()));
            Ok(())
        }

        fn delete(&mut self, name: &str) -> Result<(), &'static str> {
            let index = self
                .files
                .iter()
                .position(|(file_name, _)| file_name == name)
                .ok_or("not_found")?;
            self.files.remove(index);
            Ok(())
        }
    }

    fn sample_manifest(name: &str, title: &str, autostart: bool) -> String {
        alloc::format!(
            "auxapp v1\nname={name}\ntitle={title}\nelf=apps/{name}.elf\nversion=1.0.0\nhash={VALID_HASH}\ncaps=log,clock,display.present\nrestart=on_failure\nautostart={}\n",
            if autostart { "true" } else { "false" }
        )
    }

    fn manifest_with_hash(name: &str, title: &str, hash_hex: &str, size: Option<u64>) -> String {
        let mut text = alloc::format!(
            "auxapp v1\nname={name}\ntitle={title}\nelf=apps/{name}.elf\nversion=1.0.0\nhash={hash_hex}\n"
        );
        if let Some(size) = size {
            text.push_str(&alloc::format!("size={size}\n"));
        }
        text.push_str("caps=log\nrestart=never\nautostart=false\n");
        text
    }

    #[test]
    fn builtin_entries_have_fixed_order_and_honest_labels() {
        let launcher = Launcher::new();
        let storage = MemoryStorage::new();
        let entries = launcher.entries(&storage);
        let expected = [
            ("home", "Home"),
            ("notes", "Notes"),
            ("files", "Files"),
            ("terminal", "Terminal"),
            ("draft", "Draft"),
            ("settings", "Settings"),
            ("system", "System"),
            ("grant", "Grant"),
        ];
        assert_eq!(entries.len(), expected.len());
        for (entry, (name, title)) in entries.iter().zip(expected) {
            assert_eq!(entry.name, name);
            assert_eq!(entry.title, title);
            assert_eq!(entry.kind, LaunchKind::View);
            assert_eq!(entry.source, LaunchSource::BuiltinPreviewView);
            assert_eq!(entry.status, BUILTIN_STATUS);
            assert_eq!(entry.status, "in-desktop preview view");
            assert!(entry.version.is_none());
            assert!(entry.elf.is_none());
            assert!(entry.caps.is_empty());
            assert!(entry.restart.is_none());
            assert!(!entry.autostart);
        }
        assert!(launcher.autostart_services(&storage).is_empty());
        assert!(launcher.diagnostics(&storage).is_empty());
    }

    #[test]
    fn install_list_remove_roundtrip() {
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        let input = sample_manifest("weather", "Weather", true);
        let entry = launcher.install(input.as_bytes(), &mut storage).unwrap();
        assert_eq!(entry.name, "weather");
        assert_eq!(entry.title, "Weather");
        assert_eq!(
            entry.version,
            Some(AppVersion::Semver {
                major: 1,
                minor: 0,
                patch: 0
            })
        );
        assert_eq!(entry.elf.as_deref(), Some("apps/weather.elf"));
        assert_eq!(
            entry.caps,
            alloc::vec![
                Capability::DisplayPresent,
                Capability::Clock,
                Capability::Log
            ]
        );
        assert_eq!(entry.restart, Some(RestartPolicy::OnFailure));
        assert!(entry.autostart);
        assert_eq!(entry.kind, LaunchKind::Service);
        assert_eq!(entry.source, LaunchSource::InstalledManifest);
        assert_eq!(entry.status, INSTALLED_STATUS);

        let entries = launcher.entries(&storage);
        assert_eq!(entries.len(), BUILTIN_VIEWS.len() + 1);
        assert_eq!(entries[BUILTIN_VIEWS.len()], entry);
        assert_eq!(
            launcher.autostart_services(&storage),
            alloc::vec!["weather"]
        );

        let stored = storage.read("app_weather.manifest").unwrap();
        let stored_text = core::str::from_utf8(&stored).unwrap();
        assert!(stored_text.starts_with("auxapp v1\nname=weather\n"));
        assert!(stored_text.ends_with("autostart=true\n"));

        launcher.remove("weather", &mut storage).unwrap();
        assert!(storage.read("app_weather.manifest").is_none());
        assert_eq!(launcher.entries(&storage).len(), BUILTIN_VIEWS.len());
        assert_eq!(
            launcher.remove("weather", &mut storage),
            Err(LauncherError::NotFound)
        );
        assert_eq!(
            launcher.remove("BadName", &mut storage),
            Err(LauncherError::InvalidName)
        );
        assert_eq!(
            launcher.remove("", &mut storage),
            Err(LauncherError::InvalidName)
        );
    }

    #[test]
    fn install_writes_canonical_manifest_bytes() {
        let input = "\
auxapp v1
autostart=true
restart=on_failure
caps=log,clock,display.present
version=2
hash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
elf=apps/canon.elf
title=Canon
name=canon";
        let parsed = AppManifest::parse(input.as_bytes()).unwrap();
        let canonical = parsed.encode().unwrap();
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        let entry = launcher.install(input.as_bytes(), &mut storage).unwrap();
        let stored = storage.read("app_canon.manifest").unwrap();
        assert_eq!(stored, canonical.as_bytes());
        assert_ne!(stored, input.as_bytes());
        let stored_text = core::str::from_utf8(&stored).unwrap();
        assert!(stored_text.ends_with('\n'));
        assert!(stored_text
            .contains("hash=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"));
        assert!(stored_text.contains("caps=display.present,clock,log\n"));
        assert_eq!(entry.version, Some(AppVersion::Numeric(2)));
        assert_eq!(launcher.entries(&storage)[BUILTIN_VIEWS.len()], entry);
    }

    #[test]
    fn duplicate_install_is_rejected_without_overwriting() {
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        let first = sample_manifest("weather", "Weather", false);
        launcher.install(first.as_bytes(), &mut storage).unwrap();
        let stored_before = storage.read("app_weather.manifest").unwrap();

        let second = sample_manifest("weather", "Weather Two", true);
        assert_eq!(
            launcher.install(second.as_bytes(), &mut storage),
            Err(LauncherError::AlreadyInstalled)
        );
        assert_eq!(storage.read("app_weather.manifest").unwrap(), stored_before);
        assert_eq!(storage.list_names().len(), 1);
    }

    #[test]
    fn storage_write_failure_is_mapped_and_leaves_registry_unchanged() {
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        storage.fail_writes = true;
        let input = sample_manifest("calc", "Calc", false);
        assert_eq!(
            launcher.install(input.as_bytes(), &mut storage),
            Err(LauncherError::Storage("write_failed"))
        );
        assert!(storage.list_names().is_empty());
        assert_eq!(launcher.entries(&storage).len(), BUILTIN_VIEWS.len());
    }

    #[test]
    fn invalid_manifests_are_unavailable_entries_with_diagnostics() {
        let launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        storage
            .write("app_broken.manifest", b"not a manifest")
            .unwrap();
        let mismatched = sample_manifest("beta", "Beta", true);
        storage
            .write("app_alpha.manifest", mismatched.as_bytes())
            .unwrap();
        storage
            .write("app_.manifest", b"not a valid manifest name")
            .unwrap();
        storage.write("notes.txt", b"ordinary file").unwrap();

        let entries = launcher.entries(&storage);
        assert_eq!(entries.len(), BUILTIN_VIEWS.len() + 2);
        let alpha = &entries[BUILTIN_VIEWS.len()];
        assert_eq!(alpha.name, "alpha");
        assert_eq!(alpha.title, "alpha");
        assert_eq!(alpha.kind, LaunchKind::Unavailable);
        assert_eq!(alpha.source, LaunchSource::InvalidManifest);
        assert_eq!(
            alpha.status,
            "invalid manifest: manifest name does not match file name"
        );
        assert!(alpha.version.is_none());
        assert!(alpha.elf.is_none());
        assert!(alpha.caps.is_empty());
        assert!(alpha.restart.is_none());
        assert!(!alpha.autostart);

        let broken = &entries[BUILTIN_VIEWS.len() + 1];
        assert_eq!(broken.name, "broken");
        assert_eq!(broken.title, "broken");
        assert_eq!(broken.kind, LaunchKind::Unavailable);
        assert_eq!(broken.source, LaunchSource::InvalidManifest);
        assert_eq!(
            broken.status,
            "invalid manifest: manifest has an invalid header"
        );

        assert!(launcher.autostart_services(&storage).is_empty());
        let diagnostics = launcher.diagnostics(&storage);
        assert_eq!(diagnostics.len(), 2);
        assert_eq!(diagnostics[0].file, "app_alpha.manifest");
        assert_eq!(
            diagnostics[0].reason,
            "manifest name does not match file name"
        );
        assert_eq!(diagnostics[1].file, "app_broken.manifest");
        assert_eq!(diagnostics[1].reason, "manifest has an invalid header");
    }

    #[test]
    fn installed_entries_sort_after_builtins_and_autostart_is_sorted() {
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        for (name, autostart) in [
            ("zulu", true),
            ("bravo", false),
            ("alpha", true),
            ("charlie", true),
        ] {
            let input = sample_manifest(name, "Sample", autostart);
            launcher.install(input.as_bytes(), &mut storage).unwrap();
        }
        storage
            .write("app_bad.manifest", b"garbage" as &[u8])
            .unwrap();

        let entries = launcher.entries(&storage);
        let installed_names: Vec<&str> = entries[BUILTIN_VIEWS.len()..]
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(
            installed_names,
            alloc::vec!["alpha", "bad", "bravo", "charlie", "zulu"]
        );
        assert_eq!(
            launcher.autostart_services(&storage),
            alloc::vec!["alpha", "charlie", "zulu"]
        );
    }

    #[test]
    fn package_validation_checks_manifest_size_and_hash() {
        let elf = b"\x7fELF\x02\x01\x01\x00 auxos preview package bytes";
        let digest = sha256(elf);
        let hash_hex = encode_sha256_hex(&digest);
        let manifest = manifest_with_hash("calc", "Calc", &hash_hex, Some(elf.len() as u64));

        let check = Launcher::validate_package(manifest.as_bytes(), Some(elf)).unwrap();
        assert_eq!(check.name, "calc");
        assert_eq!(check.title, "Calc");
        assert_eq!(
            check.version,
            AppVersion::Semver {
                major: 1,
                minor: 0,
                patch: 0
            }
        );
        assert_eq!(check.hash_hex, hash_hex);
        assert_eq!(check.declared_size, Some(elf.len() as u64));
        assert_eq!(check.actual_size, Some(elf.len() as u64));
        assert!(check.size_verified);
        assert!(check.hash_verified);

        let unchecked = Launcher::validate_package(manifest.as_bytes(), None).unwrap();
        assert_eq!(unchecked.hash_hex, hash_hex);
        assert_eq!(unchecked.actual_size, None);
        assert!(!unchecked.size_verified);
        assert!(!unchecked.hash_verified);

        let mut different = elf.to_vec();
        different[0] ^= 0x01;
        assert_eq!(
            Launcher::validate_package(manifest.as_bytes(), Some(&different)),
            Err(LauncherError::HashMismatch)
        );

        let wrong_size = manifest_with_hash("calc", "Calc", &hash_hex, Some(elf.len() as u64 + 1));
        assert_eq!(
            Launcher::validate_package(wrong_size.as_bytes(), Some(elf)),
            Err(LauncherError::SizeMismatch {
                expected: elf.len() as u64 + 1,
                actual: elf.len() as u64,
            })
        );

        let no_size = manifest_with_hash("calc", "Calc", &hash_hex, None);
        let check = Launcher::validate_package(no_size.as_bytes(), Some(elf)).unwrap();
        assert_eq!(check.declared_size, None);
        assert_eq!(check.actual_size, Some(elf.len() as u64));
        assert!(!check.size_verified);
        assert!(check.hash_verified);

        assert!(matches!(
            Launcher::validate_package(b"bad", Some(elf)),
            Err(LauncherError::Manifest(_))
        ));
    }

    #[test]
    fn capacity_and_bounds_are_enforced() {
        let mut launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        for index in 0..MAX_INSTALLED_MANIFESTS {
            let name = alloc::format!("app{index:02}");
            let input = sample_manifest(&name, "App", false);
            launcher.install(input.as_bytes(), &mut storage).unwrap();
        }
        assert_eq!(storage.list_names().len(), MAX_INSTALLED_MANIFESTS);
        assert_eq!(
            launcher.entries(&storage).len(),
            BUILTIN_VIEWS.len() + MAX_INSTALLED_MANIFESTS
        );

        let extra = sample_manifest("overflow", "Overflow", false);
        assert_eq!(
            launcher.install(extra.as_bytes(), &mut storage),
            Err(LauncherError::CapacityFull)
        );
        assert!(storage.read("app_overflow.manifest").is_none());

        let long_name = "a".repeat(MAX_APP_NAME_BYTES + 1);
        let long_manifest = sample_manifest(&long_name, "Long", false);
        assert!(AppManifest::parse(long_manifest.as_bytes()).is_ok());
        assert_eq!(
            launcher.install(long_manifest.as_bytes(), &mut storage),
            Err(LauncherError::NameTooLong)
        );
        assert_eq!(
            launcher.remove(&long_name, &mut storage),
            Err(LauncherError::NameTooLong)
        );

        let mut oversized = sample_manifest("big", "Big", false);
        while oversized.len() <= MAX_MANIFEST_BYTES {
            oversized.push('#');
        }
        assert_eq!(
            launcher.install(oversized.as_bytes(), &mut storage),
            Err(LauncherError::Manifest(ManifestError::TooLarge))
        );
        assert_eq!(
            Launcher::validate_package(oversized.as_bytes(), None),
            Err(LauncherError::Manifest(ManifestError::TooLarge))
        );
    }

    #[test]
    fn scan_bounds_extra_manifest_files_and_reports_overflow() {
        let launcher = Launcher::new();
        let mut storage = MemoryStorage::new();
        for index in 0..MAX_INSTALLED_MANIFESTS + 1 {
            let name = alloc::format!("m{index:02}");
            let file = alloc::format!("app_{name}.manifest");
            let input = sample_manifest(&name, "Many", false);
            storage.write(&file, input.as_bytes()).unwrap();
        }
        let entries = launcher.entries(&storage);
        assert_eq!(entries.len(), BUILTIN_VIEWS.len() + MAX_INSTALLED_MANIFESTS);
        assert_eq!(entries[BUILTIN_VIEWS.len()].name, "m00");
        assert_eq!(entries[entries.len() - 1].name, "m31");
        let diagnostics = launcher.diagnostics(&storage);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].file, "app_m32.manifest");
        assert_eq!(
            diagnostics[0].reason,
            "manifest capacity exceeded; extra manifests ignored"
        );
    }
}
