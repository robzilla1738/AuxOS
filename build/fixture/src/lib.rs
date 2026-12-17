use std::fmt;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

const FORBIDDEN_PATH_MARKERS: &[&str] = &["/Users/", "/home/", "/tmp/", "/var/", ":\\"];

#[cfg(debug_assertions)]
const BUILD_PROFILE: &str = "debug";
#[cfg(not(debug_assertions))]
const BUILD_PROFILE: &str = "release";

/// Static marker embedded directly in the fixture binary without timestamps or host paths.
#[used]
pub static EMBEDDED_FIXTURE_ID: &[u8] = concat!(
    "AUXOS_BASE_FIXTURE\0",
    "schema=1\0",
    "package=",
    env!("CARGO_PKG_NAME"),
    "\0",
    "version=",
    env!("CARGO_PKG_VERSION"),
    "\0",
)
.as_bytes();

#[derive(Debug, PartialEq, Eq)]
pub struct BuildManifest {
    pub schema_version: u32,
    pub package_name: &'static str,
    pub package_version: &'static str,
    pub profile: &'static str,
    pub target_arch: &'static str,
    pub target_os: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ManifestError {
    InvalidSchemaVersion(u32),
    EmptyField(&'static str),
    ForbiddenPathMarker {
        field: &'static str,
        marker: &'static str,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchemaVersion(version) => {
                write!(f, "unsupported manifest schema version: {version}")
            }
            Self::EmptyField(field) => write!(f, "manifest field is empty: {field}"),
            Self::ForbiddenPathMarker { field, marker } => {
                write!(
                    f,
                    "manifest field {field} contains forbidden host path marker {marker}"
                )
            }
        }
    }
}

impl std::error::Error for ManifestError {}

impl BuildManifest {
    pub const fn current() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            package_name: env!("CARGO_PKG_NAME"),
            package_version: env!("CARGO_PKG_VERSION"),
            profile: BUILD_PROFILE,
            target_arch: std::env::consts::ARCH,
            target_os: std::env::consts::OS,
        }
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::InvalidSchemaVersion(self.schema_version));
        }

        let fields = [
            ("package_name", self.package_name),
            ("package_version", self.package_version),
            ("profile", self.profile),
            ("target_arch", self.target_arch),
            ("target_os", self.target_os),
        ];

        for (field, value) in fields {
            if value.trim().is_empty() {
                return Err(ManifestError::EmptyField(field));
            }
            for &marker in FORBIDDEN_PATH_MARKERS {
                if value.contains(marker) {
                    return Err(ManifestError::ForbiddenPathMarker { field, marker });
                }
            }
        }

        Ok(())
    }

    pub fn to_canonical_json(&self) -> String {
        format!(
            "{{\"schema_version\":{},\"package_name\":\"{}\",\"package_version\":\"{}\",\"profile\":\"{}\",\"target_arch\":\"{}\",\"target_os\":\"{}\"}}\n",
            self.schema_version,
            escape_json(self.package_name),
            escape_json(self.package_version),
            escape_json(self.profile),
            escape_json(self.target_arch),
            escape_json(self.target_os),
        )
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    PrintManifest,
    VerifySelf,
}

pub fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Command::PrintManifest);
    };
    if iter.next().is_some() {
        return Err("expected at most one flag (--manifest or --verify-self)".to_owned());
    }
    match first.as_ref() {
        "--manifest" => Ok(Command::PrintManifest),
        "--verify-self" => Ok(Command::VerifySelf),
        other => Err(format!("unknown argument: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_manifest_validates_and_is_deterministic() {
        let first = BuildManifest::current();
        let second = BuildManifest::current();
        assert_eq!(first, second);
        assert_eq!(first.validate(), Ok(()));
        assert_eq!(first.to_canonical_json(), second.to_canonical_json());
        assert!(EMBEDDED_FIXTURE_ID.starts_with(b"AUXOS_BASE_FIXTURE\0"));
    }

    #[test]
    fn manifest_rejects_empty_field_and_host_paths() {
        let mut bad_schema = BuildManifest::current();
        bad_schema.schema_version = 99;
        assert_eq!(
            bad_schema.validate(),
            Err(ManifestError::InvalidSchemaVersion(99))
        );

        let mut empty_name = BuildManifest::current();
        empty_name.package_name = "   ";
        assert_eq!(
            empty_name.validate(),
            Err(ManifestError::EmptyField("package_name"))
        );

        let mut leaky = BuildManifest::current();
        leaky.profile = "/Users/builder/auxos";
        assert_eq!(
            leaky.validate(),
            Err(ManifestError::ForbiddenPathMarker {
                field: "profile",
                marker: "/Users/",
            })
        );
    }

    #[test]
    fn canonical_json_escapes_special_characters() {
        let manifest = BuildManifest {
            schema_version: 1,
            package_name: "aux\"os\\fixture",
            package_version: "0.1.0",
            profile: "release",
            target_arch: "aarch64",
            target_os: "macos",
        };
        let rendered = manifest.to_canonical_json();
        assert!(rendered.contains("\"package_name\":\"aux\\\"os\\\\fixture\""));
        assert!(rendered.ends_with('\n'));
    }

    #[test]
    fn parse_args_accepts_known_flags_and_rejects_invalid_input() {
        assert_eq!(parse_args::<[&str; 0], _>([]), Ok(Command::PrintManifest));
        assert_eq!(parse_args(["--manifest"]), Ok(Command::PrintManifest));
        assert_eq!(parse_args(["--verify-self"]), Ok(Command::VerifySelf));
        assert!(parse_args(["--bogus"]).is_err());
        assert!(parse_args(["--manifest", "--verify-self"]).is_err());
    }
}
