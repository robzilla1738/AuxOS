pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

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

    pub fn verify_embedded(&self, embedded: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(embedded)
            .map_err(|_| "embedded fixture metadata is not valid UTF-8".to_owned())?;
        let expected_prefix = format!(
            "AUXOS_BASE_FIXTURE\0schema={}\0package={}\0version={}\0",
            self.schema_version, self.package_name, self.package_version
        );
        if text != expected_prefix {
            return Err("embedded fixture metadata does not match runtime manifest".to_owned());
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
    fn current_manifest_and_embedded_metadata_match() {
        let first = BuildManifest::current();
        let second = BuildManifest::current();
        assert_eq!(first, second);
        assert_eq!(first.to_canonical_json(), second.to_canonical_json());
        assert_eq!(first.verify_embedded(EMBEDDED_FIXTURE_ID), Ok(()));
    }

    #[test]
    fn verify_embedded_rejects_mismatched_or_invalid_metadata() {
        let manifest = BuildManifest::current();
        assert!(manifest.verify_embedded(b"tampered").is_err());
        assert!(manifest.verify_embedded(&[0xff, 0xfe]).is_err());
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
