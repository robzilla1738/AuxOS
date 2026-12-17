use std::process::ExitCode;

use auxos_base_fixture::{parse_args, BuildManifest, Command, EMBEDDED_FIXTURE_ID};

fn main() -> ExitCode {
    let command = match parse_args(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };

    let manifest = BuildManifest::current();
    if let Err(error) = manifest.validate() {
        eprintln!("manifest validation failed: {error}");
        return ExitCode::FAILURE;
    }

    match command {
        Command::PrintManifest => {
            print!("{}", manifest.to_canonical_json());
        }
        Command::VerifySelf => {
            let expected_pkg = format!("package={}", manifest.package_name);
            let expected_ver = format!("version={}", manifest.package_version);
            let embedded = String::from_utf8_lossy(EMBEDDED_FIXTURE_ID);
            if !embedded.contains(&expected_pkg) || !embedded.contains(&expected_ver) {
                eprintln!("embedded fixture metadata does not match runtime manifest");
                return ExitCode::FAILURE;
            }
            print!("{}", manifest.to_canonical_json());
        }
    }

    ExitCode::SUCCESS
}
