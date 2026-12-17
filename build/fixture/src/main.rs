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
    match command {
        Command::PrintManifest => {
            print!("{}", manifest.to_canonical_json());
        }
        Command::VerifySelf => {
            if let Err(message) = manifest.verify_embedded(EMBEDDED_FIXTURE_ID) {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
            print!("{}", manifest.to_canonical_json());
        }
    }

    ExitCode::SUCCESS
}
