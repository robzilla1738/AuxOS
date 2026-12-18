//! Deterministic preview renderer and check mode for `ui/desktop/fixtures/auxos_desktop.svg`.

use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use auxos_desktop_showcase::{DesktopState, render_svg};

const USAGE: &str = "usage: auxos-desktop-render (--write | --check | --stdout) [--out <path>]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Write,
    Check,
    Stdout,
}

fn default_fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("auxos_desktop.svg")
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut mode: Option<Mode> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--write" => mode = Some(Mode::Write),
            "--check" => mode = Some(Mode::Check),
            "--stdout" => mode = Some(Mode::Stdout),
            "--out" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(format!("missing path after --out\n{USAGE}"));
                };
                out_path = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
        index += 1;
    }
    let Some(mode) = mode else {
        return Err(USAGE.to_string());
    };
    let state = DesktopState::showcase().map_err(|error| format!("showcase failed: {error}"))?;
    let svg = render_svg(&state.scene());
    let target = out_path.unwrap_or_else(default_fixture_path);
    match mode {
        Mode::Stdout => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(svg.as_bytes())
                .map_err(|error| format!("stdout write failed: {error}"))?;
            Ok(())
        }
        Mode::Write => {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            fs::write(&target, svg.as_bytes())
                .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
            println!("wrote {} ({} bytes)", target.display(), svg.len());
            Ok(())
        }
        Mode::Check => {
            let existing = fs::read(&target)
                .map_err(|error| format!("cannot read {}: {error}", target.display()))?;
            if existing == svg.as_bytes() {
                println!(
                    "auxos-desktop preview up to date: {} ({} bytes)",
                    target.display(),
                    existing.len()
                );
                Ok(())
            } else {
                Err(format!(
                    "auxos-desktop preview is out of date: {} (expected {} bytes, found {} bytes); rerun with --write",
                    target.display(),
                    svg.len(),
                    existing.len()
                ))
            }
        }
    }
}
