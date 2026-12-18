//! Deterministic preview renderer and check mode for `ui/desktop/fixtures/auxos_desktop*.svg`.

use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use auxos_desktop_showcase::{Appearance, DesktopState, preview_fixture, render_svg};

const USAGE: &str = "usage: auxos-desktop-render (--write | --check | --stdout) [--appearance dark|light|high-contrast] [--out <path>]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Write,
    Check,
    Stdout,
}

fn fixture_path(appearance: Appearance) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(preview_fixture(appearance))
}

fn parse_appearance(value: &str) -> Result<Appearance, String> {
    match value {
        "dark" => Ok(Appearance::Dark),
        "light" => Ok(Appearance::Light),
        "high-contrast" | "high_contrast" => Ok(Appearance::HighContrast),
        other => Err(format!("unknown appearance `{other}`\n{USAGE}")),
    }
}

fn render_for(appearance: Appearance) -> Result<String, String> {
    let state = DesktopState::showcase_with_appearance(appearance)
        .map_err(|error| format!("showcase failed: {error}"))?;
    Ok(render_svg(&state.scene()))
}

fn check_file(target: &Path, svg: &str) -> Result<(), String> {
    let existing =
        fs::read(target).map_err(|error| format!("cannot read {}: {error}", target.display()))?;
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
    let mut appearance: Option<Appearance> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--write" => mode = Some(Mode::Write),
            "--check" => mode = Some(Mode::Check),
            "--stdout" => mode = Some(Mode::Stdout),
            "--appearance" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(format!("missing appearance after --appearance\n{USAGE}"));
                };
                appearance = Some(parse_appearance(value)?);
            }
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
    if mode == Mode::Check && out_path.is_none() && appearance.is_none() {
        for variant in Appearance::ALL {
            let svg = render_for(variant)?;
            check_file(&fixture_path(variant), &svg)?;
        }
        return Ok(());
    }
    let appearance = appearance.unwrap_or(Appearance::Dark);
    let svg = render_for(appearance)?;
    let target = out_path.unwrap_or_else(|| fixture_path(appearance));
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
        Mode::Check => check_file(&target, &svg),
    }
}
