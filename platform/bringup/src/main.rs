//! Command-line entry point for the AuxOS METAL evidence bundle verifier.

#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use auxos_metal_bringup::verify_bundle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug)]
struct Cli {
    bundle_dir: PathBuf,
    format: OutputFormat,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cli, String> {
    let mut args = args.into_iter();
    let program = args
        .next()
        .and_then(|value| value.into_string().ok())
        .unwrap_or_else(|| "auxos-metal-bringup".to_owned());
    let mut format = OutputFormat::Text;
    let mut positional: Vec<OsString> = Vec::new();
    let mut expect_format = false;
    for arg in args {
        if expect_format {
            format = parse_format(&arg)?;
            expect_format = false;
            continue;
        }
        if arg == "--format" {
            expect_format = true;
            continue;
        }
        if arg == "--json" {
            format = OutputFormat::Json;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Err(format!(
                "usage: {program} verify <bundle-dir> [--format text|json] [--json]"
            ));
        }
        if arg.to_string_lossy().starts_with('-') {
            return Err(format!("unknown option '{}'", arg.to_string_lossy()));
        }
        positional.push(arg);
    }
    if expect_format {
        return Err("--format requires a value".to_owned());
    }
    if positional.len() != 2
        || !positional
            .first()
            .is_some_and(|first| first.to_string_lossy() == "verify")
    {
        return Err(format!(
            "usage: {program} verify <bundle-dir> [--format text|json] [--json]"
        ));
    }
    let bundle_dir = positional
        .into_iter()
        .nth(1)
        .map(PathBuf::from)
        .ok_or_else(|| "missing bundle directory".to_owned())?;
    Ok(Cli { bundle_dir, format })
}

fn parse_format(arg: &OsString) -> Result<OutputFormat, String> {
    match arg.to_string_lossy().as_ref() {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => Err(format!(
            "unsupported format '{other}' (expected text or json)"
        )),
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args_os()) {
        Ok(cli) => cli,
        Err(message) => {
            println!("{message}");
            return ExitCode::from(2);
        }
    };
    let report = verify_bundle(&cli.bundle_dir);
    let rendered = match cli.format {
        OutputFormat::Text => report.render_text(),
        OutputFormat::Json => report.render_json(),
    };
    print!("{rendered}");
    if report.is_valid() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
