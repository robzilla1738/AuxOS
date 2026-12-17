#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use auxos_rune_host::harness::{FixtureBundle, run_grant_inspector_fixture};

fn main() -> ExitCode {
    let out_dir = match parse_out_dir(env::args().skip(1)) {
        Ok(dir) => dir,
        Err(msg) => {
            eprintln!("error: {msg}");
            eprintln!("usage: export_fixture --out <directory>");
            return ExitCode::from(2);
        }
    };

    let bundle = match run_grant_inspector_fixture() {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: fixture execution failed: {err}");
            return ExitCode::from(1);
        }
    };

    if let Err(err) = write_bundle(&bundle, &out_dir) {
        eprintln!(
            "error: failed writing fixture to {}: {err}",
            out_dir.display()
        );
        return ExitCode::from(1);
    }

    println!("{}", bundle.fixture_manifest_json);
    ExitCode::SUCCESS
}

fn parse_out_dir(mut args: impl Iterator<Item = String>) -> Result<PathBuf, String> {
    let flag = args
        .next()
        .ok_or_else(|| "missing required `--out <directory>` argument".to_owned())?;
    if flag != "--out" {
        return Err(format!("unexpected argument `{flag}` (expected `--out`)"));
    }
    let dir = args
        .next()
        .ok_or_else(|| "missing directory path after `--out`".to_owned())?;
    if let Some(extra) = args.next() {
        return Err(format!("unexpected extra argument `{extra}`"));
    }
    Ok(PathBuf::from(dir))
}

fn write_bundle(bundle: &FixtureBundle, out_dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(out_dir)?;
    fs::write(
        out_dir.join("semantic_tree.json"),
        &bundle.semantic_tree_json,
    )?;
    fs::write(
        out_dir.join("keyboard_script.json"),
        &bundle.keyboard_script_json,
    )?;
    fs::write(out_dir.join("frame_granted.ppm"), &bundle.frame_granted_ppm)?;
    fs::write(out_dir.join("frame_revoked.ppm"), &bundle.frame_revoked_ppm)?;
    fs::write(out_dir.join("frame_granted.png"), &bundle.frame_granted_png)?;
    fs::write(out_dir.join("frame_revoked.png"), &bundle.frame_revoked_png)?;
    fs::write(
        out_dir.join("fixture_manifest.json"),
        &bundle.fixture_manifest_json,
    )?;
    Ok(())
}
