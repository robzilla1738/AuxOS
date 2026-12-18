use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use auxos_migrate_research::{drill_report_json, run_all_scenarios};

fn parse_report_path(args: &mut impl Iterator<Item = String>) -> Result<Option<PathBuf>, String> {
    let mut report_path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--report" => {
                let Some(value) = args.next() else {
                    return Err("--report requires a path".to_string());
                };
                report_path = Some(PathBuf::from(value));
            }
            "--quiet" => {}
            other => return Err(format!("unexpected argument: {other}")),
        }
    }
    Ok(report_path)
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let report_path = match parse_report_path(&mut args) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("migrate-drill argument error: {message}");
            return ExitCode::FAILURE;
        }
    };
    let report = match run_all_scenarios() {
        Ok(value) => value,
        Err(e) => {
            eprintln!("MIGRATE native drill failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let json = drill_report_json(&report);
    if let Some(path) = report_path {
        if let Some(parent) = path.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            eprintln!("migrate-drill could not create report directory: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = fs::write(&path, format!("{json}\n")) {
            eprintln!("migrate-drill could not write report: {e}");
            return ExitCode::FAILURE;
        }
    }
    if report.status_pass {
        println!(
            "NATIVE_MIGRATE status=pass_model scenarios={} crash_cases={} boundaries={} trace_steps={} trace_mismatches={} acknowledged_objects_lost={}",
            report.scenarios_total,
            report.crash_cases,
            report.boundaries_exercised,
            report.trace_steps,
            report.trace_mismatches,
            report.acknowledged_objects_lost,
        );
        ExitCode::SUCCESS
    } else {
        println!(
            "NATIVE_MIGRATE status=fail_model scenarios={} trace_mismatches={} acknowledged_objects_lost={}",
            report.scenarios_total, report.trace_mismatches, report.acknowledged_objects_lost,
        );
        ExitCode::FAILURE
    }
}
