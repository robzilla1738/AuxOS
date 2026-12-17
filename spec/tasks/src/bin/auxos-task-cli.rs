#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use auxos_tasks::json::to_canonical_json;
use auxos_tasks::{
    parse_and_validate, parse_and_verify_approval_bundle, parse_approval_context,
    verify_approval_binding, Document, ErrorCode, TaskError,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    let result = match (args[0].as_str(), args.len()) {
        ("validate", 2) => read_input(&args[1])
            .and_then(|bytes| parse_and_validate(&bytes))
            .map(|doc| {
                println!(
                    "{{\"kind\":\"{}\",\"ok\":true,\"stable_id\":\"{}\"}}",
                    doc.kind().as_str(),
                    doc.stable_id()
                );
            }),
        ("canonicalize", 2) => read_input(&args[1])
            .and_then(|bytes| parse_and_validate(&bytes))
            .and_then(|doc| {
                let canonical = doc.canonical_json();
                io::stdout().write_all(canonical.as_bytes()).map_err(|e| {
                    TaskError::new(ErrorCode::InvalidSchema, None, format!("stdout error: {e}"))
                })
            }),
        ("stable-id", 2) => read_input(&args[1])
            .and_then(|bytes| parse_and_validate(&bytes))
            .map(|doc| {
                println!("{}", doc.stable_id());
            }),
        ("plan-digest", 2) => read_input(&args[1])
            .and_then(|bytes| parse_and_validate(&bytes))
            .and_then(|doc| match doc {
                Document::TaskContract(contract) => {
                    println!("{}", contract.plan.canonical_digest());
                    Ok(())
                }
                _ => Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some("kind".to_string()),
                    "plan-digest requires a task_contract document",
                )),
            }),
        ("verify-approval", 2) => read_input(&args[1])
            .and_then(|b| parse_and_verify_approval_bundle(&b))
            .map(|()| {
                println!("{{\"ok\":true}}");
            }),
        ("verify-approval", 3) => read_input(&args[1])
            .and_then(|b| parse_and_validate(&b))
            .and_then(|doc| match doc {
                Document::ApprovalBinding(binding) => {
                    let ctx_bytes = read_input(&args[2])?;
                    let ctx = parse_approval_context(&ctx_bytes)?;
                    verify_approval_binding(&binding, &ctx)?;
                    println!("{{\"ok\":true}}");
                    Ok(())
                }
                _ => Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some("kind".to_string()),
                    "first argument must be an approval_binding document",
                )),
            }),
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let record = err.to_error_record(0);
            let encoded = to_canonical_json(&record.to_document_json());
            eprintln!("{encoded}");
            ExitCode::from(1)
        }
    }
}

fn read_input(path: &str) -> Result<Vec<u8>, TaskError> {
    if path == "-" {
        let mut buf = Vec::new();
        let _ = io::stdin().read_to_end(&mut buf).map_err(|e| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                None,
                format!("stdin read failed: {e}"),
            )
        })?;
        Ok(buf)
    } else {
        fs::read(path).map_err(|e| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                None,
                format!("failed to read '{path}': {e}"),
            )
        })
    }
}

fn print_usage() {
    eprintln!(
        "usage: auxos-task-cli <validate|canonicalize|stable-id|plan-digest> <path|->\n       auxos-task-cli verify-approval <bundle.json|->\n       auxos-task-cli verify-approval <binding.json> <context.json>"
    );
}
