#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use auxos_authority_spec::explore::{
    build_ipc_sibling_seed_state, explore_bfs, record_seeded_trace, verify_seeded_corpus,
    ExhaustiveReport, SeededCorpusReport, SeededFailure, COLD_ROOT_EXHAUSTIVE,
    IPC_SIBLING_EXHAUSTIVE, PUBLISHED_SEEDED_CONFIG,
};
use auxos_authority_spec::trace::{
    bounds_to_json, escape_json_str, negative_fixture_from_json, replay_negative_honest,
    replay_trace, trace_to_json,
};
use auxos_authority_spec::AuthorityModel;

#[cfg(feature = "fault-injection")]
use auxos_authority_spec::faults::{
    find_minimal_counterexample, verify_negative_fixture, FaultMode,
};
#[cfg(feature = "fault-injection")]
use auxos_authority_spec::trace::negative_fixture_to_json;

const NEGATIVE_FIXTURE_FILES: [&str; 6] = [
    "attenuation_escalation.json",
    "unauthorized_rights_admission.json",
    "lineage_detached_copy.json",
    "post_revoke_admission.json",
    "stale_generation_reuse.json",
    "budget_overspend.json",
];

fn main() {
    if let Err(err) = run_cli() {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("run");

    match cmd {
        "run" => {
            let (cold, ipc, seeded) = run_full_verification()?;
            println!("{}", format_bounds_json(&cold, &ipc, &seeded));
            Ok(())
        }
        "trace" => {
            let seed = parse_u64_flag(&args, "--seed").unwrap_or(1);
            let steps = parse_u64_flag(&args, "--steps")
                .map(|v| v as usize)
                .unwrap_or(PUBLISHED_SEEDED_CONFIG.steps_per_history);
            let trace = record_seeded_trace(
                seed,
                PUBLISHED_SEEDED_CONFIG.bounds,
                PUBLISHED_SEEDED_CONFIG.root_budget,
                steps,
            )
            .map_err(|failure| format_seeded_failure(seed, &failure))?;
            let _ = replay_trace(&trace).map_err(|e| format!("self-replay mismatch: {e:?}"))?;
            print!("{}", trace_to_json(&trace));
            Ok(())
        }
        "verify-fixtures" => {
            let dir = parse_path_flag(&args, "--dir")
                .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"));
            verify_fixtures_dir(&dir)
        }
        "write-fixtures" => {
            let dir = parse_path_flag(&args, "--out-dir")
                .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"));
            write_fixtures_dir(&dir)
        }
        "--help" | "-h" | "help" => {
            println!(
                "Usage: explore <command> [options]\n\n\
                 Commands:\n\
                   run                               Run exhaustive BFS + 10,000 seeded histories and emit bounds JSON\n\
                   trace --seed <N> [--steps <M>]    Emit deterministic canonical JSON trace for seed N\n\
                   verify-fixtures [--dir <PATH>]    Verify bounds.json and negative/*.json against live execution\n\
                   write-fixtures [--out-dir <PATH>] Regenerate bounds.json and negative/*.json (requires --features fault-injection)"
            );
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (try --help)")),
    }
}

fn parse_u64_flag(args: &[String], flag: &str) -> Option<u64> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse::<u64>().ok())
}

fn parse_path_flag(args: &[String], flag: &str) -> Option<PathBuf> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| PathBuf::from(&w[1]))
}

fn run_full_verification(
) -> Result<(ExhaustiveReport, ExhaustiveReport, SeededCorpusReport), String> {
    let cold_init = AuthorityModel::new(
        COLD_ROOT_EXHAUSTIVE.bounds,
        COLD_ROOT_EXHAUSTIVE.root_budget,
    )
    .map_err(|e| format!("cold init: {e}"))?;
    let cold = explore_bfs("cold_root", cold_init, COLD_ROOT_EXHAUSTIVE);
    if let Some(v) = &cold.violation {
        return Err(format!(
            "cold_root exhaustive violation {}: {}",
            v.invariant.code(),
            v.detail
        ));
    }

    let (ipc_init, _) = build_ipc_sibling_seed_state(
        IPC_SIBLING_EXHAUSTIVE.bounds,
        IPC_SIBLING_EXHAUSTIVE.root_budget,
    )?;
    let ipc = explore_bfs("ipc_sibling", ipc_init, IPC_SIBLING_EXHAUSTIVE);
    if let Some(v) = &ipc.violation {
        return Err(format!(
            "ipc_sibling exhaustive violation {}: {}",
            v.invariant.code(),
            v.detail
        ));
    }

    let seeded = verify_seeded_corpus(PUBLISHED_SEEDED_CONFIG);
    if let Some((seed, failure)) = &seeded.failure {
        return Err(format_seeded_failure(*seed, failure));
    }

    Ok((cold, ipc, seeded))
}

fn format_seeded_failure(seed: u64, failure: &SeededFailure) -> String {
    match failure {
        SeededFailure::Init(err) => format!("seed {seed} init error: {err}"),
        SeededFailure::Violation { step, violation } => format!(
            "seeded history {seed} step {step} violation {}: {}",
            violation.invariant.code(),
            violation.detail
        ),
    }
}

fn verify_fixtures_dir(dir: &Path) -> Result<(), String> {
    let (cold, ipc, seeded) = run_full_verification()?;
    let expected_bounds = format_bounds_json(&cold, &ipc, &seeded);
    let bounds_path = dir.join("bounds.json");
    let actual_bounds = fs::read_to_string(&bounds_path)
        .map_err(|e| format!("read {}: {e}", bounds_path.display()))?;
    if actual_bounds != expected_bounds {
        return Err(format!(
            "bounds.json mismatch against live execution at {}",
            bounds_path.display()
        ));
    }

    let neg_dir = dir.join("negative");
    for filename in NEGATIVE_FIXTURE_FILES {
        let path = neg_dir.join(filename);
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let fixture = negative_fixture_from_json(&raw)
            .map_err(|e| format!("parse {}: {e}", path.display()))?;
        replay_negative_honest(&fixture)
            .map_err(|e| format!("honest replay {}: {e}", path.display()))?;
        #[cfg(feature = "fault-injection")]
        {
            let violation = verify_negative_fixture(&fixture)
                .map_err(|e| format!("fault verification {}: {e}", path.display()))?;
            let fault = FaultMode::parse(&fixture.fault_kind)
                .ok_or_else(|| format!("unknown fault kind '{}'", fixture.fault_kind))?;
            let canonical = negative_fixture_to_json(&find_minimal_counterexample(fault)?);
            if raw != canonical {
                return Err(format!(
                    "negative fixture {} differs from minimal BFS counterexample",
                    path.display()
                ));
            }
            eprintln!(
                "verified negative fixture {} -> fault {} caught by {}",
                filename,
                fixture.fault_kind,
                violation.invariant.code()
            );
        }
    }

    println!(
        "OK: verified bounds.json (digest={}, histories={}, transitions={}) and {} negative fixtures",
        seeded.corpus_digest_hex,
        seeded.stats.total_histories,
        seeded.stats.total_transitions,
        NEGATIVE_FIXTURE_FILES.len()
    );
    Ok(())
}

#[cfg(feature = "fault-injection")]
fn write_fixtures_dir(dir: &Path) -> Result<(), String> {
    let (cold, ipc, seeded) = run_full_verification()?;
    let neg_dir = dir.join("negative");
    fs::create_dir_all(&neg_dir).map_err(|e| format!("mkdir {}: {e}", neg_dir.display()))?;

    let bounds_json = format_bounds_json(&cold, &ipc, &seeded);
    let bounds_path = dir.join("bounds.json");
    fs::write(&bounds_path, bounds_json)
        .map_err(|e| format!("write {}: {e}", bounds_path.display()))?;

    for fault in FaultMode::ALL {
        let fixture = find_minimal_counterexample(fault)?;
        let _ = verify_negative_fixture(&fixture)?;
        let out_path = neg_dir.join(fault.fixture_filename());
        fs::write(&out_path, negative_fixture_to_json(&fixture))
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    }

    println!(
        "Wrote fixtures to {} (digest={}, histories={}, transitions={})",
        dir.display(),
        seeded.corpus_digest_hex,
        seeded.stats.total_histories,
        seeded.stats.total_transitions
    );
    Ok(())
}

#[cfg(not(feature = "fault-injection"))]
fn write_fixtures_dir(_dir: &Path) -> Result<(), String> {
    Err("write-fixtures requires `--features fault-injection` so fault code stays out of production builds".to_string())
}

fn format_exhaustive_profile_json(report: &ExhaustiveReport) -> String {
    format!(
        "    {{\n      \"profile\": {},\n      \"bounds\": {},\n      \"root_budget\": {},\n      \"max_depth\": {},\n      \"max_states_explored\": {},\n      \"states_explored\": {},\n      \"transitions_checked\": {},\n      \"accepted_transitions\": {},\n      \"rejected_transitions\": {},\n      \"max_depth_reached\": {},\n      \"frontier_complete\": {},\n      \"violations\": {}\n    }}",
        escape_json_str(report.profile),
        bounds_to_json(&report.config.bounds),
        report.config.root_budget,
        report.config.max_depth,
        report.config.max_states_explored,
        report.states_explored,
        report.transitions_checked,
        report.accepted_transitions,
        report.rejected_transitions,
        report.max_depth_reached,
        report.frontier_complete,
        usize::from(report.violation.is_some())
    )
}

fn format_bounds_json(
    cold: &ExhaustiveReport,
    ipc: &ExhaustiveReport,
    seeded: &SeededCorpusReport,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": 1,");
    let _ = writeln!(out, "  \"model_version\": \"auxos-authority-v1\",");
    let _ = writeln!(
        out,
        "  \"invariants\": [\"I1\", \"I2\", \"I3\", \"I4\", \"I5\", \"I6\", \"I7\", \"I8\"],"
    );
    let _ = writeln!(out, "  \"exhaustive_profiles\": [");
    let _ = writeln!(out, "{},", format_exhaustive_profile_json(cold));
    let _ = writeln!(out, "{}", format_exhaustive_profile_json(ipc));
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  \"seeded_verification\": {{");
    let _ = writeln!(out, "    \"prng\": \"splitmix64+xoshiro256++\",");
    let _ = writeln!(
        out,
        "    \"bounds\": {},",
        bounds_to_json(&seeded.config.bounds)
    );
    let _ = writeln!(out, "    \"root_budget\": {},", seeded.config.root_budget);
    let _ = writeln!(out, "    \"seed_start\": {},", seeded.config.seed_start);
    let _ = writeln!(out, "    \"seed_count\": {},", seeded.config.seed_count);
    let _ = writeln!(
        out,
        "    \"steps_per_history\": {},",
        seeded.config.steps_per_history
    );
    let _ = writeln!(
        out,
        "    \"total_histories\": {},",
        seeded.stats.total_histories
    );
    let _ = writeln!(
        out,
        "    \"total_transitions\": {},",
        seeded.stats.total_transitions
    );
    let _ = writeln!(
        out,
        "    \"accepted_transitions\": {},",
        seeded.stats.accepted_transitions
    );
    let _ = writeln!(
        out,
        "    \"rejected_transitions\": {},",
        seeded.stats.rejected_transitions
    );
    let _ = writeln!(
        out,
        "    \"total_invariant_checks\": {},",
        seeded.stats.total_transitions
    );
    let _ = writeln!(
        out,
        "    \"generation_retirements_observed\": {},",
        seeded.stats.generation_retirements
    );
    let _ = writeln!(
        out,
        "    \"revocations_observed\": {},",
        seeded.stats.revocations
    );
    let _ = writeln!(
        out,
        "    \"revocations_reclaimed_observed\": {},",
        seeded.stats.revocations_reclaimed
    );
    let _ = writeln!(
        out,
        "    \"in_flight_revocations_rejected\": {},",
        seeded.stats.in_flight_revocations_rejected
    );
    let _ = writeln!(
        out,
        "    \"receiver_death_rollbacks_observed\": {},",
        seeded.stats.receiver_death_rollbacks
    );
    let _ = writeln!(
        out,
        "    \"cancel_sends_observed\": {},",
        seeded.stats.cancel_sends
    );
    let _ = writeln!(
        out,
        "    \"sibling_budget_denials_observed\": {},",
        seeded.stats.sibling_budget_denials
    );
    let _ = writeln!(
        out,
        "    \"stale_generation_denials_observed\": {},",
        seeded.stats.stale_generation_denials
    );
    let _ = writeln!(
        out,
        "    \"post_revoke_denials_observed\": {},",
        seeded.stats.post_revoke_denials
    );
    let _ = writeln!(
        out,
        "    \"attenuation_escalation_denials_observed\": {},",
        seeded.stats.attenuation_escalation_denials
    );
    let _ = writeln!(
        out,
        "    \"corpus_digest_fnv1a64\": {},",
        escape_json_str(&seeded.corpus_digest_hex)
    );
    let _ = writeln!(
        out,
        "    \"violations\": {}",
        usize::from(seeded.failure.is_some())
    );
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"negative_fixtures\": [");
    let _ = writeln!(out, "    {{\"file\": \"negative/attenuation_escalation.json\", \"fault_kind\": \"SkipAttenuationCheck\", \"expected_invariant\": \"I1\"}},");
    let _ = writeln!(out, "    {{\"file\": \"negative/unauthorized_rights_admission.json\", \"fault_kind\": \"SkipAdmitRightsCheck\", \"expected_invariant\": \"I1\"}},");
    let _ = writeln!(out, "    {{\"file\": \"negative/lineage_detached_copy.json\", \"fault_kind\": \"DetachCopyLineage\", \"expected_invariant\": \"I1\"}},");
    let _ = writeln!(out, "    {{\"file\": \"negative/post_revoke_admission.json\", \"fault_kind\": \"AllowPostRevokeAdmission\", \"expected_invariant\": \"I2\"}},");
    let _ = writeln!(out, "    {{\"file\": \"negative/stale_generation_reuse.json\", \"fault_kind\": \"SkipGenerationCheck\", \"expected_invariant\": \"I4\"}},");
    let _ = writeln!(out, "    {{\"file\": \"negative/budget_overspend.json\", \"fault_kind\": \"SkipParentBudgetCheck\", \"expected_invariant\": \"I6\"}}");
    let _ = writeln!(out, "  ]");
    out.push_str("}\n");
    out
}
