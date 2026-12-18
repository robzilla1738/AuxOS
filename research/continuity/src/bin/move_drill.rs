//! Deterministic simulated MOVE drill harness. Prints one key=value report line.

use auxos_continuity::run_drill;

fn main() {
    match run_drill() {
        Ok(report) => {
            println!("{}", report.render());
            if !report.passed() {
                std::process::exit(1);
            }
        }
        Err(error) => {
            println!("MOVE_DRILL status=fail_simulated error={error}");
            std::process::exit(1);
        }
    }
}
