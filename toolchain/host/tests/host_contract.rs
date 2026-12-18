#![allow(clippy::expect_used)]

//! Host process/pipes/threads/sandboxed files/VM/build-isolation and clean-checkout fixture tests.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use auxos_host::{
    AnonymousRegion, BuildIsolation, BuildJob, HostError, PAGE_BYTES, ProcessApi, SandboxFs,
    compile_rust_fixture, fixture_output_digest, run_parallel, validate_relative_path,
};

fn find_rustc() -> PathBuf {
    if let Some(path) = env::var_os("RUSTC") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path;
        }
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("rustc");
            if !candidate.is_file() {
                continue;
            }
            if let Ok(output) = std::process::Command::new(&candidate)
                .args(["--print", "sysroot"])
                .output()
                && output.status.success()
            {
                let sysroot = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let real = PathBuf::from(sysroot).join("bin").join("rustc");
                if real.is_file() {
                    return real;
                }
            }
            return candidate;
        }
    }
    for fallback in [
        "/opt/homebrew/bin/rustc",
        "/usr/local/bin/rustc",
        "/usr/bin/rustc",
    ] {
        if Path::new(fallback).is_file() {
            return PathBuf::from(fallback);
        }
    }
    unreachable!("rustc not found");
}

fn temp_root(label: &str) -> PathBuf {
    let base = env::temp_dir();
    let root = base.join(format!(
        "auxos-host-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&root);
    root
}

#[test]
fn sandbox_fs_confines_paths_and_process_api_handles_pipes_timeout_and_env() {
    let root = temp_root("sandbox");
    let isolation = BuildIsolation::prepare(&root).expect("prepare build isolation");
    let fs = SandboxFs::open(isolation.root.clone()).expect("open sandbox fs");
    let _ = fs
        .write_file(Path::new("src/main.txt"), b"hello")
        .expect("write");
    assert_eq!(
        fs.read_file(Path::new("src/main.txt")).expect("read"),
        b"hello"
    );
    assert_eq!(
        fs.list_dir(Path::new("src")).expect("list"),
        vec!["main.txt"]
    );
    assert_eq!(
        fs.write_file(Path::new("../escape.txt"), b"bad"),
        Err(HostError::PathEscape)
    );
    assert_eq!(
        fs.read_file(Path::new("/etc/passwd")),
        Err(HostError::PathEscape)
    );
    assert_eq!(
        validate_relative_path(Path::new("a/../b")),
        Err(HostError::PathEscape)
    );
    let temp_dir = fs.create_temp_dir("unit").expect("temp dir");
    assert!(temp_dir.starts_with(fs.root()));
    fs.remove_tree(Path::new("src")).expect("cleanup");

    // Compile the standalone multi-process build fixture from a clean source copy.
    let rustc = find_rustc();
    let fixture_source = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/build_fixture.rs");
    let source_copy = fs
        .write_file(
            Path::new("checkout/build_fixture.rs"),
            &fs::read(&fixture_source).expect("fixture source"),
        )
        .expect("copy source into clean checkout");
    assert!(source_copy.starts_with(fs.root()));
    let compile = compile_rust_fixture(
        &isolation,
        &fs,
        &rustc,
        Path::new("checkout/build_fixture.rs"),
        Path::new("bin/build_fixture"),
    )
    .expect("compile fixture");
    assert_eq!(
        compile.code,
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&compile.stderr)
    );

    // Parent environment has a secret that must not leak into isolated children.
    // SAFETY: This test mutates the process environment in a dedicated test binary before
    // spawning isolated children; no other test in this process reads that variable concurrently.
    unsafe {
        env::set_var("AUXOS_TEST_SECRET", "host-secret-value");
    }
    let fixture_binary = fs.root().join("bin/build_fixture");
    let api = ProcessApi::new(isolation.clone());
    let output = api
        .run(&fixture_binary, &[], b"", Duration::from_secs(10))
        .expect("run fixture");
    assert_eq!(
        output.code,
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("HOST_FIXTURE status=pass workers=2 artifacts=2 env_leak=0"),
        "{stdout}"
    );
    assert!(stdout.contains("epoch=1760313600"), "{stdout}");
    let pids = fs.read_file(Path::new("workers/pids.txt")).expect("pids");
    let pids_text = String::from_utf8_lossy(&pids);
    assert_eq!(pids_text.split(',').count(), 2);
    let merged = fs.read_file(Path::new("dist/build.txt")).expect("merged");
    assert_eq!(
        merged,
        b"alpha-built-by-1\nbeta-built-by-2\ncoordinator-merged\n".to_vec()
    );
    assert!(fs.exists(Path::new("artifacts/alpha.txt")));
    assert!(fs.exists(Path::new("artifacts/beta.txt")));

    // A second clean checkout run produces the same deterministic digest/output.
    let second_root = temp_root("clean2");
    let second_isolation = BuildIsolation::prepare(&second_root).expect("prepare second isolation");
    let second_fs = SandboxFs::open(second_isolation.root.clone()).expect("open second fs");
    let _ = second_fs
        .write_file(
            Path::new("checkout/build_fixture.rs"),
            &fs::read(&fixture_source).expect("fixture source"),
        )
        .expect("copy second source");
    let second_compile = compile_rust_fixture(
        &second_isolation,
        &second_fs,
        &rustc,
        Path::new("checkout/build_fixture.rs"),
        Path::new("bin/build_fixture"),
    )
    .expect("compile second fixture");
    assert_eq!(second_compile.code, Some(0));
    let second_output = ProcessApi::new(second_isolation)
        .run(
            &second_fs.root().join("bin/build_fixture"),
            &[],
            b"",
            Duration::from_secs(10),
        )
        .expect("run second fixture");
    assert_eq!(output.stdout, second_output.stdout);
    assert_eq!(
        fixture_output_digest(&output.stdout),
        fixture_output_digest(&second_output.stdout)
    );

    // Build-script isolation: clean env, timeout kill, and explicit env allowlist.
    let no_delay = api
        .run(
            &fixture_binary,
            &["script", "0"],
            b"",
            Duration::from_secs(5),
        )
        .expect("run build script");
    assert_eq!(no_delay.code, Some(0));
    let script_out = String::from_utf8_lossy(&no_delay.stdout);
    assert!(
        script_out.contains("BUILD_SCRIPT status=start secret_leaked=0"),
        "{script_out}"
    );
    assert!(!script_out.contains("AUXOS_TEST_SECRET"));
    assert!(fs.exists(Path::new("script-ran.txt")));
    let mut timeout_isolation = isolation.clone();
    timeout_isolation.timeout = Duration::from_millis(100);
    let timeout_api = ProcessApi::new(timeout_isolation);
    let timed = timeout_api
        .run_build_script(&fixture_binary, &["script", "5000"], b"")
        .expect("run timed script");
    assert!(timed.timed_out);
    assert!(!timed.stderr.is_empty() || timed.code.is_none() || timed.timed_out);

    let env_output = api
        .run(&fixture_binary, &["env"], b"", Duration::from_secs(5))
        .expect("run env probe");
    let env_text = String::from_utf8_lossy(&env_output.stdout);
    assert!(env_text.contains("SOURCE_DATE_EPOCH"));
    assert!(!env_text.contains("AUXOS_TEST_SECRET"));
    // SAFETY: Paired cleanup of the isolated test-only environment variable above.
    unsafe {
        env::remove_var("AUXOS_TEST_SECRET");
    }
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(second_root);
}

#[test]
fn threads_vm_pages_and_jobs_are_bounded_and_deterministic() {
    let cancel = Arc::new(AtomicBool::new(false));
    let results = run_parallel(8, cancel, |index| Ok(index * 2)).expect("parallel jobs");
    assert_eq!(results, vec![0, 2, 4, 6, 8, 10, 12, 14]);

    let cancel_flag = Arc::new(AtomicBool::new(true));
    let cancelled = run_parallel(4, cancel_flag, |index| {
        if index == 0 {
            Err(HostError::InvalidArgument)
        } else {
            Ok(index)
        }
    });
    assert_eq!(cancelled, Err(HostError::InvalidArgument));

    let mut region = AnonymousRegion::map_zeroed(2, 64 * 1024).expect("map pages");
    assert_eq!(region.pages(), 2);
    assert_eq!(region.stats().mapped_bytes, 2 * PAGE_BYTES);
    assert!(region.is_zeroed());
    region.write(0, b"auxos").expect("write");
    assert_eq!(region.read(0, 5).expect("read"), b"auxos");
    assert_eq!(
        region.write(2 * PAGE_BYTES, b"x"),
        Err(HostError::OutOfBounds)
    );
    assert_eq!(
        region.read(2 * PAGE_BYTES - 1, 2),
        Err(HostError::OutOfBounds)
    );
    assert!(matches!(
        AnonymousRegion::map_zeroed(0, 4096),
        Err(HostError::InvalidArgument)
    ));
    assert!(matches!(
        AnonymousRegion::map_zeroed(100, 4096),
        Err(HostError::OutOfMemory)
    ));

    let job = BuildJob::new("alpha", "fn main() {}").expect("job");
    assert_eq!(job.name, "alpha");
    assert_eq!(
        BuildJob::new("../bad", "x"),
        Err(HostError::InvalidArgument)
    );
    let isolation = BuildIsolation::prepare(temp_root("env")).expect("isolation");
    let snapshot = isolation.environment_snapshot();
    assert_eq!(snapshot.get("LANG").map(String::as_str), Some("C"));
    assert!(!snapshot.contains_key("AUXOS_TEST_SECRET"));
    let _ = fs::remove_dir_all(isolation.root);

    println!(
        "HOST_DRILL status=pass process_pipes=1 threads=1 file_sandbox=1 vm_pages=1 build_isolation=1 clean_checkout_multiprocess_fixture=1 env_secret_blocked=1 timeout_kill=1 deterministic_fixture=1"
    );
}
