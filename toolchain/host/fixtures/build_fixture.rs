use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn env_keys() -> String {
    let mut keys: Vec<String> = env::vars().map(|(key, _)| key).collect();
    keys.sort();
    keys.join(",")
}

fn worker(id: String) {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let _ = fs::create_dir_all("artifacts");
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let job = line.trim();
        if job.is_empty() {
            continue;
        }
        let path = format!("artifacts/{job}.txt");
        let content = format!("{job}-built-by-{id}\n");
        if fs::write(&path, content.as_bytes()).is_err() {
            std::process::exit(3);
        }
        let _ = writeln!(stdout, "done:{job}:{id}");
        let _ = stdout.flush();
    }
}

fn build_script(delay_ms: u64) {
    let secret_leaked = env::var_os("AUXOS_TEST_SECRET").is_some();
    let epoch = env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "missing".to_string());
    println!(
        "BUILD_SCRIPT status=start secret_leaked={} epoch={} env={}",
        u8::from(secret_leaked),
        epoch,
        env_keys()
    );
    let _ = fs::write("script-ran.txt", b"isolated-build-script\n");
    if delay_ms > 0 {
        thread::sleep(Duration::from_millis(delay_ms));
    }
    println!("BUILD_SCRIPT status=done");
}

fn coordinator() {
    let exe = match env::current_exe() {
        Ok(path) => path,
        Err(_) => std::process::exit(10),
    };
    let secret_leaked = env::var_os("AUXOS_TEST_SECRET").is_some();
    let epoch = env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "missing".to_string());
    let home_value = env::var("HOME").unwrap_or_else(|_| "missing".to_string());
    let cwd = env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let home_inside = std::path::Path::new(&home_value).starts_with(&cwd);
    let _ = fs::create_dir_all("workers");
    let _ = fs::create_dir_all("dist");

    let mut handles = Vec::new();
    for id in ["1", "2"] {
        let exe = exe.clone();
        handles.push(thread::spawn(move || -> Result<(String, String, String), String> {
            let mut child = Command::new(&exe)
                .args(["worker", id])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| error.to_string())?;
            let pid = child.id().to_string();
            let stdin = child.stdin.as_mut().ok_or("missing stdin")?;
            let job = if id == "1" { "alpha" } else { "beta" };
            writeln!(stdin, "{job}").map_err(|error| error.to_string())?;
            stdin.flush().map_err(|error| error.to_string())?;
            drop(child.stdin.take());
            let mut stdout = String::new();
            use std::io::Read;
            child
                .stdout
                .as_mut()
                .ok_or("missing stdout")?
                .read_to_string(&mut stdout)
                .map_err(|error| error.to_string())?;
            let status = child.wait().map_err(|error| error.to_string())?;
            if !status.success() {
                return Err(format!("worker {id} failed"));
            }
            let output = stdout.trim().to_string();
            let expected = format!("done:{job}:{id}");
            if output != expected {
                return Err(format!("worker {id} output mismatch: {output}"));
            }
            let artifact = format!("artifacts/{job}.txt");
            let contents = fs::read_to_string(&artifact).map_err(|error| error.to_string())?;
            if contents != format!("{job}-built-by-{id}\n") {
                return Err(format!("artifact mismatch for {job}"));
            }
            Ok((id.to_string(), pid, contents))
        }));
    }
    let mut pids = Vec::new();
    let mut merged = String::new();
    for handle in handles {
        match handle.join() {
            Ok(Ok((id, pid, contents))) => {
                pids.push(format!("{id}:{pid}"));
                merged.push_str(&contents);
            }
            _ => std::process::exit(11),
        }
    }
    pids.sort();
    merged.push_str("coordinator-merged\n");
    let _ = fs::write("dist/build.txt", merged.as_bytes());
    let _ = fs::write("workers/pids.txt", pids.join(","));
    let digest = {
        // Deterministic FNV-1a digest of merged artifact bytes.
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in merged.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        format!("{hash:016x}")
    };
    println!(
        "HOST_FIXTURE status=pass workers=2 artifacts=2 env_leak={} epoch={} home_inside={} digest={}",
        u8::from(secret_leaked),
        epoch,
        u8::from(home_inside),
        digest
    );
    if secret_leaked {
        std::process::exit(12);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("worker") => {
            let id = args.get(2).cloned().unwrap_or_else(|| "0".to_string());
            worker(id);
        }
        Some("script") => {
            let delay = args
                .get(2)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            build_script(delay);
        }
        Some("env") => {
            println!("ENV_KEYS {}", env_keys());
        }
        _ => coordinator(),
    }
}
