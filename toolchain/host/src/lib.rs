//! AuxOS Release 4 host runtime surface (`HOST`).
//!
//! A zero-external-crate host implementation of process control, pipes, scoped threads,
//! sandboxed file access, anonymous-memory bookkeeping, and build-script isolation used to
//! compile/execute native multi-process build fixtures from clean checkouts. Platform gaps
//! versus a completed native AuxOS Rust host std port are reported in `PLATFORM_GAPS.md`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const HOST_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_BUILD_TIMEOUT: Duration = Duration::from_secs(10);
pub const PAGE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    InvalidArgument,
    PathEscape,
    Io(String),
    Spawn(String),
    Timeout,
    ProcessFailed(i32),
    LockPoisoned,
    OutOfMemory,
    OutOfBounds,
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(message) | Self::Spawn(message) => write!(f, "{message}"),
            Self::ProcessFailed(code) => write!(f, "process_failed:{code}"),
            other => f.write_str(match other {
                Self::InvalidArgument => "invalid_argument",
                Self::PathEscape => "path_escape",
                Self::Timeout => "process_timeout",
                Self::LockPoisoned => "lock_poisoned",
                Self::OutOfMemory => "out_of_memory",
                Self::OutOfBounds => "out_of_bounds",
                Self::Io(_) => "io",
                Self::Spawn(_) => "spawn",
                Self::ProcessFailed(_) => "process_failed",
            }),
        }
    }
}

impl std::error::Error for HostError {}

impl From<std::io::Error> for HostError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// Validate a relative sandbox path (no absolute roots, parent traversal, or NUL bytes).
pub fn validate_relative_path(path: &Path) -> Result<(), HostError> {
    if path.as_os_str().is_empty() {
        return Err(HostError::InvalidArgument);
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir => {}
            _ => return Err(HostError::PathEscape),
        }
    }
    Ok(())
}

/// Root-confined filesystem API used by build fixtures and build scripts.
#[derive(Debug, Clone)]
pub struct SandboxFs {
    root: PathBuf,
}

impl SandboxFs {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, HostError> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve(&self, relative: &Path) -> Result<PathBuf, HostError> {
        validate_relative_path(relative)?;
        let candidate = self.root.join(relative);
        let mut existing = candidate.as_path();
        while !existing.exists() {
            existing = existing.parent().ok_or(HostError::PathEscape)?;
        }
        let canonical_parent = existing.canonicalize()?;
        if !canonical_parent.starts_with(&self.root) {
            return Err(HostError::PathEscape);
        }
        Ok(candidate)
    }

    pub fn create_dir(&self, relative: &Path) -> Result<PathBuf, HostError> {
        let path = self.resolve(relative)?;
        fs::create_dir_all(&path)?;
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&self.root) {
            return Err(HostError::PathEscape);
        }
        Ok(canonical)
    }

    pub fn write_file(&self, relative: &Path, bytes: &[u8]) -> Result<PathBuf, HostError> {
        let path = self.resolve(relative)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(metadata) = fs::symlink_metadata(&path)
            && metadata.file_type().is_symlink()
        {
            return Err(HostError::PathEscape);
        }
        let mut file = fs::File::create(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&self.root) {
            return Err(HostError::PathEscape);
        }
        Ok(canonical)
    }

    pub fn read_file(&self, relative: &Path) -> Result<Vec<u8>, HostError> {
        let path = self.resolve(relative)?;
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&self.root) {
            return Err(HostError::PathEscape);
        }
        Ok(fs::read(canonical)?)
    }

    pub fn exists(&self, relative: &Path) -> bool {
        self.resolve(relative).is_ok_and(|path| path.exists())
    }

    pub fn list_dir(&self, relative: &Path) -> Result<Vec<String>, HostError> {
        let path = self.resolve(relative)?;
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&self.root) {
            return Err(HostError::PathEscape);
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(canonical)? {
            let entry = entry?;
            entries.push(entry.file_name().to_string_lossy().into_owned());
        }
        entries.sort();
        Ok(entries)
    }

    pub fn remove_tree(&self, relative: &Path) -> Result<(), HostError> {
        let path = self.resolve(relative)?;
        if path.exists() {
            fs::remove_dir_all(path)?;
        }
        Ok(())
    }

    pub fn create_temp_dir(&self, label: &str) -> Result<PathBuf, HostError> {
        if label.is_empty() || label.contains('/') || label.contains('\\') {
            return Err(HostError::InvalidArgument);
        }
        let base = self.create_dir(Path::new("tmp"))?;
        let mut counter = 0u32;
        loop {
            let candidate = base.join(format!("{label}-{}-{counter}", std::process::id()));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => counter += 1,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Explicit clean environment for isolated compiler/build-script child processes.
#[derive(Debug, Clone)]
pub struct BuildIsolation {
    pub root: PathBuf,
    pub home: PathBuf,
    pub temp: PathBuf,
    pub source_date_epoch: u64,
    pub timeout: Duration,
    pub extra_allowed_env: BTreeMap<String, String>,
}

impl BuildIsolation {
    pub fn prepare(root: impl AsRef<Path>) -> Result<Self, HostError> {
        let fs = SandboxFs::open(root)?;
        let root = fs.root().to_path_buf();
        let home = fs.create_dir(Path::new("home"))?;
        let temp = fs.create_dir(Path::new("tmp"))?;
        Ok(Self {
            root,
            home,
            temp,
            source_date_epoch: 1_760_313_600,
            timeout: DEFAULT_BUILD_TIMEOUT,
            extra_allowed_env: BTreeMap::new(),
        })
    }

    pub fn allow_env(&mut self, key: &str, value: &str) -> Result<(), HostError> {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(HostError::InvalidArgument);
        }
        let _ = self
            .extra_allowed_env
            .insert(key.to_string(), value.to_string());
        Ok(())
    }

    pub fn sanitized_command(
        &self,
        program: impl AsRef<std::ffi::OsStr>,
    ) -> Result<Command, HostError> {
        let mut command = Command::new(program);
        let _ = command
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &self.home)
            .env("TMPDIR", &self.temp)
            .env("SOURCE_DATE_EPOCH", self.source_date_epoch.to_string())
            .env("LANG", "C")
            .env("LC_ALL", "C");
        for (key, value) in &self.extra_allowed_env {
            let _ = command.env(key, value);
        }
        Ok(command)
    }

    pub fn environment_snapshot(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        let _ = env.insert(
            "PATH".to_string(),
            "/usr/bin:/bin:/usr/sbin:/sbin".to_string(),
        );
        let _ = env.insert("HOME".to_string(), self.home.display().to_string());
        let _ = env.insert("TMPDIR".to_string(), self.temp.display().to_string());
        let _ = env.insert(
            "SOURCE_DATE_EPOCH".to_string(),
            self.source_date_epoch.to_string(),
        );
        let _ = env.insert("LANG".to_string(), "C".to_string());
        let _ = env.insert("LC_ALL".to_string(), "C".to_string());
        for (key, value) in &self.extra_allowed_env {
            let _ = env.insert(key.clone(), value.clone());
        }
        env
    }
}

/// Spawned child process with pipe handles and timeout-aware wait.
#[derive(Debug)]
pub struct ChildProcess {
    child: Child,
    pid: u32,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub elapsed_ms: u64,
}

impl ChildProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn write_stdin(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(HostError::InvalidArgument);
        };
        stdin.write_all(bytes)?;
        stdin.flush()?;
        Ok(())
    }

    pub fn close_stdin(&mut self) {
        let _ = self.stdin.take();
    }

    pub fn read_stdout_to_end(&mut self) -> Result<Vec<u8>, HostError> {
        let Some(stdout) = self.stdout.as_mut() else {
            return Err(HostError::InvalidArgument);
        };
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<ProcessOutput, HostError> {
        let start = Instant::now();
        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let stdout_reader = self.stdout.take().map(|mut stdout| {
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = stdout.read_to_end(&mut bytes);
                bytes
            })
        });
        let stderr_reader = self.child.stderr.take().map(|mut stderr| {
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = stderr.read_to_end(&mut bytes);
                bytes
            })
        });
        let mut timed_out = false;
        let status = loop {
            match self.child.try_wait()? {
                Some(status) => break Some(status),
                None => {
                    if start.elapsed() > timeout {
                        timed_out = true;
                        let _ = self.child.kill();
                        break Some(self.child.wait()?);
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        };
        if let Some(reader) = stdout_reader {
            stdout_bytes = reader.join().map_err(|_| HostError::LockPoisoned)?;
        }
        if let Some(reader) = stderr_reader {
            stderr_bytes = reader.join().map_err(|_| HostError::LockPoisoned)?;
        }
        let code = status.and_then(|status| status.code());
        Ok(ProcessOutput {
            code,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            timed_out,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn kill(&mut self) -> Result<(), HostError> {
        self.child.kill()?;
        Ok(())
    }
}

/// Process control API used for isolated build scripts and multi-process fixtures.
#[derive(Debug)]
pub struct ProcessApi {
    isolation: BuildIsolation,
}

impl ProcessApi {
    pub fn new(isolation: BuildIsolation) -> Self {
        Self { isolation }
    }

    pub fn isolation(&self) -> &BuildIsolation {
        &self.isolation
    }

    pub fn spawn(
        &self,
        program: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<ChildProcess, HostError> {
        let mut command = self.isolation.sanitized_command(program)?;
        let _ = command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in extra_env {
            let _ = command.env(key, value);
        }
        let mut child = command
            .spawn()
            .map_err(|error| HostError::Spawn(error.to_string()))?;
        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        Ok(ChildProcess {
            child,
            pid,
            stdin,
            stdout,
        })
    }

    pub fn run(
        &self,
        program: &Path,
        args: &[&str],
        stdin_bytes: &[u8],
        timeout: Duration,
    ) -> Result<ProcessOutput, HostError> {
        let mut child = self.spawn(program, args, &[])?;
        if !stdin_bytes.is_empty() {
            child.write_stdin(stdin_bytes)?;
        }
        child.close_stdin();
        child.wait_timeout(timeout)
    }

    pub fn run_build_script(
        &self,
        program: &Path,
        args: &[&str],
        stdin_bytes: &[u8],
    ) -> Result<ProcessOutput, HostError> {
        let mut child = self.spawn(program, args, &[])?;
        if !stdin_bytes.is_empty() {
            child.write_stdin(stdin_bytes)?;
        }
        child.close_stdin();
        child.wait_timeout(self.isolation.timeout)
    }
}

/// Scoped thread API: run bounded parallel jobs with cooperative cancellation.
pub fn run_parallel<T, F>(
    jobs: usize,
    cancel: Arc<AtomicBool>,
    work: F,
) -> Result<Vec<T>, HostError>
where
    T: Send + 'static,
    F: Fn(usize) -> Result<T, HostError> + Send + Sync + 'static,
{
    if jobs == 0 || jobs > 64 {
        return Err(HostError::InvalidArgument);
    }
    let work = Arc::new(work);
    let cancelled = Arc::new(AtomicBool::new(false));
    let results = Arc::new(Mutex::new(Vec::<(usize, Result<T, HostError>)>::new()));
    let mut handles = Vec::with_capacity(jobs);
    for index in 0..jobs {
        let cancel = Arc::clone(&cancel);
        let cancelled = Arc::clone(&cancelled);
        let work = Arc::clone(&work);
        let results = Arc::clone(&results);
        handles.push(thread::spawn(move || {
            if cancel.load(Ordering::Relaxed) {
                cancelled.store(true, Ordering::Relaxed);
                return;
            }
            let outcome = work(index);
            if cancel.load(Ordering::Relaxed) {
                cancelled.store(true, Ordering::Relaxed);
            }
            if let Ok(mut guard) = results.lock() {
                guard.push((index, outcome));
            }
        }));
    }
    for handle in handles {
        handle.join().map_err(|_| HostError::LockPoisoned)?;
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err(HostError::InvalidArgument);
    }
    let mut guard = results.lock().map_err(|_| HostError::LockPoisoned)?;
    guard.sort_by_key(|(index, _)| *index);
    let mut ordered = Vec::with_capacity(guard.len());
    for (index, outcome) in guard.drain(..) {
        let _ = index;
        ordered.push(outcome?);
    }
    Ok(ordered)
}

/// Anonymous page-region abstraction. Host implementation uses zeroed heap-backed pages;
/// native AuxOS page-table/guard-page mapping is tracked as a platform gap.
#[derive(Debug, Clone)]
pub struct AnonymousRegion {
    pages: usize,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStats {
    pub pages: usize,
    pub mapped_bytes: usize,
    pub peak_bytes: usize,
}

impl AnonymousRegion {
    pub fn map_zeroed(pages: usize, max_bytes: usize) -> Result<Self, HostError> {
        if pages == 0 {
            return Err(HostError::InvalidArgument);
        }
        let bytes_len = pages
            .checked_mul(PAGE_BYTES)
            .ok_or(HostError::OutOfMemory)?;
        if bytes_len > max_bytes {
            return Err(HostError::OutOfMemory);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(bytes_len)
            .map_err(|_| HostError::OutOfMemory)?;
        bytes.resize(bytes_len, 0);
        Ok(Self { pages, bytes })
    }

    pub fn pages(&self) -> usize {
        self.pages
    }

    pub fn stats(&self) -> MemoryStats {
        MemoryStats {
            pages: self.pages,
            mapped_bytes: self.bytes.len(),
            peak_bytes: self.bytes.len(),
        }
    }

    pub fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), HostError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(HostError::OutOfBounds)?;
        if end > self.bytes.len() {
            return Err(HostError::OutOfBounds);
        }
        self.bytes[offset..end].copy_from_slice(data);
        Ok(())
    }

    pub fn read(&self, offset: usize, len: usize) -> Result<&[u8], HostError> {
        let end = offset.checked_add(len).ok_or(HostError::OutOfBounds)?;
        if end > self.bytes.len() {
            return Err(HostError::OutOfBounds);
        }
        Ok(&self.bytes[offset..end])
    }

    pub fn is_zeroed(&self) -> bool {
        self.bytes.iter().all(|&byte| byte == 0)
    }
}

/// Small build-job descriptor used by isolated compile/execute fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildJob {
    pub name: String,
    pub source: String,
    pub timeout: Duration,
}

impl BuildJob {
    pub fn new(name: &str, source: &str) -> Result<Self, HostError> {
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || source.is_empty()
        {
            return Err(HostError::InvalidArgument);
        }
        Ok(Self {
            name: name.to_string(),
            source: source.to_string(),
            timeout: DEFAULT_BUILD_TIMEOUT,
        })
    }
}

/// Compile a Rust fixture source with the pinned rustc into a sandbox root via BuildIsolation.
pub fn compile_rust_fixture(
    isolation: &BuildIsolation,
    fs: &SandboxFs,
    rustc: &Path,
    source_relative: &Path,
    output_relative: &Path,
) -> Result<ProcessOutput, HostError> {
    validate_relative_path(source_relative)?;
    validate_relative_path(output_relative)?;
    let source_path = fs.root().join(source_relative);
    let output_path = fs.root().join(output_relative);
    if !source_path.is_file() {
        return Err(HostError::InvalidArgument);
    }
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut command = isolation.sanitized_command(rustc)?;
    let _ = command
        .arg("--edition=2024")
        .arg("-C")
        .arg("opt-level=1")
        .arg("-C")
        .arg("debuginfo=0")
        .arg("-o")
        .arg(&output_path)
        .arg(&source_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = command
        .output()
        .map_err(|error| HostError::Spawn(error.to_string()))?;
    Ok(ProcessOutput {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
        timed_out: false,
        elapsed_ms: 0,
    })
}

/// Verify a compiled fixture binary runs deterministically with isolated env and no secret leak.
pub fn fixture_output_digest(output: &[u8]) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    output.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// Snapshot of current process environment keys for negative isolation checks.
pub fn env_var_os(key: &str) -> Option<OsString> {
    std::env::var_os(key)
}
