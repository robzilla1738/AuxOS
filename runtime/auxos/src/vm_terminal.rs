//! Bounded terminal state and command engine for the AuxOS VM preview.
//!
//! The engine is `no_std` + `alloc`, contains no unsafe code, and never panics on user input:
//! input is truncated to [`MAX_INPUT`] bytes on a UTF-8 boundary, missing arguments yield usage
//! strings, and scrollback keeps at most [`MAX_LINES`] lines of at most [`MAX_LINE`] bytes.
//!
//! Filesystem access is injected through [`TerminalFs`] so the preview can swap the backing
//! store without changing command semantics.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum accepted command length in bytes.
pub(crate) const MAX_INPUT: usize = 256;
/// Maximum scrollback lines retained.
pub(crate) const MAX_LINES: usize = 20;
/// Maximum bytes stored per output line.
pub(crate) const MAX_LINE: usize = 256;
/// Ticks per second assumed for `uptime`/`date` (caller supplies millisecond ticks).
pub(crate) const TICKS_PER_SECOND: u64 = 1_000;

/// Filesystem operations available to terminal commands.
pub(crate) trait TerminalFs {
    fn list(&mut self) -> Vec<String>;
    fn read(&mut self, name: &str) -> Result<String, &'static str>;
    fn write(&mut self, name: &str, content: &str) -> Result<(), &'static str>;
    fn snapshot_save(&mut self, _name: &str, _ticks: u64) -> Result<String, String> {
        Err(String::from("snapshots unavailable"))
    }
    fn snapshot_list(&mut self) -> Result<String, String> {
        Err(String::from("snapshots unavailable"))
    }
    fn snapshot_restore(&mut self, _name: &str, _ticks: u64) -> Result<String, String> {
        Err(String::from("snapshots unavailable"))
    }
    fn snapshot_delete(&mut self, _name: &str, _ticks: u64) -> Result<String, String> {
        Err(String::from("snapshots unavailable"))
    }
    fn apps(&mut self) -> Option<String> {
        None
    }
}

/// Terminal state: bounded scrollback plus command execution.
pub(crate) struct Terminal {
    lines: Vec<String>,
}

impl Terminal {
    /// Create a terminal with a short welcome banner.
    pub(crate) fn new() -> Self {
        let mut terminal = Self { lines: Vec::new() };
        terminal.push_line("AuxOS terminal ready. Type help for commands.");
        terminal
    }

    /// Bounded scrollback (oldest to newest).
    pub(crate) fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Clear the scrollback.
    pub(crate) fn clear(&mut self) {
        self.lines.clear();
    }

    /// Execute one command line, record it in scrollback, and return its output text.
    pub(crate) fn command(
        &mut self,
        input: &str,
        fs: &mut dyn TerminalFs,
        now_ticks: u64,
    ) -> String {
        let input = truncate(&input.trim(), MAX_INPUT);
        if input.is_empty() {
            return String::new();
        }
        self.push_line(&format!("> {input}"));

        let mut words = input.split_whitespace();
        let Some(name) = words.next() else {
            return String::new();
        };
        let rest: Vec<&str> = words.collect();
        let output = match name {
            "help" => {
                "commands: help ls cat write echo about tasks date uptime clear snap apps".into()
            }
            "ls" => match fs.list() {
                names if names.is_empty() => "(empty)".into(),
                names => names.join("  "),
            },
            "cat" => match rest.first() {
                Some(file) if rest.len() == 1 => match fs.read(file) {
                    Ok(content) => content,
                    Err(err) => format!("cat: {err}"),
                },
                _ => "usage: cat <name>".into(),
            },
            "write" => match rest.first() {
                Some(file) => {
                    let content = rest[1..].join(" ");
                    match fs.write(file, &content) {
                        Ok(()) => format!("wrote {} bytes to {file}", content.len()),
                        Err(err) => format!("write: {err}"),
                    }
                }
                None => "usage: write <name> <text...>".into(),
            },
            "echo" => self.echo(&rest, fs),
            "snap" => self.snap(&rest, fs, now_ticks),
            "apps" => self.apps(fs),
            "about" => "AuxOS VM preview: capability-based microkernel userspace terminal.".into(),
            "tasks" => concat!(
                "BASE: kernel, loader, isolation TCB in progress\n",
                "Preview: desktop, editor, terminal available\n",
                "Pending: independent verification on clean revision"
            )
            .into(),
            "date" => format!("clock: {}", clock_hms(now_ticks)),
            "uptime" => format!(
                "up {} (tick {now_ticks})",
                duration_text(now_ticks / TICKS_PER_SECOND)
            ),
            "clear" => {
                self.clear();
                String::new()
            }
            other => format!("unknown command: {other} (try help)"),
        };

        for line in output.lines() {
            self.push_line(line);
        }
        output
    }

    fn snap(&mut self, rest: &[&str], fs: &mut dyn TerminalFs, now_ticks: u64) -> String {
        match rest.first().copied() {
            Some("save") => match rest.get(1).copied() {
                Some(name) if rest.len() == 2 => match fs.snapshot_save(name, now_ticks) {
                    Ok(output) => output,
                    Err(err) => format!("snap: {err}"),
                },
                _ => "usage: snap save <name>".into(),
            },
            Some("list") if rest.len() == 1 => match fs.snapshot_list() {
                Ok(output) => output,
                Err(err) => format!("snap: {err}"),
            },
            Some("restore") => match rest.get(1).copied() {
                Some(name) if rest.len() == 2 => match fs.snapshot_restore(name, now_ticks) {
                    Ok(output) => output,
                    Err(err) => format!("snap: {err}"),
                },
                _ => "usage: snap restore <name>".into(),
            },
            Some("delete") => match rest.get(1).copied() {
                Some(name) if rest.len() == 2 => match fs.snapshot_delete(name, now_ticks) {
                    Ok(output) => output,
                    Err(err) => format!("snap: {err}"),
                },
                _ => "usage: snap delete <name>".into(),
            },
            _ => "usage: snap save <name> | snap list | snap restore <name> | snap delete <name>"
                .into(),
        }
    }

    fn apps(&mut self, fs: &mut dyn TerminalFs) -> String {
        match fs.apps() {
            Some(output) => output,
            None => "apps unavailable".into(),
        }
    }

    fn echo(&mut self, rest: &[&str], fs: &mut dyn TerminalFs) -> String {
        let Some(pos) = rest.iter().position(|word| *word == ">") else {
            return "usage: echo <text...> > <name>".into();
        };
        let (content_words, tail) = rest.split_at(pos);
        let Some(file) = tail.get(1) else {
            return "usage: echo <text...> > <name>".into();
        };
        if tail.len() != 2 {
            return "usage: echo <text...> > <name>".into();
        }
        let content = content_words.join(" ");
        match fs.write(file, &content) {
            Ok(()) => String::new(),
            Err(err) => format!("echo: {err}"),
        }
    }

    fn push_line(&mut self, line: &str) {
        let line = truncate(line, MAX_LINE);
        if self.lines.len() == MAX_LINES {
            self.lines.remove(0);
        }
        self.lines.push(String::from(line));
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

/// Truncate `text` to at most `max` bytes without splitting a UTF-8 code point.
fn truncate(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Format whole seconds as `HH:MM:SS` (modulo one day).
fn clock_hms(ticks: u64) -> String {
    let total = ticks / TICKS_PER_SECOND;
    let secs = total % 60;
    let mins = (total / 60) % 60;
    let hours = (total / 3_600) % 24;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

/// Format a duration in seconds compactly.
fn duration_text(total_secs: u64) -> String {
    let hours = total_secs / 3_600;
    let mins = (total_secs / 60) % 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {mins}m {secs}s")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}
