//! AuxOS VM desktop preview: a clean, minimal, unprivileged workspace painted with
//! Rune's CPU renderer and presented to the UEFI GOP framebuffer.
//!
//! This is a VM developer preview, not a physical SURFACE implementation. Notes,
//! settings and drafts persist to the AuxFS region of the attached VM raw disk when
//! available, with an in-memory fallback for CD-only boots.

#![no_std]
#![no_main]

extern crate alloc;
extern crate std;

mod auxfs;
#[allow(dead_code)]
mod vm_app_manifest;
mod vm_assistant;
#[allow(dead_code)]
mod vm_audit;
#[allow(dead_code)]
mod vm_crypto;
mod vm_editor;
mod vm_effects;
#[allow(dead_code)]
mod vm_launcher;
#[allow(dead_code)]
mod vm_session;
#[allow(dead_code)]
mod vm_snapshot;
mod vm_snapshot_store;
mod vm_supervisor;
mod vm_terminal;
mod vm_theme;
#[allow(dead_code)]
mod vm_vault;
mod vm_vault_fs;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;

use auxfs::{AuxFs, FileInfo};
use rune_core::tok::TextStyle;
use rune_cpu_boot::{attach_text, CpuPainter, Scene, Target};
use rune_image::pixels::ImageAtlas;
use rune_paint::{Instance, KIND_GLYPH, KIND_RECT, NO_CLIP};
use rune_text::{FontConfig, FontSmoothing, GlyphQuad, TextSystem};
use std::float_ext::FloatExt;
use vm_assistant::WorkspaceAssistant;
use vm_audit::{AuditLog, AuditResult};
use vm_crypto::{sha256, zeroize, CryptoError, Key32};
use vm_editor::EditorBuffer;
use vm_effects::{digest_label, hex_encode, EffectKind, EffectQueue, EffectState};
use vm_launcher::{LaunchEntry, LaunchKind, Launcher, LauncherStorage};
use vm_session::{
    validate_new_passphrase, AuthOutcome, PassphraseError, Session, SessionError,
    MAX_PASSPHRASE_LEN,
};
use vm_snapshot_store::{SnapshotFile, SnapshotInfo, SnapshotStorage};
use vm_supervisor::{ServiceManifest, ServiceState, Supervisor};
use vm_terminal::{Terminal, TerminalFs};
use vm_vault::{AuthRecord, VaultError, DEFAULT_ITERATIONS};
use vm_vault_fs::{VaultFs, AUTH_FILE};

const WIDTH: u32 = 640;
const HEIGHT: u32 = 400;
const MENU_H: f32 = 24.0;
const DOCK_Y: f32 = 328.0;
const DOCK_H: f32 = 40.0;
const PROTECTED_Y: f32 = 372.0;
const WINDOW_TITLE_H: f32 = 26.0;
const WINDOW_W: f32 = 496.0;
const WINDOW_H: f32 = 276.0;
const MAX_WINDOWS: usize = 4;
const SYSTEM_TABS: [&str; 5] = ["Tasks", "Grants", "Effects", "Audit", "Snapshots"];
const SYSTEM_TAB_IDS: [&str; 5] = ["tasks", "grants", "effects", "audit", "snapshots"];
const SYSTEM_TAB_H: f32 = 24.0;
const EFFECT_CARD: [f32; 4] = [96.0, 56.0, 448.0, 244.0];
const AUDIT_FILE: &str = "audit.log";
const SNAPSHOT_EXCLUDES: &[&str] = &[AUDIT_FILE];
const APPS_BUTTON_RECT: [f32; 4] = [440.0, 2.0, 38.0, 20.0];
const NET_CHIP_RECT: [f32; 4] = [486.0, 3.0, 58.0, 18.0];
const APPS_PANEL: [f32; 4] = [96.0, 44.0, 448.0, 276.0];
const APP_ROW_H: f32 = 18.0;
const APP_MAX_ROWS: usize = 10;
const KEY_F1: u32 = 0x201;
const KEY_UP: u32 = 0x101;
const KEY_DOWN: u32 = 0x102;
const KEY_LEFT: u32 = 0x103;
const KEY_RIGHT: u32 = 0x104;
const KEY_BACKSPACE: u32 = 0x08;
const KEY_TAB: u32 = 0x09;
const KEY_ENTER: u32 = 0x0D;
const KEY_ESCAPE: u32 = 0x1B;
const LOCK_CARD: [f32; 4] = [172.0, 64.0, 296.0, 264.0];
const LOCK_INPUT_MAX: usize = MAX_PASSPHRASE_LEN;
// `Session::new` always starts in FirstRunSetup. Existing-auth boots need the
// Login state so `submit_password` can count failures and enforce lockouts;
// this throwaway transition bridges to Login without touching persisted auth.
const SESSION_LOGIN_BRIDGE: &str = "auxos-session-login-bridge";

#[global_allocator]
static GLOBAL_ALLOC: std::alloc::System = std::alloc::System;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::process::abort()
}

// SAFETY: The kernel's `enter_user` transfers control to `_start` with a 16-byte-aligned
// user stack and Ring-3 CS/DS selectors. Align RSP to the SysV AMD64 call boundary, then
// call the Rust entry point; `auxos_vm_main` does not return while the preview is active.
core::arch::global_asm!(
    r#"
.pushsection .text.boot, "ax"
.global _start
_start:
    and rsp, -16
    call auxos_vm_main
    ud2
.popsection
"#
);

fn emit_line(line: &str) {
    let _ = std::auxos_sys::log(line.as_bytes());
}

macro_rules! vm_emit {
    ($($arg:tt)*) => {{
        let line = alloc::format!($($arg)*);
        emit_line(&line);
    }};
}

fn fail(reason: &str) -> ! {
    vm_emit!("AUXOS_VM_DESKTOP_FAIL reason={reason}");
    std::process::exit(1)
}

// ---------------------------------------------------------------------------
// Palette: flat solid colors only, no gradients, calm paper/graphite themes.
// ---------------------------------------------------------------------------

type Palette = vm_theme::Theme;

// ---------------------------------------------------------------------------
// App model and persistent desktop state.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum App {
    Home,
    Notes,
    Files,
    Terminal,
    Draft,
    Settings,
    System,
    Grant,
}

const APPS: [App; 8] = [
    App::Home,
    App::Notes,
    App::Files,
    App::Terminal,
    App::Draft,
    App::Settings,
    App::System,
    App::Grant,
];
const DESKTOP_APPS: [App; 6] = [
    App::Notes,
    App::Files,
    App::Terminal,
    App::Draft,
    App::Settings,
    App::Grant,
];

impl App {
    fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Notes => "Notes",
            Self::Files => "Files",
            Self::Terminal => "Terminal",
            Self::Draft => "Draft",
            Self::Settings => "Settings",
            Self::System => "System",
            Self::Grant => "Grant",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Self::Home => "Local workspace overview",
            Self::Notes => "Write notes stored on the VM disk",
            Self::Files => "Browse the AuxFS preview workspace",
            Self::Terminal => "Offline shell over the workspace filesystem",
            Self::Draft => "Deterministic local draft from your notes",
            Self::Settings => "Appearance and preview information",
            Self::System => "Session details and action audit trail",
            Self::Grant => "Revocable document grant demonstration",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Home => 0,
            Self::Notes => 1,
            Self::Files => 2,
            Self::Terminal => 3,
            Self::Draft => 4,
            Self::Settings => 5,
            Self::System => 6,
            Self::Grant => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockMode {
    Setup,
    Unlock,
}

impl LockMode {
    fn label(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Unlock => "unlock",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockField {
    Pass,
    Confirm,
}

impl LockField {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Confirm => "confirm",
        }
    }
}

/// Masked lock-screen input stored as raw ASCII bytes.
///
/// Every removal path (`pop`, `clear`, `Drop`) volatile-zeroes the backing
/// bytes through [`vm_crypto::zeroize`]; passphrases are never cloned and only
/// borrowed as transient `&str` views for validation and crypto calls.
struct LockInput {
    bytes: Vec<u8>,
}

impl LockInput {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn as_str(&self) -> &str {
        match core::str::from_utf8(&self.bytes) {
            Ok(text) => text,
            Err(_) => "",
        }
    }

    fn push_ascii(&mut self, byte: u8) -> Option<usize> {
        if self.bytes.len() >= LOCK_INPUT_MAX || !(0x20..=0x7E).contains(&byte) {
            return None;
        }
        self.bytes.push(byte);
        Some(self.bytes.len())
    }

    fn pop(&mut self) -> Option<usize> {
        let last = self.bytes.last_mut()?;
        zeroize(core::slice::from_mut(last));
        self.bytes.pop()?;
        Some(self.bytes.len())
    }

    fn clear(&mut self) {
        zeroize(&mut self.bytes);
        self.bytes.clear();
    }
}

impl Drop for LockInput {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Debug, Clone, Copy)]
struct GrantState {
    granted: bool,
    reads_ok: u64,
    reads_denied: u64,
    counter: u64,
    focus: u8,
    last: &'static str,
}

impl GrantState {
    const fn new() -> Self {
        Self {
            granted: true,
            reads_ok: 0,
            reads_denied: 0,
            counter: 0,
            focus: 0,
            last: "Ready",
        }
    }

    fn activate(&mut self) {
        if self.focus == 0 {
            if self.granted {
                self.reads_ok = self.reads_ok.saturating_add(1);
                self.last = "Document read: allowed";
            } else {
                self.reads_denied = self.reads_denied.saturating_add(1);
                self.last = "Access denied: grant revoked";
            }
        } else {
            self.counter = self.counter.saturating_add(1);
            self.last = "Counter incremented";
        }
    }

    fn toggle_grant(&mut self) {
        self.granted = !self.granted;
        self.last = if self.granted {
            "Grant restored"
        } else {
            "Grant revoked"
        };
    }
}

#[derive(Debug, Clone, Copy)]
struct Window {
    app: App,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    maximized: bool,
}

impl Window {
    fn new(app: App, cascade: usize) -> Self {
        let slot = (cascade % MAX_WINDOWS) as f32;
        Self {
            app,
            x: 104.0 + slot * 8.0,
            y: 32.0 + slot * 3.0,
            w: WINDOW_W,
            h: WINDOW_H,
            maximized: false,
        }
    }

    fn content_rect(&self) -> [f32; 4] {
        [
            self.x + 1.0,
            self.y + WINDOW_TITLE_H,
            self.w - 2.0,
            self.h - WINDOW_TITLE_H - 1.0,
        ]
    }

    fn body_rect(&self) -> [f32; 4] {
        let c = self.content_rect();
        [c[0] + 12.0, c[1] + 10.0, c[2] - 24.0, c[3] - 20.0]
    }
}

#[derive(Clone)]
struct DraftProposal {
    effect_id: u32,
    content: String,
}

#[derive(Clone)]
struct SnapshotProposal {
    effect_id: u32,
    name: String,
    bytes: usize,
    chunks: u32,
}

struct Desktop {
    fs: Option<VaultFs>,
    raw_fs: Option<AuxFs>,
    raw_mem: Vec<(String, Vec<u8>)>,
    fallback_reason: Option<&'static str>,
    session: Session,
    locked: bool,
    lock_mode: LockMode,
    lock_field: LockField,
    auth_record: Option<AuthRecord>,
    auth_corrupt: bool,
    pass_input: LockInput,
    confirm_input: LockInput,
    lock_error: Option<&'static str>,
    login_attempts: u32,
    unlock_ready: bool,
    palette_dark: bool,
    app: App,
    windows: Vec<Window>,
    minimized: Vec<App>,
    drag: Option<(f32, f32)>,
    drag_moved: bool,
    app_focus: usize,
    mouse_x: i32,
    mouse_y: i32,
    mouse_left: bool,
    mouse_seen: bool,
    mouse_active_ms: u64,
    now_ms: u64,
    last_render_ms: u64,
    files: Vec<FileInfo>,
    file_index: usize,
    notes: Vec<String>,
    note_index: usize,
    editor: EditorBuffer,
    editor_note: String,
    editor_dirty: bool,
    editor_corrupt: bool,
    last_edit_ms: u64,
    saved_ms: u64,
    terminal: Terminal,
    terminal_input: String,
    assistant: WorkspaceAssistant,
    effects: EffectQueue,
    next_effect_id: u32,
    draft_proposal: Option<DraftProposal>,
    snapshot_proposal: Option<SnapshotProposal>,
    effect_focus: u8,
    system_tab: usize,
    snapshots: Vec<SnapshotInfo>,
    snapshot_index: usize,
    audit: AuditLog,
    audit_dirty: bool,
    apps_open: bool,
    apps_index: usize,
    launch_status: String,
    settings_row: usize,
    grant: GrantState,
    status: String,
}

fn write_vault_file(fs: &mut Option<VaultFs>, name: &str, data: &[u8]) -> Result<(), &'static str> {
    if name.is_empty()
        || name.len() > 31
        || !name
            .bytes()
            .all(|byte| (0x20..=0x7E).contains(&byte) && byte != b'/')
    {
        return Err("invalid_name");
    }
    if data.len() > 16 * 1024 {
        return Err("file_too_large");
    }
    let fs = fs.as_mut().ok_or("workspace_locked")?;
    fs.write_file(name, data)
}

/// Kernel-backed entropy callback for auth record creation.
///
/// All key, salt, and nonce material comes from the kernel RNG
/// (`SYS_RANDOM`); failures are surfaced as `no_entropy` rather than falling
/// back to a timer-derived source.
fn fill_kernel_entropy(out: &mut [u8]) -> Result<(), CryptoError> {
    std::auxos_sys::random_bytes(out).map_err(|_| CryptoError::InsufficientEntropy)
}

impl SnapshotStorage for VaultFs {
    fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.read_file(name).ok()
    }

    fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        self.write_file(name, data)
    }

    fn delete(&mut self, name: &str) -> Result<(), &'static str> {
        self.delete_file(name)
    }

    fn list(&self) -> Vec<String> {
        self.list_files()
            .into_iter()
            .map(|info| info.name)
            .collect()
    }
}

impl LauncherStorage for VaultFs {
    fn list_names(&self) -> Vec<String> {
        self.list_files()
            .into_iter()
            .map(|info| info.name)
            .collect()
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.read_file(name).ok()
    }

    fn write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        self.write_file(name, data)
    }

    fn delete(&mut self, name: &str) -> Result<(), &'static str> {
        self.delete_file(name)
    }
}

fn sanitize_audit_detail(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        let mapped = if ch == '|' {
            ' '
        } else if (' '..='~').contains(&ch) {
            ch
        } else {
            '?'
        };
        if out.len().saturating_add(mapped.len_utf8()) > 96 {
            break;
        }
        out.push(mapped);
    }
    out
}

fn is_snapshot_protected(name: &str) -> bool {
    name == AUTH_FILE
        || name == "settings.cfg"
        || name == AUDIT_FILE
        || name.starts_with("snap_")
        || name.ends_with(".elf")
}

fn restore_snapshot_files(fs: &mut VaultFs, name: &str) -> Result<usize, &'static str> {
    let (files, _ticks) = vm_snapshot_store::restore(&*fs, name).map_err(|e| e.as_str())?;
    for file in &files {
        if is_snapshot_protected(&file.name) {
            return Err("snapshot contains protected file");
        }
    }
    for file in &files {
        fs.write_file(&file.name, &file.data)?;
    }
    let snapshot_names: Vec<String> = files.iter().map(|file| file.name.clone()).collect();
    let mut stale: Vec<String> = Vec::new();
    for info in fs.list_files() {
        if !snapshot_names.iter().any(|kept| kept == &info.name)
            && !is_snapshot_protected(&info.name)
        {
            stale.push(info.name);
        }
    }
    for stale_name in stale {
        fs.delete_file(&stale_name)?;
    }
    Ok(files.len())
}

fn error_reason_code(error: vm_snapshot_store::StoreError) -> &'static str {
    match error {
        vm_snapshot_store::StoreError::InvalidName => "invalid_name",
        vm_snapshot_store::StoreError::EncodeRejected => "encode_rejected",
        vm_snapshot_store::StoreError::TooLarge => "too_large",
        vm_snapshot_store::StoreError::GenerationExhausted => "generation_exhausted",
        vm_snapshot_store::StoreError::Storage(_) => "storage",
        vm_snapshot_store::StoreError::NotFound => "not_found",
        vm_snapshot_store::StoreError::MissingIndex => "missing_index",
        vm_snapshot_store::StoreError::CorruptIndex => "corrupt_index",
        vm_snapshot_store::StoreError::MissingChunk(_) => "missing_chunk",
        vm_snapshot_store::StoreError::ChunkLengthMismatch(_) => "chunk_length_mismatch",
        vm_snapshot_store::StoreError::ChecksumMismatch => "checksum_mismatch",
        vm_snapshot_store::StoreError::TickMismatch => "tick_mismatch",
        vm_snapshot_store::StoreError::MetadataMismatch => "metadata_mismatch",
        vm_snapshot_store::StoreError::Decode(_) => "decode_failed",
    }
}

fn app_from_launcher_name(name: &str) -> Option<App> {
    match name {
        "home" => Some(App::Home),
        "notes" => Some(App::Notes),
        "files" => Some(App::Files),
        "terminal" => Some(App::Terminal),
        "draft" => Some(App::Draft),
        "settings" => Some(App::Settings),
        "system" => Some(App::System),
        "grant" => Some(App::Grant),
        _ => None,
    }
}

fn apps_scroll_start(selected: usize, total: usize) -> usize {
    if total <= APP_MAX_ROWS || selected < APP_MAX_ROWS {
        0
    } else {
        selected + 1 - APP_MAX_ROWS
    }
}

fn apps_row_rect(panel: [f32; 4], row: usize) -> [f32; 4] {
    [
        panel[0] + 8.0,
        panel[1] + 38.0 + row as f32 * APP_ROW_H,
        panel[2] - 16.0,
        APP_ROW_H - 1.0,
    ]
}

/// First ASCII verb token of a terminal command line, bounded to 1..=16 bytes.
fn terminal_op(input: &str) -> String {
    let mut op = String::new();
    for byte in input.split_whitespace().next().unwrap_or("").bytes() {
        if (0x21..=0x7E).contains(&byte) {
            op.push(byte as char);
        }
        if op.len() >= 16 {
            break;
        }
    }
    if op.is_empty() {
        op.push_str("none");
    }
    op
}

impl Desktop {
    fn new() -> Self {
        let now = std::auxos_sys::clock_ticks();
        let mut desktop = Self {
            fs: None,
            raw_fs: None,
            raw_mem: Vec::new(),
            fallback_reason: None,
            session: Session::new(now),
            locked: true,
            lock_mode: LockMode::Setup,
            lock_field: LockField::Pass,
            auth_record: None,
            auth_corrupt: false,
            pass_input: LockInput::new(),
            confirm_input: LockInput::new(),
            lock_error: None,
            login_attempts: 0,
            unlock_ready: false,
            palette_dark: false,
            app: App::Home,
            windows: Vec::new(),
            minimized: Vec::new(),
            drag: None,
            drag_moved: false,
            app_focus: 0,
            mouse_x: 604,
            mouse_y: 336,
            mouse_left: false,
            mouse_seen: false,
            mouse_active_ms: 0,
            now_ms: now,
            last_render_ms: now,
            files: Vec::new(),
            file_index: 0,
            notes: Vec::new(),
            note_index: 0,
            editor: EditorBuffer::new(),
            editor_note: String::new(),
            editor_dirty: false,
            editor_corrupt: false,
            last_edit_ms: 0,
            saved_ms: 0,
            terminal: Terminal::new(),
            terminal_input: String::new(),
            assistant: WorkspaceAssistant::new(),
            effects: EffectQueue::new(),
            next_effect_id: 1,
            draft_proposal: None,
            snapshot_proposal: None,
            effect_focus: 0,
            system_tab: 0,
            snapshots: Vec::new(),
            snapshot_index: 0,
            audit: AuditLog::new(),
            audit_dirty: false,
            apps_open: false,
            apps_index: 0,
            launch_status: String::new(),
            settings_row: 0,
            grant: GrantState::new(),
            status: String::new(),
        };
        match AuxFs::open() {
            Ok(fs) => desktop.raw_fs = Some(fs),
            Err(reason) => desktop.fallback_reason = Some(reason),
        }
        match desktop.raw_read_result(AUTH_FILE) {
            Err("not_found") => desktop.lock_mode = LockMode::Setup,
            other => {
                desktop.lock_mode = LockMode::Unlock;
                match other {
                    Ok(bytes) => match AuthRecord::decode(&bytes) {
                        Ok(record) => desktop.auth_record = Some(record),
                        Err(_) => {
                            desktop.auth_corrupt = true;
                            desktop.lock_error = Some("auth_corrupt");
                        }
                    },
                    // An I/O or metadata error is not proof of first run: fail closed
                    // into the unlock/corrupt state so setup cannot overwrite auth.
                    Err(_) => {
                        desktop.auth_corrupt = true;
                        desktop.lock_error = Some("auth_corrupt");
                    }
                }
                let _ = desktop
                    .session
                    .complete_setup(SESSION_LOGIN_BRIDGE, SESSION_LOGIN_BRIDGE);
                let _ = desktop.session.logout();
            }
        }
        desktop
    }

    fn raw_read_result(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        if let Some(fs) = &self.raw_fs {
            return fs.read_file(name);
        }
        self.raw_mem
            .iter()
            .find(|(file_name, _)| file_name == name)
            .map(|(_, data)| data.clone())
            .ok_or("not_found")
    }

    fn raw_write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        if name.is_empty() || name.len() > 31 || !name.is_ascii() {
            return Err("invalid_name");
        }
        if let Some(fs) = &mut self.raw_fs {
            return fs.write_file(name, data);
        }
        if let Some((_, existing)) = self.raw_mem.iter_mut().find(|(n, _)| n == name) {
            *existing = data.to_vec();
            return Ok(());
        }
        if self.raw_mem.len() >= 64 {
            return Err("too_many_files");
        }
        self.raw_mem.push((name.to_string(), data.to_vec()));
        Ok(())
    }

    fn take_vault(&mut self, key: Key32) -> VaultFs {
        if let Some(fs) = self.raw_fs.take() {
            VaultFs::open(fs, key)
        } else {
            let files = core::mem::take(&mut self.raw_mem);
            VaultFs::open_memory(files, key)
        }
    }

    fn is_persistent(&self) -> bool {
        self.fs.as_ref().is_some_and(|fs| fs.is_persistent())
    }

    fn storage_label(&self) -> &'static str {
        self.fs.as_ref().map_or("memory", |fs| fs.storage_label())
    }

    fn init_workspace(&mut self, now: u64) {
        self.now_ms = now;
        self.palette_dark = false;
        self.editor_corrupt = false;
        self.audit = AuditLog::new();
        self.audit_dirty = false;
        let (audit_status, discarded) = match self.fs_read_result(AUDIT_FILE) {
            Ok(bytes) => {
                let discarded = self.audit.restore_log_recover(&bytes);
                ("loaded", discarded)
            }
            Err("not_found") => ("loaded", 0),
            Err(_) => {
                self.audit.clear();
                ("corrupt", 0)
            }
        };
        let audit_corrupt = audit_status == "corrupt";
        vm_emit!(
            "AUXOS_VM_AUDIT status={} entries={} discarded={}",
            audit_status,
            self.audit.len(),
            discarded
        );
        if let Some(settings) = self.fs_read_string("settings.cfg") {
            if settings.trim() == "theme=dark" {
                self.palette_dark = true;
            }
        }
        self.ensure_default_files();
        self.refresh_files();
        self.refresh_snapshots();
        let names = self.note_names();
        self.notes = names;
        let first = if self.notes.iter().any(|name| name == "welcome.md") {
            "welcome.md".to_string()
        } else if let Some(name) = self.notes.first() {
            name.clone()
        } else {
            "welcome.md".to_string()
        };
        self.load_note(&first);
        let persistent = self.is_persistent();
        self.record_action(
            "session_open",
            if persistent {
                "persistent AuxFS workspace"
            } else {
                "in-memory workspace fallback"
            },
            now,
        );
        vm_emit!(
            "AUXOS_VM_WORKSPACE storage={} notes={}",
            self.storage_label(),
            self.notes.len()
        );
        self.status = if audit_corrupt {
            "Audit log corrupt; fresh log started".to_string()
        } else {
            match self.fallback_reason {
                Some(reason) => format!("In-memory workspace ({reason})"),
                None => "Persistent workspace".to_string(),
            }
        };
    }

    fn record_action(&mut self, action: &'static str, detail: &str, now: u64) {
        self.assistant.record(action, detail, now);
        let result = if action.ends_with("rejected") {
            AuditResult::Denied
        } else if action.ends_with("failed") {
            AuditResult::Error
        } else {
            AuditResult::Ok
        };
        let sanitized = sanitize_audit_detail(detail);
        if self.audit.record(now, action, &sanitized, result).is_ok() {
            self.audit_dirty = true;
            self.persist_audit();
        }
    }

    fn persist_audit(&mut self) {
        if !self.audit_dirty {
            return;
        }
        let encoded = self.audit.encode_log();
        if let Some(fs) = self.fs.as_mut() {
            if fs.write_file(AUDIT_FILE, &encoded).is_ok() {
                self.audit_dirty = false;
            }
        }
    }

    fn palette(&self) -> Palette {
        if self.palette_dark {
            vm_theme::Theme::dark()
        } else {
            vm_theme::Theme::light()
        }
    }

    fn ensure_default_files(&mut self) {
        let welcome = "Welcome to AuxOS\n\nThis is an unprivileged Ring-3 desktop running on the real kernel.\nEdit this note, press Tab to switch notes, and your work is saved to\nthe VM disk when the raw disk image is attached.\n\nUse Terminal for commands, Draft to collect notes into draft.md,\nand Grant to see a live revocable authority demo.";
        let ideas = "Ideas\n\n- Keep the desktop calm and minimal.\n- Write notes that survive a reboot.\n- Collect selected notes into a draft with Draft.\n- Inspect actions in System.";
        // Presence is decided by listing, not by a successful decrypt: a
        // listed but tampered/corrupt envelope must never be overwritten with
        // a fresh default file.
        let existing: Vec<String> = self.fs_list().into_iter().map(|info| info.name).collect();
        if !existing.iter().any(|name| name == "welcome.md") {
            let _ = self.fs_write("welcome.md", welcome.as_bytes());
        }
        if !existing.iter().any(|name| name == "ideas.md") {
            let _ = self.fs_write("ideas.md", ideas.as_bytes());
        }
        self.refresh_files();
    }

    fn fs_list(&self) -> Vec<FileInfo> {
        self.fs
            .as_ref()
            .map(|fs| fs.list_files())
            .unwrap_or_default()
    }

    /// Read a workspace file, preserving the distinct `not_found` versus
    /// `corrupt_file`/`decrypt_failed` errors for callers that must not treat
    /// a corrupt envelope as an empty or missing file.
    fn fs_read_result(&self, name: &str) -> Result<Vec<u8>, &'static str> {
        match self.fs.as_ref() {
            Some(fs) => fs.read_file(name),
            None => Err("workspace_locked"),
        }
    }

    fn fs_read_string(&self, name: &str) -> Option<String> {
        self.fs.as_ref().and_then(|fs| fs.read_string(name).ok())
    }

    fn fs_write(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        write_vault_file(&mut self.fs, name, data)
    }

    fn has_draft(&self) -> bool {
        self.draft_proposal.is_some() || self.assistant.draft().is_some()
    }

    fn has_pending_modal(&self) -> bool {
        self.draft_proposal.is_some() || self.snapshot_proposal.is_some()
    }

    fn pending_effect_id(&self) -> u32 {
        self.draft_proposal
            .as_ref()
            .map(|proposal| proposal.effect_id)
            .or_else(|| {
                self.snapshot_proposal
                    .as_ref()
                    .map(|proposal| proposal.effect_id)
            })
            .unwrap_or(0)
    }

    fn refresh_snapshots(&mut self) {
        let result = match self.fs.as_ref() {
            Some(fs) => vm_snapshot_store::list(fs),
            None => {
                self.snapshots.clear();
                self.snapshot_index = 0;
                return;
            }
        };
        match result {
            Ok(list) => {
                self.snapshots = list;
                if self.snapshots.is_empty() {
                    self.snapshot_index = 0;
                } else if self.snapshot_index >= self.snapshots.len() {
                    self.snapshot_index = self.snapshots.len() - 1;
                }
            }
            Err(error) => {
                self.snapshots.clear();
                self.snapshot_index = 0;
                self.status = format!("Snapshot list failed: {}", error.as_str());
                vm_emit!("AUXOS_VM_SNAPSHOT status=list_failed");
            }
        }
    }

    fn collect_snapshot_files(&self) -> Result<Vec<SnapshotFile>, &'static str> {
        let fs = self.fs.as_ref().ok_or("workspace_locked")?;
        let mut files = Vec::new();
        for info in fs.list_files() {
            if is_snapshot_protected(&info.name) {
                continue;
            }
            let data = fs.read_file(&info.name)?;
            files.push(SnapshotFile {
                name: info.name,
                data,
            });
        }
        Ok(files)
    }

    fn save_snapshot(&mut self, name: &str) -> Result<SnapshotInfo, String> {
        let ticks = self.now_ms;
        let files = self
            .collect_snapshot_files()
            .map_err(|reason| String::from(reason))?;
        let result = match self.fs.as_mut() {
            Some(fs) => vm_snapshot_store::save(fs, name, &files, ticks, SNAPSHOT_EXCLUDES),
            None => return Err(String::from("workspace locked")),
        };
        match result {
            Ok(info) => {
                vm_emit!(
                    "AUXOS_VM_SNAPSHOT status=saved name={} bytes={} chunks={}",
                    info.name,
                    info.bytes,
                    info.chunks
                );
                self.record_action(
                    "snapshot_saved",
                    &format!(
                        "name={} bytes={} chunks={}",
                        info.name, info.bytes, info.chunks
                    ),
                    ticks,
                );
                self.refresh_snapshots();
                if let Some(index) = self
                    .snapshots
                    .iter()
                    .position(|snapshot| snapshot.name == info.name)
                {
                    self.snapshot_index = index;
                }
                self.status = format!("Snapshot {} saved", info.name);
                Ok(SnapshotInfo {
                    name: info.name,
                    bytes: info.bytes,
                    ticks: info.ticks,
                    chunks: info.chunks,
                })
            }
            Err(error) => {
                let reason = String::from(error.as_str());
                vm_emit!(
                    "AUXOS_VM_SNAPSHOT status=save_failed reason={}",
                    error_reason_code(error)
                );
                self.status = format!("Snapshot save failed: {reason}");
                Err(reason)
            }
        }
    }

    fn next_snapshot_name(&self) -> String {
        for index in 1..=9999u32 {
            let candidate = format!("s{index}");
            if !self.snapshots.iter().any(|info| info.name == candidate) {
                return candidate;
            }
        }
        String::from("s9999")
    }

    fn save_next_snapshot(&mut self) {
        let name = self.next_snapshot_name();
        let _ = self.save_snapshot(&name);
    }

    fn delete_snapshot(&mut self, name: &str) -> Result<(), String> {
        let result = match self.fs.as_mut() {
            Some(fs) => vm_snapshot_store::delete(fs, name),
            None => return Err(String::from("workspace locked")),
        };
        match result {
            Ok(()) => {
                vm_emit!("AUXOS_VM_SNAPSHOT status=deleted name={}", name);
                self.record_action("snapshot_deleted", &format!("name={name}"), self.now_ms);
                self.refresh_snapshots();
                self.status = format!("Snapshot {name} deleted");
                Ok(())
            }
            Err(error) => Err(String::from(error.as_str())),
        }
    }

    fn format_snapshot_list(&self) -> String {
        if self.snapshots.is_empty() {
            return String::from("snapshots: none");
        }
        let mut lines: Vec<String> = Vec::new();
        for snapshot in &self.snapshots {
            lines.push(format!(
                "{} bytes={} ticks={} chunks={}",
                snapshot.name, snapshot.bytes, snapshot.ticks, snapshot.chunks
            ));
        }
        lines.join("\n")
    }

    fn propose_snapshot_restore(&mut self, name: &str) -> Result<(), String> {
        if self.has_pending_modal() {
            return Err(String::from("another effect is pending approval"));
        }
        let info = self
            .snapshots
            .iter()
            .find(|snapshot| snapshot.name == name)
            .cloned()
            .ok_or_else(|| String::from("snapshot not found"))?;
        let now = self.now_ms;
        let id = self.next_effect_id.max(1);
        let chunk_word = if info.chunks == 1 { "chunk" } else { "chunks" };
        let summary = format!(
            "Restore snapshot {} ({} bytes, {} {})",
            info.name, info.bytes, info.chunks, chunk_word
        );
        let kind = EffectKind::SnapshotRestore {
            name: info.name.clone(),
        };
        match self.effects.propose(id, kind, "Terminal", &summary, now) {
            Ok(()) => {
                self.next_effect_id = id.saturating_add(1).max(1);
                self.record_action(
                    "snap_restore_proposed",
                    &format!("id={id} name={} bytes={}", info.name, info.bytes),
                    now,
                );
                vm_emit!(
                    "AUXOS_VM_EFFECT status=proposed id={} kind=snapshot_restore name={} bytes={}",
                    id,
                    info.name,
                    info.bytes
                );
                vm_emit!(
                    "AUXOS_VM_SNAPSHOT status=proposed name={} bytes={}",
                    info.name,
                    info.bytes
                );
                self.snapshot_proposal = Some(SnapshotProposal {
                    effect_id: id,
                    name: info.name,
                    bytes: info.bytes,
                    chunks: info.chunks,
                });
                self.effect_focus = 0;
                self.status = "Snapshot restore awaiting approval".to_string();
                Ok(())
            }
            Err(reason) => {
                self.next_effect_id = id.saturating_add(1).max(1);
                self.record_action(
                    "snap_restore_failed",
                    &format!("id={id} reason={reason}"),
                    now,
                );
                self.status = format!("Snapshot restore proposal failed: {reason}");
                Err(String::from(reason))
            }
        }
    }

    fn launcher_entries(&self) -> Vec<LaunchEntry> {
        match self.fs.as_ref() {
            Some(fs) => Launcher::new().entries(fs),
            None => Vec::new(),
        }
    }

    fn open_apps_overlay(&mut self) {
        if self.apps_open {
            return;
        }
        self.apps_open = true;
        self.apps_index = 0;
        self.launch_status.clear();
        let entries = self.launcher_entries();
        let builtin = entries
            .iter()
            .filter(|entry| entry.kind == LaunchKind::View)
            .count();
        let installed = entries.len().saturating_sub(builtin);
        vm_emit!(
            "AUXOS_VM_APPS status=open entries={} builtin={} installed={}",
            entries.len(),
            builtin,
            installed
        );
    }

    fn close_apps_overlay(&mut self) {
        if !self.apps_open {
            return;
        }
        self.apps_open = false;
        self.launch_status.clear();
        vm_emit!("AUXOS_VM_APPS status=closed");
    }

    fn toggle_apps_overlay(&mut self) {
        if self.apps_open {
            self.close_apps_overlay();
        } else {
            self.open_apps_overlay();
        }
    }

    fn activate_apps_selection(&mut self) {
        let entries = self.launcher_entries();
        let Some(entry) = entries.get(self.apps_index).cloned() else {
            return;
        };
        match entry.kind {
            LaunchKind::View => {
                if let Some(app) = app_from_launcher_name(&entry.name) {
                    self.close_apps_overlay();
                    self.open_app(app);
                    vm_emit!(
                        "AUXOS_VM_LAUNCH status=opened name={} kind=view",
                        entry.name
                    );
                }
            }
            LaunchKind::Service => {
                self.launch_status = format!(
                    "{}: package installed; separate process launch not available in this preview",
                    entry.title
                );
                self.status = self.launch_status.clone();
                vm_emit!(
                    "AUXOS_VM_LAUNCH status=not_launched name={} kind=service",
                    entry.name
                );
            }
            LaunchKind::Unavailable => {
                self.launch_status = format!("{}: {}", entry.title, entry.status);
                self.status = self.launch_status.clone();
                vm_emit!(
                    "AUXOS_VM_LAUNCH status=not_launched name={} kind=unavailable",
                    entry.name
                );
            }
        }
    }

    fn apps_terminal_listing(&mut self) -> String {
        self.open_apps_overlay();
        let entries = self.launcher_entries();
        let builtin = entries
            .iter()
            .filter(|entry| entry.kind == LaunchKind::View)
            .count();
        let mut out = format!(
            "apps: {} builtin views, {} installed manifests\n",
            builtin,
            entries.len().saturating_sub(builtin)
        );
        for entry in &entries {
            out.push_str(&format!(
                "{} - {} - {}\n",
                entry.name, entry.title, entry.status
            ));
        }
        let _ = out.pop();
        out
    }

    fn set_system_tab(&mut self, index: usize) -> bool {
        let next = index.min(SYSTEM_TABS.len() - 1);
        if self.system_tab == next {
            return false;
        }
        self.system_tab = next;
        vm_emit!("AUXOS_VM_SYSTEM tab={}", SYSTEM_TAB_IDS[next]);
        true
    }

    fn refresh_files(&mut self) {
        self.files = self.fs_list();
        if self.files.is_empty() {
            self.file_index = 0;
        } else if self.file_index >= self.files.len() {
            self.file_index = self.files.len() - 1;
        }
    }

    fn note_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .fs_list()
            .into_iter()
            .map(|info| info.name)
            .filter(|name| name.ends_with(".md"))
            .collect();
        names.sort();
        names
    }

    fn select_note(&mut self, name: &str) {
        self.save_editor(false);
        match self.fs_read_result(name) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                self.editor.load(&text);
                self.editor_corrupt = false;
            }
            Err("not_found") => {
                self.editor.load("");
                self.editor_corrupt = false;
            }
            Err(_) => {
                self.editor.load("");
                self.editor_corrupt = true;
                self.status = "Workspace file corrupted".to_string();
            }
        }
        self.editor_note = name.to_string();
        self.editor_dirty = false;
        self.note_index = self
            .notes
            .iter()
            .position(|candidate| candidate == name)
            .unwrap_or(0);
    }

    fn load_note(&mut self, name: &str) {
        self.note_index = self
            .notes
            .iter()
            .position(|candidate| candidate == name)
            .unwrap_or(0);
        match self.fs_read_result(name) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                self.editor.load(&text);
                self.editor_corrupt = false;
            }
            Err("not_found") => {
                self.editor.load("");
                self.editor_corrupt = false;
            }
            Err(_) => {
                self.editor.load("");
                self.editor_corrupt = true;
                self.status = "Workspace file corrupted".to_string();
            }
        }
        self.editor_note = name.to_string();
        self.editor_dirty = false;
        self.last_edit_ms = self.now_ms;
        self.saved_ms = self.now_ms;
    }

    fn cycle_note(&mut self) {
        self.save_editor(false);
        self.refresh_files();
        self.notes = self.note_names();
        if self.notes.is_empty() {
            return;
        }
        let next = (self.note_index + 1) % self.notes.len();
        let name = self.notes[next].clone();
        self.select_note(&name);
    }

    fn save_editor(&mut self, record: bool) {
        if self.editor_corrupt {
            self.editor_dirty = false;
            self.status = "Workspace file corrupted".to_string();
            return;
        }
        if !self.editor_dirty || self.editor_note.is_empty() {
            return;
        }
        let data = self.editor.as_str().as_bytes().to_vec();
        let name = self.editor_note.clone();
        let now = self.now_ms;
        match self.fs_write(&name, &data) {
            Ok(()) => {
                self.editor_dirty = false;
                self.saved_ms = now;
                if record {
                    self.record_action("note_saved", &name, now);
                }
            }
            Err(_) => self.status = "Save failed".to_string(),
        }
    }

    fn persist_settings(&mut self) {
        // Never overwrite a tampered/corrupt settings file; surface it instead.
        if self
            .fs_list()
            .iter()
            .any(|info| info.name == "settings.cfg")
            && self.fs_read_result("settings.cfg").is_err()
        {
            self.status = "Workspace file corrupted".to_string();
            return;
        }
        let content = if self.palette_dark {
            "theme=dark\n"
        } else {
            "theme=light\n"
        };
        let _ = self.fs_write("settings.cfg", content.as_bytes());
    }

    fn prepare_app(&mut self, app: App) {
        if matches!(app, App::Files | App::Terminal | App::Draft | App::Notes) {
            self.refresh_files();
            self.notes = self.note_names();
            if app == App::Notes && !self.notes.iter().any(|name| name == &self.editor_note) {
                if let Some(first) = self.notes.first().cloned() {
                    self.select_note(&first);
                }
            }
        }
    }

    fn open_app(&mut self, app: App) {
        if self.app == App::Notes && app != App::Notes {
            self.save_editor(true);
        }
        self.prepare_app(app);
        self.minimized.retain(|entry| *entry != app);
        let mut window = if let Some(index) = self.windows.iter().position(|w| w.app == app) {
            self.windows.remove(index)
        } else {
            Window::new(app, self.windows.len())
        };
        if window.maximized {
            window.x = 8.0;
            window.y = 28.0;
            window.w = 624.0;
            window.h = 296.0;
        }
        self.windows.push(window);
        if self.windows.len() > MAX_WINDOWS {
            self.windows.remove(0);
        }
        self.app = app;
        self.app_focus = 0;
        let now = self.now_ms;
        self.record_action("open_app", app.label(), now);
        vm_emit!(
            "AUXOS_VM_DESKTOP status=app app={} windows={}",
            app.label(),
            self.windows.len()
        );
    }

    fn raise_window(&mut self, index: usize) {
        if index >= self.windows.len() {
            return;
        }
        let window = self.windows.remove(index);
        self.windows.push(window);
        self.app = window.app;
        self.prepare_app(self.app);
    }

    fn close_window(&mut self, index: usize) {
        if index >= self.windows.len() {
            return;
        }
        let window = self.windows.remove(index);
        if window.app == App::Notes {
            self.save_editor(true);
        }
        if let Some(top) = self.windows.last() {
            self.app = top.app;
            self.prepare_app(self.app);
        }
        let now = self.now_ms;
        self.record_action("close_window", window.app.label(), now);
        vm_emit!(
            "AUXOS_VM_DESKTOP status=app app={} windows={}",
            self.app.label(),
            self.windows.len()
        );
    }

    fn minimize_window(&mut self, index: usize) {
        if index >= self.windows.len() {
            return;
        }
        let window = self.windows.remove(index);
        if window.app == App::Notes {
            self.save_editor(true);
        }
        if !self.minimized.contains(&window.app) {
            self.minimized.push(window.app);
        }
        if let Some(top) = self.windows.last() {
            self.app = top.app;
            self.prepare_app(self.app);
        }
        let now = self.now_ms;
        self.record_action("minimize_window", window.app.label(), now);
        vm_emit!(
            "AUXOS_VM_DESKTOP status=app app={} windows={}",
            self.app.label(),
            self.windows.len()
        );
    }

    fn toggle_maximize(&mut self, index: usize) {
        if let Some(window) = self.windows.get_mut(index) {
            window.maximized = !window.maximized;
            if window.maximized {
                window.x = 8.0;
                window.y = 28.0;
                window.w = 624.0;
                window.h = 296.0;
            } else {
                *window = Window::new(window.app, index);
            }
        }
    }

    fn run_terminal_command(&mut self) -> bool {
        let input = core::mem::take(&mut self.terminal_input);
        if input.trim().is_empty() {
            return false;
        }
        let now = self.now_ms;
        let mut terminal = core::mem::replace(&mut self.terminal, Terminal::new());
        let mut adapter = DesktopFs { desktop: self };
        let output = terminal.command(&input, &mut adapter, now);
        self.terminal = terminal;
        self.refresh_files();
        self.notes = self.note_names();
        let op = terminal_op(&input);
        let output_digest = hex_encode(&sha256(output.as_bytes()));
        let first_line = output.lines().next().unwrap_or("");
        let first_digest = hex_encode(&sha256(first_line.as_bytes()));
        self.record_action(
            "terminal_command",
            &format!(
                "op={} output_len={} output_sha256={}",
                op,
                output.len(),
                output_digest
            ),
            now,
        );
        vm_emit!(
            "AUXOS_VM_TERMINAL status=ok op={} output_len={} output_sha256={} first_len={} first_sha256={}",
            op,
            output.len(),
            output_digest,
            first_line.len(),
            first_digest
        );
        true
    }

    fn create_draft(&mut self) -> bool {
        let now = self.now_ms;
        if self.draft_proposal.is_some() {
            return true;
        }
        self.save_editor(false);
        self.refresh_files();
        let mut names: Vec<String> = self
            .notes
            .clone()
            .into_iter()
            .filter(|name| name != "draft.md")
            .collect();
        if names.is_empty() {
            self.record_action("draft_failed", "no notes available", now);
            return true;
        }
        names.truncate(6);
        let mut contents: Vec<String> = Vec::with_capacity(names.len());
        for name in &names {
            match self.fs_read_result(name) {
                Ok(bytes) => {
                    contents.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                Err(_) => {
                    self.record_action("draft_failed", "workspace file corrupted", now);
                    self.status = "Draft blocked: workspace file corrupted".to_string();
                    return true;
                }
            }
        }
        let draft_text = match WorkspaceAssistant::preview_draft(&names, &contents) {
            Ok(draft) => draft,
            Err(reason) => {
                self.record_action("draft_failed", reason, now);
                return true;
            }
        };
        let bytes_len = draft_text.len();
        let id = self.next_effect_id.max(1);
        let summary = format!("Apply notes draft to draft.md ({bytes_len} bytes)");
        let kind = EffectKind::DraftApply {
            path: "draft.md".to_string(),
            bytes_len,
        };
        match self.effects.propose(id, kind, "Draft", &summary, now) {
            Ok(()) => {
                self.next_effect_id = id.saturating_add(1).max(1);
                self.record_action("draft_proposed", &format!("id={id} bytes={bytes_len}"), now);
                vm_emit!(
                    "AUXOS_VM_EFFECT status=proposed id={} kind=draft_apply bytes={}",
                    id,
                    bytes_len
                );
                self.draft_proposal = Some(DraftProposal {
                    effect_id: id,
                    content: draft_text,
                });
                self.effect_focus = 0;
                self.status = "Draft awaiting approval".to_string();
            }
            Err(reason) => {
                self.next_effect_id = id.saturating_add(1).max(1);
                self.record_action(
                    "draft_failed",
                    &format!("effect propose failed: {reason}"),
                    now,
                );
                self.status = format!("Draft proposal failed: {reason}");
            }
        }
        true
    }

    fn approve_pending_draft(&mut self) -> bool {
        let Some(proposal) = self.draft_proposal.clone() else {
            return false;
        };
        let now = self.now_ms;
        let id = proposal.effect_id;
        let bytes_len = proposal.content.len();
        match self.effects.approve(id, now) {
            Ok(()) => {
                vm_emit!(
                    "AUXOS_VM_EFFECT status=approved id={} kind=draft_apply bytes={}",
                    id,
                    bytes_len
                );
                self.record_action(
                    "draft_approved",
                    &format!("id={id} path=draft.md bytes={bytes_len}"),
                    now,
                );
                let Desktop { effects, fs, .. } = self;
                let content = proposal.content.as_bytes();
                let apply_result =
                    effects.apply(id, now, || write_vault_file(fs, "draft.md", content));
                match apply_result {
                    Ok(()) => {
                        vm_emit!(
                            "AUXOS_VM_EFFECT status=applied id={} path=draft.md bytes={}",
                            id,
                            bytes_len
                        );
                        self.assistant.commit_draft(proposal.content.clone());
                        self.record_action(
                            "draft_applied",
                            &format!("id={id} path=draft.md bytes={bytes_len}"),
                            now,
                        );
                        self.refresh_files();
                        self.draft_proposal = None;
                        self.status = "Draft applied to draft.md".to_string();
                    }
                    Err(reason) => {
                        vm_emit!(
                            "AUXOS_VM_EFFECT status=apply_failed id={} kind=draft_apply bytes={} reason={}",
                            id,
                            bytes_len,
                            reason
                        );
                        self.record_action(
                            "draft_apply_failed",
                            &format!("id={id} reason={reason}"),
                            now,
                        );
                        self.draft_proposal = None;
                        self.status = format!("Draft apply failed: {reason}");
                    }
                }
                true
            }
            Err(reason) => {
                let expired = reason == "effect expired"
                    || matches!(
                        self.effects.get(id).map(|request| request.state),
                        Some(EffectState::Expired)
                    );
                if expired {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=expired id={} kind=draft_apply bytes={}",
                        id,
                        bytes_len
                    );
                    self.record_action("draft_expired", &format!("id={id} reason={reason}"), now);
                    self.status = "Draft proposal expired".to_string();
                } else {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=approve_failed id={} kind=draft_apply bytes={} reason={}",
                        id,
                        bytes_len,
                        reason
                    );
                    self.record_action(
                        "draft_approve_failed",
                        &format!("id={id} reason={reason}"),
                        now,
                    );
                    self.status = format!("Draft approval failed: {reason}");
                }
                self.draft_proposal = None;
                true
            }
        }
    }

    fn deny_pending_draft(&mut self) -> bool {
        let Some(proposal) = self.draft_proposal.clone() else {
            return false;
        };
        let now = self.now_ms;
        let id = proposal.effect_id;
        let bytes_len = proposal.content.len();
        match self.effects.deny(id, now) {
            Ok(()) => {
                vm_emit!(
                    "AUXOS_VM_EFFECT status=denied id={} kind=draft_apply bytes={}",
                    id,
                    bytes_len
                );
                self.record_action("draft_rejected", &format!("id={id} denied by user"), now);
                self.status = "Draft denied".to_string();
            }
            Err(reason) => {
                let expired = reason == "effect expired"
                    || matches!(
                        self.effects.get(id).map(|request| request.state),
                        Some(EffectState::Expired)
                    );
                if expired {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=expired id={} kind=draft_apply bytes={}",
                        id,
                        bytes_len
                    );
                    self.record_action("draft_rejected", &format!("id={id} expired"), now);
                    self.status = "Draft proposal expired".to_string();
                } else {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=deny_failed id={} kind=draft_apply bytes={} reason={}",
                        id,
                        bytes_len,
                        reason
                    );
                    self.record_action("draft_rejected", &format!("id={id} reason={reason}"), now);
                    self.status = format!("Draft denial failed: {reason}");
                }
            }
        }
        self.draft_proposal = None;
        true
    }

    fn approve_pending_snapshot(&mut self) -> bool {
        let Some(proposal) = self.snapshot_proposal.clone() else {
            return false;
        };
        let now = self.now_ms;
        let id = proposal.effect_id;
        let name = proposal.name.clone();
        match self.effects.approve(id, now) {
            Ok(()) => {
                vm_emit!(
                    "AUXOS_VM_EFFECT status=approved id={} kind=snapshot_restore name={} bytes={}",
                    id,
                    name,
                    proposal.bytes
                );
                self.record_action(
                    "snap_restore_approved",
                    &format!("id={id} name={name}"),
                    now,
                );
                let Desktop { effects, fs, .. } = self;
                let mut restored_files = 0usize;
                let apply_result = effects.apply(id, now, || {
                    let fs = fs.as_mut().ok_or("workspace_locked")?;
                    let count = restore_snapshot_files(fs, &name)?;
                    restored_files = count;
                    Ok(())
                });
                match apply_result {
                    Ok(()) => {
                        vm_emit!(
                            "AUXOS_VM_EFFECT status=applied id={} kind=snapshot_restore name={} files={}",
                            id,
                            name,
                            restored_files
                        );
                        vm_emit!(
                            "AUXOS_VM_SNAPSHOT status=restored name={} files={}",
                            name,
                            restored_files
                        );
                        self.record_action(
                            "snapshot_restored",
                            &format!("id={id} name={name} files={restored_files}"),
                            now,
                        );
                        if let Some(text) = self.fs_read_string("draft.md") {
                            self.assistant.commit_draft(text);
                        } else if self.assistant.draft().is_some() {
                            self.assistant.clear_draft(now);
                        }
                        self.refresh_files();
                        self.notes = self.note_names();
                        let target = if self.notes.iter().any(|note| note == &self.editor_note) {
                            self.editor_note.clone()
                        } else if self.notes.iter().any(|name| name == "welcome.md") {
                            String::from("welcome.md")
                        } else {
                            self.notes
                                .first()
                                .cloned()
                                .unwrap_or_else(|| String::from("welcome.md"))
                        };
                        self.load_note(&target);
                        self.snapshot_proposal = None;
                        self.status = format!("Snapshot {name} restored");
                    }
                    Err(reason) => {
                        vm_emit!(
                            "AUXOS_VM_EFFECT status=apply_failed id={} kind=snapshot_restore name={} reason={}",
                            id,
                            name,
                            reason
                        );
                        vm_emit!(
                            "AUXOS_VM_SNAPSHOT status=restore_failed name={} reason={}",
                            name,
                            reason
                        );
                        self.record_action(
                            "snap_restore_failed",
                            &format!("id={id} name={name} reason={reason}"),
                            now,
                        );
                        self.snapshot_proposal = None;
                        self.status = format!("Snapshot restore failed: {reason}");
                    }
                }
                true
            }
            Err(reason) => {
                let expired = reason == "effect expired"
                    || matches!(
                        self.effects.get(id).map(|request| request.state),
                        Some(EffectState::Expired)
                    );
                if expired {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=expired id={} kind=snapshot_restore name={} bytes={}",
                        id,
                        name,
                        proposal.bytes
                    );
                    vm_emit!("AUXOS_VM_SNAPSHOT status=expired name={}", name);
                    self.record_action(
                        "snap_restore_expired",
                        &format!("id={id} name={name} reason={reason}"),
                        now,
                    );
                    self.status = "Snapshot restore proposal expired".to_string();
                } else {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=approve_failed id={} kind=snapshot_restore name={} bytes={} reason={}",
                        id,
                        name,
                        proposal.bytes,
                        reason
                    );
                    self.record_action(
                        "snap_restore_failed",
                        &format!("id={id} name={name} reason={reason}"),
                        now,
                    );
                    self.status = format!("Snapshot approval failed: {reason}");
                }
                self.snapshot_proposal = None;
                true
            }
        }
    }

    fn deny_pending_snapshot(&mut self) -> bool {
        let Some(proposal) = self.snapshot_proposal.clone() else {
            return false;
        };
        let now = self.now_ms;
        let id = proposal.effect_id;
        let name = proposal.name.clone();
        match self.effects.deny(id, now) {
            Ok(()) => {
                vm_emit!(
                    "AUXOS_VM_EFFECT status=denied id={} kind=snapshot_restore name={} bytes={}",
                    id,
                    name,
                    proposal.bytes
                );
                vm_emit!("AUXOS_VM_SNAPSHOT status=rejected name={}", name);
                self.record_action(
                    "snap_restore_rejected",
                    &format!("id={id} name={name} denied by user"),
                    now,
                );
                self.status = "Snapshot restore rejected".to_string();
            }
            Err(reason) => {
                let expired = reason == "effect expired"
                    || matches!(
                        self.effects.get(id).map(|request| request.state),
                        Some(EffectState::Expired)
                    );
                if expired {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=expired id={} kind=snapshot_restore name={} bytes={}",
                        id,
                        name,
                        proposal.bytes
                    );
                    vm_emit!("AUXOS_VM_SNAPSHOT status=expired name={}", name);
                    self.record_action(
                        "snap_restore_expired",
                        &format!("id={id} name={name} reason={reason}"),
                        now,
                    );
                    self.status = "Snapshot restore proposal expired".to_string();
                } else {
                    vm_emit!(
                        "AUXOS_VM_EFFECT status=deny_failed id={} kind=snapshot_restore name={} bytes={} reason={}",
                        id,
                        name,
                        proposal.bytes,
                        reason
                    );
                    self.record_action(
                        "snap_restore_rejected",
                        &format!("id={id} name={name} reason={reason}"),
                        now,
                    );
                    self.status = format!("Snapshot denial failed: {reason}");
                }
            }
        }
        self.snapshot_proposal = None;
        true
    }

    fn approve_pending_effect(&mut self) -> bool {
        if self.snapshot_proposal.is_some() {
            self.approve_pending_snapshot()
        } else {
            self.approve_pending_draft()
        }
    }

    fn deny_pending_effect(&mut self) -> bool {
        if self.snapshot_proposal.is_some() {
            self.deny_pending_snapshot()
        } else {
            self.deny_pending_draft()
        }
    }

    fn expire_effects(&mut self, now: u64) -> bool {
        let expired_count = self.effects.expire_stale(now);
        if expired_count == 0 {
            return false;
        }
        if let Some(proposal) = self.draft_proposal.clone() {
            if matches!(
                self.effects
                    .get(proposal.effect_id)
                    .map(|request| request.state),
                Some(EffectState::Expired)
            ) {
                let bytes_len = proposal.content.len();
                vm_emit!(
                    "AUXOS_VM_EFFECT status=expired id={} kind=draft_apply bytes={}",
                    proposal.effect_id,
                    bytes_len
                );
                self.record_action(
                    "draft_expired",
                    &format!("id={} reason=ttl", proposal.effect_id),
                    now,
                );
                self.draft_proposal = None;
                self.status = "Draft proposal expired".to_string();
            }
        }
        if let Some(proposal) = self.snapshot_proposal.clone() {
            if matches!(
                self.effects
                    .get(proposal.effect_id)
                    .map(|request| request.state),
                Some(EffectState::Expired)
            ) {
                vm_emit!(
                    "AUXOS_VM_EFFECT status=expired id={} kind=snapshot_restore name={} bytes={}",
                    proposal.effect_id,
                    proposal.name,
                    proposal.bytes
                );
                vm_emit!("AUXOS_VM_SNAPSHOT status=expired name={}", proposal.name);
                self.record_action(
                    "snap_restore_expired",
                    &format!(
                        "id={} name={} reason=ttl",
                        proposal.effect_id, proposal.name
                    ),
                    now,
                );
                self.snapshot_proposal = None;
                self.status = "Snapshot restore proposal expired".to_string();
            }
        }
        true
    }

    fn handle_app_click(&mut self, app: App, x: f32, y: f32, body: [f32; 4]) -> bool {
        let mut changed = false;
        match app {
            App::Home => {
                for index in 0..4 {
                    if hit(home_card_rect(body, index), x, y) {
                        let target = match index {
                            0 => App::Notes,
                            1 => App::Terminal,
                            2 => App::Draft,
                            _ => App::Grant,
                        };
                        self.open_app(target);
                        changed = true;
                    }
                }
            }
            App::Notes => {
                for row in 0..8 {
                    let index = notes_scroll_start(self.note_index, self.notes.len()) + row;
                    if index >= self.notes.len() {
                        break;
                    }
                    let rect = [
                        body[0] + 6.0,
                        body[1] + 28.0 + row as f32 * 24.0,
                        110.0,
                        22.0,
                    ];
                    if hit(rect, x, y) {
                        let name = self.notes[index].clone();
                        self.select_note(&name);
                        changed = true;
                        break;
                    }
                }
            }
            App::Files => {
                let start = files_scroll_start(self.file_index, self.files.len());
                for row in 0..8 {
                    let index = start + row;
                    if index >= self.files.len() {
                        break;
                    }
                    let rect = [
                        body[0] + 6.0,
                        body[1] + 28.0 + row as f32 * 24.0,
                        162.0,
                        22.0,
                    ];
                    if hit(rect, x, y) {
                        self.file_index = index;
                        changed = true;
                        break;
                    }
                }
            }
            App::Draft => {
                if hit(draft_button_rect(body), x, y) {
                    changed = self.create_draft();
                }
            }
            App::Settings => {
                if hit(settings_toggle_rect(body), x, y) {
                    self.palette_dark = !self.palette_dark;
                    self.persist_settings();
                    let now = self.now_ms;
                    self.record_action(
                        "theme_changed",
                        if self.palette_dark { "dark" } else { "light" },
                        now,
                    );
                    changed = true;
                }
            }
            App::Grant => {
                let buttons = grant_button_rects(body);
                if hit(buttons[0], x, y) {
                    self.grant.focus = 0;
                    self.grant.activate();
                    let now = self.now_ms;
                    self.record_action("grant_read", self.grant.last, now);
                    changed = true;
                } else if hit(buttons[1], x, y) {
                    self.grant.focus = 1;
                    self.grant.activate();
                    let now = self.now_ms;
                    self.record_action("grant_counter", self.grant.last, now);
                    changed = true;
                } else if hit(buttons[2], x, y) {
                    self.grant.toggle_grant();
                    let now = self.now_ms;
                    self.record_action("grant_toggle", self.grant.last, now);
                    changed = true;
                }
            }
            App::System => {
                let tabs = system_tab_rects(body);
                for (index, rect) in tabs.iter().enumerate() {
                    if hit(*rect, x, y) {
                        changed = self.set_system_tab(index);
                        break;
                    }
                }
            }
            App::Terminal => {}
        }
        changed
    }

    fn pointer_down(&mut self, x: f32, y: f32) -> bool {
        if y >= PROTECTED_Y {
            return false;
        }
        if self.has_pending_modal() {
            let buttons = effect_modal_button_rects();
            if hit(buttons[0], x, y) {
                self.effect_focus = 0;
                return self.deny_pending_effect();
            }
            if hit(buttons[1], x, y) {
                self.effect_focus = 1;
                return self.approve_pending_effect();
            }
            return false;
        }
        if hit(APPS_BUTTON_RECT, x, y) {
            self.toggle_apps_overlay();
            return true;
        }
        if self.apps_open {
            if hit(APPS_PANEL, x, y) {
                let entries = self.launcher_entries();
                let start = apps_scroll_start(self.apps_index, entries.len());
                for row in 0..APP_MAX_ROWS {
                    let index = start + row;
                    if index >= entries.len() {
                        break;
                    }
                    if hit(apps_row_rect(APPS_PANEL, row), x, y) {
                        self.apps_index = index;
                        self.activate_apps_selection();
                        return true;
                    }
                }
                return true;
            }
            self.close_apps_overlay();
            return true;
        }
        let mut target: Option<usize> = None;
        for index in (0..self.windows.len()).rev() {
            let window = self.windows[index];
            if hit([window.x, window.y, window.w, window.h], x, y) {
                target = Some(index);
                break;
            }
        }
        if let Some(index) = target {
            let window = self.windows[index];
            if y <= window.y + WINDOW_TITLE_H {
                if hit([window.x + 9.0, window.y + 7.0, 14.0, 14.0], x, y) {
                    self.close_window(index);
                    return true;
                }
                if hit([window.x + 25.0, window.y + 7.0, 14.0, 14.0], x, y) {
                    self.minimize_window(index);
                    return true;
                }
                if hit([window.x + 41.0, window.y + 7.0, 14.0, 14.0], x, y) {
                    self.raise_window(index);
                    let top = self.windows.len() - 1;
                    self.toggle_maximize(top);
                    return true;
                }
                self.raise_window(index);
                let top = self.windows[self.windows.len() - 1];
                self.drag = Some((x - top.x, y - top.y));
                self.drag_moved = false;
                return true;
            }
            self.raise_window(index);
            let top = self.windows[self.windows.len() - 1];
            return self.handle_app_click(self.app, x, y, top.body_rect());
        }
        for (index, app) in APPS.iter().enumerate() {
            if hit(dock_icon_rect(index), x, y) {
                self.open_app(*app);
                return true;
            }
        }
        for (index, app) in DESKTOP_APPS.iter().enumerate() {
            if hit(desktop_icon_rect(index), x, y) {
                self.open_app(*app);
                return true;
            }
        }
        self.drag = None;
        false
    }

    fn handle_mouse(&mut self, dx: i16, dy: i16, buttons: u8) -> bool {
        if self.locked {
            return false;
        }
        let mut changed = false;
        if dx != 0 || dy != 0 || buttons != 0 {
            self.mouse_seen = true;
            self.mouse_active_ms = self.now_ms.max(1);
            changed = true;
        }
        let nx = (self.mouse_x + i32::from(dx)).clamp(0, WIDTH as i32 - 1);
        let ny = (self.mouse_y + i32::from(dy)).clamp(0, PROTECTED_Y as i32 - 1);
        if nx != self.mouse_x || ny != self.mouse_y {
            self.mouse_x = nx;
            self.mouse_y = ny;
            changed = true;
        }
        let down = buttons & 1 != 0;
        if down && !self.mouse_left {
            self.mouse_left = true;
            changed |= self.pointer_down(nx as f32, ny as f32);
            vm_emit!(
                "AUXOS_VM_MOUSE status=click x={} y={} app={} windows={}",
                nx,
                ny,
                self.app.label(),
                self.windows.len()
            );
        }
        if down && self.mouse_left {
            if let Some((ox, oy)) = self.drag {
                if let Some(top) = self.windows.last_mut() {
                    let max_x = (WIDTH as f32 - top.w).max(0.0);
                    let max_y = (DOCK_Y - top.h - 6.0).max(MENU_H);
                    let new_x = (nx as f32 - ox).clamp(0.0, max_x);
                    let new_y = (ny as f32 - oy).clamp(MENU_H, max_y);
                    if new_x != top.x || new_y != top.y {
                        top.x = new_x;
                        top.y = new_y;
                        self.drag_moved = true;
                        changed = true;
                    }
                }
            }
        }
        if !down && self.mouse_left {
            self.mouse_left = false;
            if self.drag.is_some() && self.drag_moved {
                if let Some(top) = self.windows.last() {
                    vm_emit!(
                        "AUXOS_VM_WINDOW status=moved app={} x={:.0} y={:.0}",
                        top.app.label(),
                        top.x,
                        top.y
                    );
                }
            }
            self.drag = None;
            self.drag_moved = false;
            changed = true;
        }
        changed
    }

    fn handle_key_inner(&mut self, key: u32) -> bool {
        let now = self.now_ms;
        if self.has_pending_modal() {
            return match key {
                KEY_LEFT | KEY_RIGHT | KEY_TAB => {
                    self.effect_focus ^= 1;
                    true
                }
                KEY_ENTER => {
                    if self.effect_focus == 0 {
                        self.deny_pending_effect()
                    } else {
                        self.approve_pending_effect()
                    }
                }
                KEY_ESCAPE => self.deny_pending_effect(),
                _ => false,
            };
        }
        if self.apps_open {
            return match key {
                KEY_UP => {
                    let total = self.launcher_entries().len();
                    if total > 0 {
                        self.apps_index = if self.apps_index == 0 {
                            total - 1
                        } else {
                            self.apps_index - 1
                        };
                        true
                    } else {
                        false
                    }
                }
                KEY_DOWN => {
                    let total = self.launcher_entries().len();
                    if total > 0 {
                        self.apps_index = (self.apps_index + 1) % total;
                        true
                    } else {
                        false
                    }
                }
                KEY_ENTER => {
                    self.activate_apps_selection();
                    true
                }
                KEY_ESCAPE => {
                    self.close_apps_overlay();
                    true
                }
                _ => false,
            };
        }
        if (KEY_F1..KEY_F1 + 8).contains(&key) {
            self.open_app(APPS[(key - KEY_F1) as usize]);
            return true;
        }
        if key == KEY_ESCAPE {
            if self.app == App::Notes {
                self.save_editor(true);
            }
            if let Some(top) = self.windows.len().checked_sub(1) {
                self.close_window(top);
            }
            return true;
        }
        if self.windows.is_empty() {
            if (b'1' as u32..=b'8' as u32).contains(&key) {
                self.open_app(APPS[(key - b'1' as u32) as usize]);
                return true;
            }
            return false;
        }
        let mut changed = false;
        match self.app {
            App::Home => {
                if key == KEY_TAB {
                    self.app_focus = (self.app_focus + 1) % 4;
                    changed = true;
                } else if key == KEY_ENTER {
                    let app = match self.app_focus {
                        0 => App::Notes,
                        1 => App::Terminal,
                        2 => App::Draft,
                        _ => App::Grant,
                    };
                    self.open_app(app);
                    changed = true;
                }
            }
            App::Notes => {
                if key == KEY_TAB {
                    self.cycle_note();
                    changed = true;
                } else if !self.editor_corrupt {
                    if key == KEY_BACKSPACE {
                        self.editor.backspace();
                        self.editor_dirty = true;
                        self.last_edit_ms = now;
                        changed = true;
                    } else if key == KEY_ENTER {
                        self.editor.insert_newline();
                        self.editor_dirty = true;
                        self.last_edit_ms = now;
                        changed = true;
                    } else if key == KEY_LEFT {
                        self.editor.move_left();
                        changed = true;
                    } else if key == KEY_RIGHT {
                        self.editor.move_right();
                        changed = true;
                    } else if (0x20..=0x7E).contains(&key) {
                        if let Some(ch) = char::from_u32(key) {
                            self.editor.insert_char(ch);
                            self.editor_dirty = true;
                            self.last_edit_ms = now;
                            changed = true;
                        }
                    }
                }
            }
            App::Files => {
                if !self.files.is_empty() {
                    if key == KEY_UP {
                        self.file_index = if self.file_index == 0 {
                            self.files.len() - 1
                        } else {
                            self.file_index - 1
                        };
                        changed = true;
                    } else if key == KEY_DOWN {
                        self.file_index = (self.file_index + 1) % self.files.len();
                        changed = true;
                    } else if key == KEY_ENTER {
                        let name = self.files[self.file_index].name.clone();
                        if name.ends_with(".md") {
                            self.notes = self.note_names();
                            if self.notes.iter().any(|note| note == &name) {
                                self.select_note(&name);
                            }
                            self.open_app(App::Notes);
                            changed = true;
                        }
                    }
                }
            }
            App::Terminal => {
                if key == KEY_BACKSPACE {
                    self.terminal_input.pop();
                    changed = true;
                } else if key == KEY_ENTER {
                    changed = self.run_terminal_command();
                } else if (0x20..=0x7E).contains(&key) {
                    if let Some(ch) = char::from_u32(key) {
                        if self.terminal_input.len() < 200 {
                            self.terminal_input.push(ch);
                            changed = true;
                        }
                    }
                }
            }
            App::Draft => {
                if key == KEY_ENTER || key == b' ' as u32 {
                    changed = self.create_draft();
                } else if key == b'x' as u32 || key == b'X' as u32 {
                    if self.draft_proposal.is_some() {
                        let _ = self.deny_pending_draft();
                    }
                    self.assistant.clear_draft(now);
                    self.record_action("draft_clear", "cleared local draft", now);
                    changed = true;
                }
            }
            App::Settings => {
                if key == KEY_ENTER || key == b' ' as u32 {
                    self.palette_dark = !self.palette_dark;
                    self.persist_settings();
                    self.record_action(
                        "theme_changed",
                        if self.palette_dark { "dark" } else { "light" },
                        now,
                    );
                    changed = true;
                }
            }
            App::System => {
                if key == KEY_TAB || key == KEY_RIGHT {
                    let next = (self.system_tab + 1) % SYSTEM_TABS.len();
                    changed = self.set_system_tab(next);
                } else if key == KEY_LEFT {
                    let next = (self.system_tab + SYSTEM_TABS.len() - 1) % SYSTEM_TABS.len();
                    changed = self.set_system_tab(next);
                } else if self.system_tab == SYSTEM_TABS.len() - 1 {
                    if key == KEY_UP && !self.snapshots.is_empty() {
                        self.snapshot_index = if self.snapshot_index == 0 {
                            self.snapshots.len() - 1
                        } else {
                            self.snapshot_index - 1
                        };
                        changed = true;
                    } else if key == KEY_DOWN && !self.snapshots.is_empty() {
                        self.snapshot_index = (self.snapshot_index + 1) % self.snapshots.len();
                        changed = true;
                    } else if key == b's' as u32 || key == b'S' as u32 {
                        self.save_next_snapshot();
                        changed = true;
                    } else if key == KEY_ENTER {
                        if let Some(snapshot) = self.snapshots.get(self.snapshot_index).cloned() {
                            let _ = self.propose_snapshot_restore(&snapshot.name);
                            changed = true;
                        }
                    }
                }
            }
            App::Grant => {
                if key == KEY_TAB {
                    self.grant.focus ^= 1;
                    self.grant.last = if self.grant.focus == 0 {
                        "Focus: Read document"
                    } else {
                        "Focus: Increment counter"
                    };
                    changed = true;
                } else if key == KEY_ENTER {
                    self.grant.activate();
                    self.record_action(
                        if self.grant.focus == 0 {
                            "grant_read"
                        } else {
                            "grant_counter"
                        },
                        self.grant.last,
                        now,
                    );
                    changed = true;
                } else if key == b'r' as u32 || key == b'R' as u32 {
                    self.grant.toggle_grant();
                    self.record_action("grant_toggle", self.grant.last, now);
                    changed = true;
                }
            }
        }
        if self.app == App::Notes
            && self.editor_dirty
            && now.saturating_sub(self.last_edit_ms) >= 700
        {
            self.save_editor(true);
            changed = true;
        }
        changed
    }

    fn active_lock_buffer_mut(&mut self, field: LockField) -> &mut LockInput {
        match field {
            LockField::Pass => &mut self.pass_input,
            LockField::Confirm => &mut self.confirm_input,
        }
    }

    fn handle_lock_key(&mut self, key: u32) -> bool {
        let _ = self.session.tick(self.now_ms);
        let mode = self.lock_mode;
        match key {
            KEY_TAB if mode == LockMode::Setup => {
                self.lock_field = match self.lock_field {
                    LockField::Pass => LockField::Confirm,
                    LockField::Confirm => LockField::Pass,
                };
                vm_emit!(
                    "AUXOS_VM_LOCK status=focus field={}",
                    self.lock_field.label()
                );
                true
            }
            KEY_BACKSPACE => {
                let field = self.lock_field;
                let new_len = self.active_lock_buffer_mut(field).pop();
                if let Some(len) = new_len {
                    if !self.auth_corrupt {
                        self.lock_error = None;
                    }
                    vm_emit!(
                        "AUXOS_VM_LOCK status=input field={} len={}",
                        field.label(),
                        len
                    );
                    true
                } else {
                    false
                }
            }
            KEY_ESCAPE => {
                let had_pass = !self.pass_input.is_empty();
                let had_confirm = !self.confirm_input.is_empty();
                if !had_pass && !had_confirm {
                    return false;
                }
                self.pass_input.clear();
                self.confirm_input.clear();
                if !self.auth_corrupt {
                    self.lock_error = None;
                }
                if had_pass {
                    vm_emit!("AUXOS_VM_LOCK status=input field=pass len=0");
                }
                if had_confirm {
                    vm_emit!("AUXOS_VM_LOCK status=input field=confirm len=0");
                }
                true
            }
            KEY_ENTER => self.submit_lock(),
            0x20..=0x7E => {
                let field = self.lock_field;
                let new_len = match u8::try_from(key) {
                    Ok(byte) => self.active_lock_buffer_mut(field).push_ascii(byte),
                    Err(_) => None,
                };
                if let Some(len) = new_len {
                    if !self.auth_corrupt {
                        self.lock_error = None;
                    }
                    vm_emit!(
                        "AUXOS_VM_LOCK status=input field={} len={}",
                        field.label(),
                        len
                    );
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn submit_lock(&mut self) -> bool {
        match self.lock_mode {
            LockMode::Setup => self.submit_setup(),
            LockMode::Unlock => self.submit_unlock(),
        }
    }

    fn enter_workspace(&mut self, now: u64) {
        self.locked = false;
        self.pass_input.clear();
        self.confirm_input.clear();
        self.lock_error = None;
        self.lock_field = LockField::Pass;
        self.init_workspace(now);
        if self.windows.is_empty() {
            self.windows.push(Window::new(App::Home, 0));
        }
        self.unlock_ready = true;
    }

    fn submit_setup(&mut self) -> bool {
        let validation =
            validate_new_passphrase(self.pass_input.as_str(), self.confirm_input.as_str());
        if let Err(error) = validation {
            let reason = match error {
                PassphraseError::TooShort => "too_short",
                PassphraseError::TooLong => "too_long",
                PassphraseError::Mismatch => "mismatch",
                PassphraseError::NonAscii => "non_ascii",
            };
            self.pass_input.clear();
            self.confirm_input.clear();
            self.lock_error = Some(reason);
            vm_emit!(
                "AUXOS_VM_LOCK status=error mode=setup reason={} attempts=0",
                reason
            );
            return true;
        }
        let mut entropy = |out: &mut [u8]| fill_kernel_entropy(out);
        let created =
            AuthRecord::create(self.pass_input.as_str(), DEFAULT_ITERATIONS, &mut entropy);
        let (record, mut data_key) = match created {
            Ok(pair) => pair,
            Err(VaultError::EntropyUnavailable) => {
                self.pass_input.clear();
                self.confirm_input.clear();
                self.lock_error = Some("no_entropy");
                vm_emit!("AUXOS_VM_LOCK status=error mode=setup reason=no_entropy attempts=0");
                return true;
            }
            Err(_) => {
                self.pass_input.clear();
                self.confirm_input.clear();
                self.lock_error = Some("auth_create_failed");
                vm_emit!(
                    "AUXOS_VM_LOCK status=error mode=setup reason=auth_create_failed attempts=0"
                );
                return true;
            }
        };
        let encoded = record.encode();
        if self.raw_write(AUTH_FILE, &encoded).is_err() {
            zeroize(&mut data_key);
            self.pass_input.clear();
            self.confirm_input.clear();
            self.lock_error = Some("auth_write_failed");
            vm_emit!("AUXOS_VM_LOCK status=error mode=setup reason=auth_write_failed attempts=0");
            return true;
        }
        let session_result = self
            .session
            .complete_setup(self.pass_input.as_str(), self.confirm_input.as_str());
        if session_result.is_err() {
            zeroize(&mut data_key);
            self.pass_input.clear();
            self.confirm_input.clear();
            self.lock_error = Some("session_error");
            vm_emit!("AUXOS_VM_LOCK status=error mode=setup reason=session_error attempts=0");
            return true;
        }
        let now = self.now_ms;
        let vault = self.take_vault(data_key);
        zeroize(&mut data_key);
        self.fs = Some(vault);
        self.login_attempts = 0;
        self.enter_workspace(now);
        vm_emit!("AUXOS_VM_LOCK status=setup reason=created");
        vm_emit!("AUXOS_VM_LOCK status=unlocked mode=setup attempts=0");
        true
    }

    fn submit_unlock(&mut self) -> bool {
        let now = self.now_ms;
        let _ = self.session.tick(now);
        if self.auth_corrupt || self.auth_record.is_none() {
            self.pass_input.clear();
            self.confirm_input.clear();
            self.lock_error = Some("auth_corrupt");
            vm_emit!(
                "AUXOS_VM_LOCK status=error mode=unlock reason=auth_corrupt attempts={}",
                self.login_attempts
            );
            return true;
        }
        if self.session.is_locked_out() {
            let retry_ms = self.session.lockout_remaining_ms();
            self.pass_input.clear();
            self.confirm_input.clear();
            self.lock_error = None;
            vm_emit!(
                "AUXOS_VM_LOCK status=error mode=unlock reason=locked_out attempts={} retry_ms={}",
                self.login_attempts,
                retry_ms
            );
            return true;
        }
        let unlock_result = match self.auth_record.as_ref() {
            Some(record) => Some(record.unlock(self.pass_input.as_str())),
            None => None,
        };
        let Some(unlock_result) = unlock_result else {
            self.pass_input.clear();
            self.confirm_input.clear();
            self.auth_corrupt = true;
            self.lock_error = Some("auth_corrupt");
            vm_emit!(
                "AUXOS_VM_LOCK status=error mode=unlock reason=auth_corrupt attempts={}",
                self.login_attempts
            );
            return true;
        };
        match unlock_result {
            Ok(mut data_key) => {
                match self.session.submit_password(true) {
                    Ok(AuthOutcome::Unlocked) => {}
                    Err(SessionError::LockedOut { retry_after_ms }) => {
                        zeroize(&mut data_key);
                        self.pass_input.clear();
                        self.confirm_input.clear();
                        self.lock_error = None;
                        vm_emit!(
                            "AUXOS_VM_LOCK status=error mode=unlock reason=locked_out attempts={} retry_ms={}",
                            self.login_attempts,
                            retry_after_ms
                        );
                        return true;
                    }
                    _ => {
                        zeroize(&mut data_key);
                        self.pass_input.clear();
                        self.confirm_input.clear();
                        self.lock_error = Some("session_error");
                        vm_emit!(
                            "AUXOS_VM_LOCK status=error mode=unlock reason=session_error attempts={}",
                            self.login_attempts
                        );
                        return true;
                    }
                }
                let attempts = self.login_attempts;
                let vault = self.take_vault(data_key);
                zeroize(&mut data_key);
                self.fs = Some(vault);
                self.enter_workspace(now);
                vm_emit!(
                    "AUXOS_VM_LOCK status=unlocked mode=unlock attempts={}",
                    attempts
                );
                true
            }
            Err(_) => {
                self.pass_input.clear();
                self.confirm_input.clear();
                let outcome = self.session.submit_password(false);
                match outcome {
                    Ok(AuthOutcome::Failed {
                        attempts,
                        locked_until_ms,
                    }) => {
                        self.login_attempts = attempts;
                        self.lock_error = if locked_until_ms > now {
                            None
                        } else {
                            Some("bad_passphrase")
                        };
                        vm_emit!(
                            "AUXOS_VM_LOCK status=error mode=unlock reason=bad_passphrase attempts={}",
                            attempts
                        );
                    }
                    Err(SessionError::LockedOut { retry_after_ms }) => {
                        self.lock_error = None;
                        vm_emit!(
                            "AUXOS_VM_LOCK status=error mode=unlock reason=locked_out attempts={} retry_ms={}",
                            self.login_attempts,
                            retry_after_ms
                        );
                    }
                    _ => {
                        self.login_attempts = self.login_attempts.saturating_add(1);
                        self.lock_error = Some("bad_passphrase");
                        vm_emit!(
                            "AUXOS_VM_LOCK status=error mode=unlock reason=bad_passphrase attempts={}",
                            self.login_attempts
                        );
                    }
                }
                true
            }
        }
    }

    fn handle_key(&mut self, key: u32) -> bool {
        self.mouse_active_ms = 0;
        if self.locked {
            return self.handle_lock_key(key);
        }
        let changed = self.handle_key_inner(key);
        if changed {
            let key_text = if self.app == App::Terminal && (0x20..=0x7E).contains(&key) {
                String::from("redacted")
            } else {
                format!("{}", key)
            };
            vm_emit!(
                "AUXOS_VM_KEY key={} app={} windows={} focus={} grant={} grant_focus={} reads_ok={} reads_denied={} counter={} draft={} note={} tab={} pending_effect={}",
                key_text,
                self.app.label(),
                self.windows.len(),
                self.app_focus,
                if self.grant.granted {
                    "GRANTED"
                } else {
                    "REVOKED"
                },
                self.grant.focus,
                self.grant.reads_ok,
                self.grant.reads_denied,
                self.grant.counter,
                if self.has_draft() {
                    1
                } else {
                    0
                },
                self.editor_note,
                SYSTEM_TAB_IDS[self.system_tab.min(SYSTEM_TAB_IDS.len() - 1)],
                self.pending_effect_id()
            );
        }
        changed
    }
}

struct DesktopFs<'a> {
    desktop: &'a mut Desktop,
}

impl TerminalFs for DesktopFs<'_> {
    fn list(&mut self) -> Vec<String> {
        self.desktop
            .fs_list()
            .into_iter()
            .map(|info| info.name)
            .collect()
    }

    fn read(&mut self, name: &str) -> Result<String, &'static str> {
        match self.desktop.fs_read_result(name) {
            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err("not_found") => Err("not found"),
            Err("reserved_name") => Err("reserved name"),
            Err("invalid_name") => Err("invalid name"),
            Err(_) => Err("file corrupted"),
        }
    }

    fn write(&mut self, name: &str, content: &str) -> Result<(), &'static str> {
        self.desktop.fs_write(name, content.as_bytes())
    }

    fn snapshot_save(&mut self, name: &str, _ticks: u64) -> Result<String, String> {
        match self.desktop.save_snapshot(name) {
            Ok(info) => Ok(format!(
                "snapshot saved: name={} bytes={} chunks={}",
                info.name, info.bytes, info.chunks
            )),
            Err(reason) => Err(reason),
        }
    }

    fn snapshot_list(&mut self) -> Result<String, String> {
        self.desktop.refresh_snapshots();
        Ok(self.desktop.format_snapshot_list())
    }

    fn snapshot_restore(&mut self, name: &str, _ticks: u64) -> Result<String, String> {
        self.desktop.propose_snapshot_restore(name)?;
        Ok(String::from("restore proposed; awaiting approval"))
    }

    fn snapshot_delete(&mut self, name: &str, _ticks: u64) -> Result<String, String> {
        self.desktop.delete_snapshot(name)?;
        Ok(format!("snapshot deleted: name={name}"))
    }

    fn apps(&mut self) -> Option<String> {
        Some(self.desktop.apps_terminal_listing())
    }
}

// ---------------------------------------------------------------------------
// Clean minimal Rune CPU renderer.
// ---------------------------------------------------------------------------

fn rect_inst(bounds: [f32; 4], fill: [f32; 4], radius: f32) -> Instance {
    Instance {
        rect: bounds,
        radii: [radius; 4],
        fill,
        border: [0.0; 4],
        params: [0.0, KIND_RECT, 0.0, 1.0],
        uv: [0.0; 4],
        clip: NO_CLIP,
        fade: [0; 4],
    }
}

fn glyph_inst(quad: &GlyphQuad, fill: [f32; 4]) -> Instance {
    let uv = quad.atlas_uv();
    Instance {
        rect: quad.rect,
        radii: [quad.lcd as u8 as f32, 0.0, 0.0, 0.0],
        fill,
        border: [0.0; 4],
        params: [0.0, KIND_GLYPH, quad.atlas_page() as f32, 1.0],
        uv: [uv[0], uv[1], 0.0, 0.0],
        clip: NO_CLIP,
        fade: [0; 4],
    }
}

fn push_rect(instances: &mut Vec<Instance>, rect: [f32; 4], fill: [f32; 4], radius: f32) {
    if rect[2] > 0.0 && rect[3] > 0.0 {
        instances.push(rect_inst(rect, fill, radius));
    }
}

fn push_card(
    instances: &mut Vec<Instance>,
    rect: [f32; 4],
    fill: [f32; 4],
    border: [f32; 4],
    radius: f32,
) {
    push_rect(instances, rect, border, radius);
    if rect[2] > 2.0 && rect[3] > 2.0 {
        push_rect(
            instances,
            [rect[0] + 1.0, rect[1] + 1.0, rect[2] - 2.0, rect[3] - 2.0],
            fill,
            (radius - 1.0).max(0.0),
        );
    }
}

fn draw_text(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    content: &str,
    size: f32,
    weight: f32,
    x: f32,
    y: f32,
    max_width: f32,
    fill: [f32; 4],
) -> usize {
    if content.is_empty() || max_width <= 0.0 {
        return 0;
    }
    let style = TextStyle::new(size, weight);
    let layout = text.layout_rich(content, &[], style, 1.0, Some(max_width.max(8.0)));
    let mut quads: Vec<GlyphQuad> = Vec::new();
    text.glyphs_for_layout(&layout, 1.0, [x, y], false, &mut quads);
    let mut count = 0usize;
    for quad in &quads {
        if quad.outline.is_none() && quad.rect[2] > 0.0 && quad.rect[3] > 0.0 {
            instances.push(glyph_inst(quad, fill));
            count += 1;
        }
    }
    count
}

fn text_width(text: &mut TextSystem, content: &str, size: f32, weight: f32) -> f32 {
    text.measure(content, TextStyle::new(size, weight), 1.0).0
}

fn draw_text_right(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    content: &str,
    size: f32,
    weight: f32,
    right: f32,
    y: f32,
    max_width: f32,
    fill: [f32; 4],
) -> usize {
    let width = text_width(text, content, size, weight);
    let x = (right - width).max(right - max_width);
    draw_text(
        text, instances, content, size, weight, x, y, max_width, fill,
    )
}

fn draw_text_centered(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    content: &str,
    size: f32,
    weight: f32,
    center: f32,
    y: f32,
    max_width: f32,
    fill: [f32; 4],
) -> usize {
    let width = text_width(text, content, size, weight);
    let x = center - width * 0.5;
    draw_text(
        text,
        instances,
        content,
        size,
        weight,
        x.max(center - max_width * 0.5),
        y,
        max_width,
        fill,
    )
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in value.chars().take(max_chars) {
        out.push(ch);
    }
    if value.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn truncate_to_width(
    text: &mut TextSystem,
    content: &str,
    size: f32,
    weight: f32,
    max_width: f32,
) -> String {
    if max_width <= 0.0 {
        return String::new();
    }
    if text_width(text, content, size, weight) <= max_width {
        return content.to_string();
    }
    let chars: Vec<char> = content.chars().collect();
    let mut low = 0usize;
    let mut high = chars.len();
    while low < high {
        let mid = (low + high + 1) / 2;
        let mut candidate: String = chars[..mid].iter().collect();
        candidate.push('…');
        if text_width(text, &candidate, size, weight) <= max_width {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let mut out: String = chars[..low].iter().collect();
    out.push('…');
    out
}

fn format_file_size(bytes: u32) -> String {
    let bytes = bytes as u64;
    if bytes < 10_000 {
        format!("{bytes} B")
    } else if bytes < 1_000_000 {
        let kib = (bytes + 512) / 1024;
        format!("{kib}K")
    } else {
        let tenths = (bytes * 10 + 524_288) / 1_048_576;
        format!("{}.{}M", tenths / 10, tenths % 10)
    }
}

fn wrap_spans(line: &str, max_chars: usize) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    if line.is_empty() {
        spans.push((0, 0));
        return spans;
    }
    let limit = max_chars.max(8);
    let mut start = 0usize;
    while start < line.len() {
        let remaining = &line[start..];
        let mut count = 0usize;
        let mut cut = remaining.len();
        let mut last_space: Option<usize> = None;
        for (index, ch) in remaining.char_indices() {
            if count >= limit {
                cut = index;
                break;
            }
            if ch == ' ' {
                last_space = Some(index);
            }
            count += 1;
        }
        if cut < remaining.len() {
            if let Some(space) = last_space {
                if space > 0 {
                    cut = space;
                }
            }
            if cut == 0 {
                let mut inner = 0usize;
                for (index, _) in remaining.char_indices() {
                    if inner >= limit {
                        cut = index;
                        break;
                    }
                    inner += 1;
                }
            }
        }
        spans.push((start, start + cut));
        let mut next = start + cut;
        if next < line.len() && line.as_bytes()[next] == b' ' {
            next += 1;
        }
        if next <= start {
            next = start + 1;
        }
        start = next;
    }
    spans
}

#[allow(clippy::too_many_arguments)]
fn draw_wrapped_lines(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    content: &str,
    size: f32,
    weight: f32,
    x: f32,
    y: f32,
    max_width: f32,
    line_height: f32,
    max_lines: usize,
    fill: [f32; 4],
) -> usize {
    let max_chars = ((max_width / (size * 0.54)).floor() as usize).clamp(8, 90);
    let mut glyphs = 0usize;
    let mut row = 0usize;
    for logical in content.split('\n') {
        if row >= max_lines {
            break;
        }
        if logical.is_empty() {
            row += 1;
            continue;
        }
        for (start, end) in wrap_spans(logical, max_chars) {
            if row >= max_lines {
                break;
            }
            let piece = &logical[start..end];
            glyphs += draw_text(
                text,
                instances,
                piece,
                size,
                weight,
                x,
                y + row as f32 * line_height,
                max_width,
                fill,
            );
            row += 1;
        }
    }
    glyphs
}

fn hit(rect: [f32; 4], x: f32, y: f32) -> bool {
    x >= rect[0] && x <= rect[0] + rect[2] && y >= rect[1] && y <= rect[1] + rect[3]
}

fn desktop_icon_rect(index: usize) -> [f32; 4] {
    let col = index % 2;
    let row = index / 2;
    [
        14.0 + col as f32 * 48.0,
        42.0 + row as f32 * 68.0,
        38.0,
        38.0,
    ]
}

fn dock_icon_rect(index: usize) -> [f32; 4] {
    [176.0 + index as f32 * 37.0, 333.0, 28.0, 28.0]
}

fn home_card_rect(body: [f32; 4], index: usize) -> [f32; 4] {
    let col = index % 2;
    let row = index / 2;
    let w = (body[2] - 10.0) / 2.0;
    [
        body[0] + col as f32 * (w + 10.0),
        body[1] + 74.0 + row as f32 * 70.0,
        w,
        62.0,
    ]
}

fn effect_modal_button_rects() -> [[f32; 4]; 2] {
    [
        [EFFECT_CARD[0] + 98.0, EFFECT_CARD[1] + 202.0, 120.0, 28.0],
        [EFFECT_CARD[0] + 230.0, EFFECT_CARD[1] + 202.0, 120.0, 28.0],
    ]
}

fn system_tab_rects(body: [f32; 4]) -> [[f32; 4]; 5] {
    let gap = 4.0;
    let width = (body[2] - gap * 4.0) / 5.0;
    [
        [body[0], body[1], width, SYSTEM_TAB_H],
        [body[0] + (width + gap), body[1], width, SYSTEM_TAB_H],
        [body[0] + 2.0 * (width + gap), body[1], width, SYSTEM_TAB_H],
        [body[0] + 3.0 * (width + gap), body[1], width, SYSTEM_TAB_H],
        [body[0] + 4.0 * (width + gap), body[1], width, SYSTEM_TAB_H],
    ]
}

fn draft_button_rect(body: [f32; 4]) -> [f32; 4] {
    [body[0] + 12.0, body[1] + 104.0, 136.0, 28.0]
}

fn settings_toggle_rect(body: [f32; 4]) -> [f32; 4] {
    [body[0] + 12.0, body[1] + 16.0, body[2] - 24.0, 42.0]
}

fn grant_button_rects(body: [f32; 4]) -> [[f32; 4]; 3] {
    let y = body[1] + 128.0;
    let x = body[0] + 16.0;
    let width = (body[2] - 32.0 - 16.0) / 3.0;
    [
        [x, y, width, 30.0],
        [x + width + 8.0, y, width, 30.0],
        [x + 2.0 * (width + 8.0), y, width, 30.0],
    ]
}

const fn rgb(hex: u32) -> [f32; 4] {
    [
        ((hex >> 16) & 0xFF) as f32 / 255.0,
        ((hex >> 8) & 0xFF) as f32 / 255.0,
        (hex & 0xFF) as f32 / 255.0,
        1.0,
    ]
}

fn app_icon_colors(app: App) -> ([f32; 4], [f32; 4]) {
    match app {
        App::Home => (rgb(0x2563EB), rgb(0xFFFFFF)),
        App::Notes => (rgb(0xF2C14E), rgb(0x3F2D08)),
        App::Files => (rgb(0x1E75B8), rgb(0xFFFFFF)),
        App::Terminal => (rgb(0x1F2630), rgb(0xF2F5F8)),
        App::Draft => (rgb(0xE08A3E), rgb(0x2E1A05)),
        App::Settings => (rgb(0x56667C), rgb(0xFFFFFF)),
        App::System => (rgb(0x5B4BD6), rgb(0xFFFFFF)),
        App::Grant => (rgb(0xC13A4C), rgb(0xFFFFFF)),
    }
}

fn app_monogram(app: App) -> &'static str {
    match app {
        App::Home => "H",
        App::Notes => "N",
        App::Files => "F",
        App::Terminal => ">_",
        App::Draft => "D",
        App::Settings => "S",
        App::System => "i",
        App::Grant => "G",
    }
}

fn draw_app_icon(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    app: App,
    rect: [f32; 4],
) -> usize {
    let (bg, fg) = app_icon_colors(app);
    let radius = if rect[2] >= 36.0 { 9.0 } else { 7.0 };
    let size = if rect[2] >= 36.0 { 13.0 } else { 10.0 };
    push_card(instances, rect, bg, bg, radius);
    draw_text_centered(
        text,
        instances,
        app_monogram(app),
        size,
        700.0,
        rect[0] + rect[2] / 2.0,
        rect[1] + (rect[3] - size) / 2.0 - 0.5,
        rect[2] - 4.0,
        fg,
    )
}

fn notes_scroll_start(selected: usize, total: usize) -> usize {
    if total <= 8 || selected < 8 {
        0
    } else {
        selected + 1 - 8
    }
}

fn files_scroll_start(selected: usize, total: usize) -> usize {
    if total <= 8 || selected < 8 {
        0
    } else {
        selected + 1 - 8
    }
}

struct Renderer {
    text: TextSystem,
    images: ImageAtlas,
    painter: CpuPainter,
}

impl Renderer {
    fn new() -> Self {
        let mut text = TextSystem::with_config(
            FontConfig::new()
                .families("Inter", "Inter")
                .bundled_fonts(true)
                .system_fonts(false),
        );
        text.set_font_smoothing(FontSmoothing::Windfoil);
        attach_text(&mut text.atlas);
        Self {
            text,
            images: ImageAtlas::default(),
            painter: CpuPainter::new(1),
        }
    }

    fn render(&mut self, desktop: &Desktop, bytes: &mut [u8]) -> Result<usize, &'static str> {
        let th = desktop.palette();
        let mut instances: Vec<Instance> = Vec::with_capacity(2048);
        let mut glyphs = 0usize;

        // Desktop wallpaper: soft sky with flat cloud banks (no gradients).
        push_rect(
            &mut instances,
            [0.0, 0.0, WIDTH as f32, HEIGHT as f32],
            th.canvas,
            0.0,
        );
        push_rect(
            &mut instances,
            [-40.0, 232.0, 720.0, 190.0],
            th.sky_haze,
            95.0,
        );
        push_rect(
            &mut instances,
            [-80.0, 244.0, 330.0, 160.0],
            th.sky_cloud,
            80.0,
        );
        push_rect(
            &mut instances,
            [150.0, 294.0, 340.0, 110.0],
            th.sky_cloud,
            55.0,
        );
        push_rect(
            &mut instances,
            [372.0, 226.0, 340.0, 168.0],
            th.sky_cloud,
            84.0,
        );
        push_rect(
            &mut instances,
            [18.0, 190.0, 176.0, 60.0],
            th.sky_cloud,
            30.0,
        );
        push_rect(
            &mut instances,
            [452.0, 188.0, 170.0, 54.0],
            th.sky_cloud,
            27.0,
        );

        if !desktop.locked {
            // Desktop icons (two columns on the left).
            for (index, app) in DESKTOP_APPS.iter().enumerate() {
                let rect = desktop_icon_rect(index);
                glyphs += draw_app_icon(&mut self.text, &mut instances, *app, rect);
                glyphs += draw_text_centered(
                    &mut self.text,
                    &mut instances,
                    app.label(),
                    9.0,
                    600.0,
                    rect[0] + rect[2] / 2.0,
                    rect[1] + rect[3] + 4.0,
                    48.0,
                    th.ink,
                );
            }

            // Windows, back to front.
            for (index, window) in desktop.windows.iter().enumerate() {
                let active = index + 1 == desktop.windows.len();
                let border = if active { th.border_strong } else { th.border };
                push_card(
                    &mut instances,
                    [window.x, window.y, window.w, window.h],
                    th.surface,
                    border,
                    12.0,
                );
                push_rect(
                    &mut instances,
                    [
                        window.x + 1.0,
                        window.y + 1.0,
                        window.w - 2.0,
                        WINDOW_TITLE_H - 1.0,
                    ],
                    th.window_bar,
                    11.0,
                );
                push_rect(
                    &mut instances,
                    [
                        window.x + 1.0,
                        window.y + WINDOW_TITLE_H - 1.0,
                        window.w - 2.0,
                        1.0,
                    ],
                    th.border,
                    0.0,
                );
                let dots = if active {
                    [
                        [0.996, 0.373, 0.341, 1.0],
                        [0.996, 0.737, 0.180, 1.0],
                        [0.157, 0.784, 0.251, 1.0],
                    ]
                } else {
                    [th.border_strong; 3]
                };
                push_rect(
                    &mut instances,
                    [window.x + 12.0, window.y + 8.5, 9.0, 9.0],
                    dots[0],
                    4.5,
                );
                push_rect(
                    &mut instances,
                    [window.x + 27.0, window.y + 8.5, 9.0, 9.0],
                    dots[1],
                    4.5,
                );
                push_rect(
                    &mut instances,
                    [window.x + 42.0, window.y + 8.5, 9.0, 9.0],
                    dots[2],
                    4.5,
                );
                glyphs += draw_text_centered(
                    &mut self.text,
                    &mut instances,
                    window.app.label(),
                    11.0,
                    600.0,
                    window.x + window.w / 2.0,
                    window.y + 7.0,
                    window.w - 120.0,
                    if active { th.ink } else { th.ink_muted },
                );
                let body = window.body_rect();
                glyphs += render_app(
                    &mut self.text,
                    &mut instances,
                    desktop,
                    &th,
                    window.app,
                    body,
                );
            }

            // Translucent dock centered above the protected band.
            push_card(
                &mut instances,
                [159.0, DOCK_Y, 322.0, DOCK_H],
                th.dock_bg,
                th.border,
                16.0,
            );
            for (index, app) in APPS.iter().enumerate() {
                let rect = dock_icon_rect(index);
                glyphs += draw_app_icon(&mut self.text, &mut instances, *app, rect);
                let running = desktop.windows.iter().any(|w| w.app == *app);
                let minimized = desktop.minimized.iter().any(|entry| entry == app);
                if running || minimized {
                    let dot = if running && desktop.app == *app {
                        th.accent
                    } else {
                        th.border_strong
                    };
                    push_rect(
                        &mut instances,
                        [
                            rect[0] + rect[2] / 2.0 - 2.0,
                            DOCK_Y + DOCK_H - 7.0,
                            4.0,
                            2.5,
                        ],
                        dot,
                        1.25,
                    );
                }
            }

            // Top menu bar with centered workspace pill and right status cluster.
            push_rect(
                &mut instances,
                [0.0, 0.0, WIDTH as f32, MENU_H],
                th.menu_bar,
                0.0,
            );
            push_rect(
                &mut instances,
                [0.0, MENU_H - 1.0, WIDTH as f32, 1.0],
                th.border,
                0.0,
            );
            glyphs += draw_text(
                &mut self.text,
                &mut instances,
                "AuxOS",
                12.0,
                700.0,
                14.0,
                4.5,
                46.0,
                th.ink,
            );
            glyphs += draw_text(
                &mut self.text,
                &mut instances,
                desktop.app.label(),
                10.5,
                600.0,
                58.0,
                6.0,
                58.0,
                th.ink_muted,
            );
            glyphs += draw_text(
                &mut self.text,
                &mut instances,
                "File  Edit  View  Window  Help",
                8.5,
                500.0,
                122.0,
                7.5,
                128.0,
                th.ink_muted,
            );
            let pill = format!(
                "{} notes · {} files",
                desktop.notes.len(),
                desktop.files.len()
            );
            let pill_width = (text_width(&mut self.text, &pill, 8.5, 500.0) + 36.0).max(116.0);
            let pill_x = 320.0 - pill_width / 2.0;
            push_card(
                &mut instances,
                [pill_x, 3.0, pill_width, 18.0],
                th.surface,
                th.border,
                9.0,
            );
            push_rect(
                &mut instances,
                [pill_x + 10.0, 9.5, 5.0, 5.0],
                th.accent,
                2.5,
            );
            glyphs += draw_text(
                &mut self.text,
                &mut instances,
                &pill,
                8.5,
                500.0,
                pill_x + 21.0,
                7.0,
                pill_width - 28.0,
                th.ink,
            );
            let dot = if desktop.is_persistent() {
                th.success_ink
            } else {
                th.ink_subtle
            };
            push_rect(&mut instances, [556.0, 9.5, 5.0, 5.0], dot, 2.5);
            glyphs += draw_text_right(
                &mut self.text,
                &mut instances,
                "AuxFS",
                9.0,
                500.0,
                594.0,
                7.5,
                34.0,
                th.ink_muted,
            );
            let minutes = (desktop.now_ms / 60_000) % 24;
            let seconds = (desktop.now_ms / 1_000) % 60;
            let clock = format!("{:02}:{:02}", minutes, seconds);
            glyphs += draw_text_right(
                &mut self.text,
                &mut instances,
                &clock,
                10.0,
                600.0,
                632.0,
                6.5,
                40.0,
                th.ink,
            );

            push_card(
                &mut instances,
                APPS_BUTTON_RECT,
                if desktop.apps_open {
                    th.accent_soft
                } else {
                    th.surface_muted
                },
                if desktop.apps_open {
                    th.accent
                } else {
                    th.border
                },
                6.0,
            );
            glyphs += draw_text_centered(
                &mut self.text,
                &mut instances,
                "Apps",
                8.5,
                600.0,
                APPS_BUTTON_RECT[0] + APPS_BUTTON_RECT[2] / 2.0,
                APPS_BUTTON_RECT[1] + 4.5,
                APPS_BUTTON_RECT[2] - 6.0,
                if desktop.apps_open { th.accent } else { th.ink },
            );
            push_card(
                &mut instances,
                NET_CHIP_RECT,
                th.surface_muted,
                th.border_strong,
                9.0,
            );
            push_rect(
                &mut instances,
                [NET_CHIP_RECT[0] + 6.0, 9.5, 5.0, 5.0],
                th.ink_muted,
                2.5,
            );
            glyphs += draw_text(
                &mut self.text,
                &mut instances,
                "Net off",
                8.0,
                600.0,
                NET_CHIP_RECT[0] + 14.0,
                7.0,
                NET_CHIP_RECT[2] - 16.0,
                th.ink,
            );
            if desktop.apps_open {
                glyphs += render_apps_overlay(&mut self.text, &mut instances, desktop, &th);
            }

            glyphs += render_effect_modal(&mut self.text, &mut instances, desktop, &th);

            // Flat arrow pointer, always below the system-owned band.
            if desktop.mouse_seen && desktop.mouse_active_ms != 0 {
                let mx = desktop.mouse_x as f32;
                let my = desktop.mouse_y as f32;
                for row in 0..11 {
                    let width = 1.0 + row as f32 * 0.85;
                    push_rect(
                        &mut instances,
                        [mx - 1.0, my - 1.0 + row as f32, width + 2.0, 1.5],
                        th.surface,
                        0.0,
                    );
                }
                for row in 0..10 {
                    let width = 1.0 + row as f32 * 0.85;
                    push_rect(
                        &mut instances,
                        [mx, my + row as f32, width, 1.2],
                        th.ink,
                        0.0,
                    );
                }
                push_rect(
                    &mut instances,
                    [mx + 3.6, my + 9.3, 4.4, 6.4],
                    th.surface,
                    0.0,
                );
                push_rect(&mut instances, [mx + 4.4, my + 10.1, 2.6, 4.9], th.ink, 0.0);
            }
        } else {
            glyphs += render_lock_screen(&mut self.text, &mut instances, desktop, &th);
        }

        // System-owned slim protected approval band.
        push_rect(
            &mut instances,
            [0.0, PROTECTED_Y, WIDTH as f32, HEIGHT as f32 - PROTECTED_Y],
            th.protected_bg,
            0.0,
        );
        push_rect(
            &mut instances,
            [0.0, PROTECTED_Y, WIDTH as f32, 1.0],
            th.protected_border,
            0.0,
        );
        glyphs += draw_text(
            &mut self.text,
            &mut instances,
            "SYSTEM APPROVAL",
            9.0,
            700.0,
            14.0,
            PROTECTED_Y + 9.0,
            110.0,
            th.protected_ink,
        );
        glyphs += draw_text(
            &mut self.text,
            &mut instances,
            "Hardware-trusted input only · synthetic approval rejected",
            9.0,
            400.0,
            112.0,
            PROTECTED_Y + 9.0,
            380.0,
            th.protected_ink,
        );
        glyphs += draw_text_right(
            &mut self.text,
            &mut instances,
            "Preview",
            9.0,
            500.0,
            626.0,
            PROTECTED_Y + 9.0,
            70.0,
            th.protected_ink,
        );

        if glyphs == 0 || instances.len() > 4096 {
            return Err("paint_bound");
        }
        let _fill = self.painter.fill_masks(&mut self.text.atlas);
        let scene = Scene::new(
            &instances,
            &self.text.atlas,
            &self.images,
            (WIDTH, HEIGHT),
            th.canvas,
        )
        .lcd(false)
        .srgb_blend(true)
        .font_smoothing(FontSmoothing::Windfoil);
        if scene.needs_gpu().is_some() {
            return Err("scene_needs_gpu");
        }
        self.painter.forget();
        let painted = self
            .painter
            .paint(&scene, &mut Target::new(bytes, WIDTH, HEIGHT))
            .map_err(|_| "paint_failed")?;
        if painted.size != (WIDTH, HEIGHT) {
            return Err("painted_size");
        }
        Ok(instances.len())
    }
}

fn lock_error_text(code: &str) -> &'static str {
    match code {
        "too_short" => "Passphrase must be at least 8 characters",
        "too_long" => "Passphrase is too long",
        "mismatch" => "Passphrases do not match",
        "non_ascii" => "Use printable ASCII characters",
        "bad_passphrase" => "Incorrect passphrase",
        "auth_corrupt" => "Auth record is corrupt; workspace locked",
        "no_entropy" => "Kernel entropy unavailable; workspace cannot be created",
        "auth_create_failed" => "Could not create auth record",
        "auth_write_failed" => "Could not save auth record",
        "session_error" => "Session transition failed",
        _ => "Unlock failed",
    }
}

fn lock_mask(len: usize, focused: bool) -> String {
    const MAX_VISIBLE: usize = 28;
    let mut out = String::new();
    for _ in 0..len.min(MAX_VISIBLE) {
        out.push('*');
    }
    if focused {
        out.push('|');
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_lock_field(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    th: &Palette,
    rect: [f32; 4],
    value_len: usize,
    focused: bool,
    placeholder: &str,
) -> usize {
    push_card(
        instances,
        rect,
        if focused {
            th.accent_soft
        } else {
            th.surface_muted
        },
        if focused { th.accent } else { th.border },
        7.0,
    );
    let mut glyphs = 0usize;
    if value_len == 0 {
        glyphs += draw_text(
            text,
            instances,
            placeholder,
            10.0,
            400.0,
            rect[0] + 12.0,
            rect[1] + 10.0,
            rect[2] - 24.0,
            th.ink_subtle,
        );
    } else {
        let masked = lock_mask(value_len, focused);
        glyphs += draw_text(
            text,
            instances,
            &masked,
            12.0,
            600.0,
            rect[0] + 12.0,
            rect[1] + 8.0,
            rect[2] - 24.0,
            th.ink,
        );
    }
    glyphs
}

fn render_lock_screen(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
) -> usize {
    let card = LOCK_CARD;
    let (x, y, w) = (card[0], card[1], card[2]);
    let center = x + w / 2.0;
    let mut glyphs = 0usize;

    push_card(instances, card, th.surface, th.border_strong, 16.0);
    glyphs += draw_text_centered(
        text,
        instances,
        "AuxOS",
        22.0,
        700.0,
        center,
        y + 20.0,
        w - 40.0,
        th.ink,
    );
    let subtitle = match desktop.lock_mode {
        LockMode::Setup => "Create passphrase",
        LockMode::Unlock => "Unlock workspace",
    };
    glyphs += draw_text_centered(
        text,
        instances,
        subtitle,
        10.5,
        500.0,
        center,
        y + 52.0,
        w - 48.0,
        th.ink_muted,
    );
    push_rect(
        instances,
        [x + 28.0, y + 74.0, w - 56.0, 1.0],
        th.border,
        0.0,
    );

    let pass_rect = [x + 20.0, y + 95.0, w - 40.0, 30.0];
    let confirm_rect = match desktop.lock_mode {
        LockMode::Setup => [x + 20.0, y + 148.0, w - 40.0, 30.0],
        LockMode::Unlock => [0.0; 4],
    };
    let error_y = y + 185.0;
    let button_rect = [x + 20.0, y + 197.0, w - 40.0, 32.0];
    let hint_y = y + 242.0;
    let pass_focused = desktop.lock_field == LockField::Pass;
    glyphs += draw_text(
        text,
        instances,
        "Passphrase",
        8.5,
        600.0,
        pass_rect[0] + 2.0,
        pass_rect[1] - 11.0,
        pass_rect[2],
        th.ink_muted,
    );
    glyphs += draw_lock_field(
        text,
        instances,
        th,
        pass_rect,
        desktop.pass_input.len(),
        pass_focused,
        "Enter passphrase",
    );
    if desktop.lock_mode == LockMode::Setup {
        let confirm_focused = desktop.lock_field == LockField::Confirm;
        glyphs += draw_text(
            text,
            instances,
            "Confirm passphrase",
            8.5,
            600.0,
            confirm_rect[0] + 2.0,
            confirm_rect[1] - 11.0,
            confirm_rect[2],
            th.ink_muted,
        );
        glyphs += draw_lock_field(
            text,
            instances,
            th,
            confirm_rect,
            desktop.confirm_input.len(),
            confirm_focused,
            "Repeat passphrase",
        );
    }
    let error_text = if desktop.auth_corrupt {
        String::from(lock_error_text("auth_corrupt"))
    } else if desktop.lock_mode == LockMode::Unlock && desktop.session.is_locked_out() {
        let secs = desktop.session.lockout_remaining_ms().saturating_add(999) / 1000;
        format!("Too many attempts · wait {secs}s")
    } else if let Some(code) = desktop.lock_error {
        String::from(lock_error_text(code))
    } else {
        String::new()
    };
    if !error_text.is_empty() {
        glyphs += draw_text_centered(
            text,
            instances,
            &error_text,
            8.5,
            600.0,
            center,
            error_y,
            w - 44.0,
            th.danger_ink,
        );
    }
    let button_label = match desktop.lock_mode {
        LockMode::Setup => "Set passphrase",
        LockMode::Unlock => "Unlock",
    };
    push_card(instances, button_rect, th.accent, th.accent, 8.0);
    glyphs += draw_text_centered(
        text,
        instances,
        button_label,
        10.5,
        650.0,
        button_rect[0] + button_rect[2] / 2.0,
        button_rect[1] + 9.0,
        button_rect[2] - 24.0,
        th.accent_on,
    );
    let hint = match desktop.lock_mode {
        LockMode::Setup => "Type · Tab: next field · Enter: set · Esc: clear",
        LockMode::Unlock => "Type · Enter: unlock · Esc: clear",
    };
    glyphs += draw_text_centered(
        text,
        instances,
        hint,
        8.5,
        400.0,
        center,
        hint_y,
        w - 36.0,
        th.ink_subtle,
    );
    glyphs
}

fn render_app(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    app: App,
    body: [f32; 4],
) -> usize {
    match app {
        App::Home => render_home(text, instances, desktop, th, body),
        App::Notes => render_notes(text, instances, desktop, th, body),
        App::Files => render_files(text, instances, desktop, th, body),
        App::Terminal => render_terminal(text, instances, desktop, th, body),
        App::Draft => render_draft(text, instances, desktop, th, body),
        App::Settings => render_settings(text, instances, desktop, th, body),
        App::System => render_system(text, instances, desktop, th, body),
        App::Grant => render_grant(text, instances, desktop, th, body),
    }
}

fn render_home(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    push_card(instances, [bx, by, bw, 66.0], th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Local workspace",
        17.0,
        650.0,
        bx + 14.0,
        by + 10.0,
        260.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        "A clean, capability-isolated preview. Everything stays on this VM.",
        10.0,
        400.0,
        bx + 14.0,
        by + 37.0,
        bw - 28.0,
        th.ink_muted,
    );
    let badge_fill = if desktop.is_persistent() {
        th.success_bg
    } else {
        th.surface_muted
    };
    let badge_ink = if desktop.is_persistent() {
        th.success_ink
    } else {
        th.ink_muted
    };
    push_rect(
        instances,
        [bx + bw - 92.0, by + 12.0, 80.0, 20.0],
        badge_fill,
        10.0,
    );
    glyphs += draw_text_centered(
        text,
        instances,
        if desktop.is_persistent() {
            "On disk"
        } else {
            "In memory"
        },
        9.0,
        600.0,
        bx + bw - 52.0,
        by + 17.0,
        72.0,
        badge_ink,
    );
    let cards = [
        ("Notes", "Write notes that survive reboot"),
        ("Terminal", "Run offline workspace commands"),
        ("Draft", "Collect notes into a local draft"),
        ("Grant", "Revoke access in a live demo"),
    ];
    for (index, (title, desc)) in cards.iter().enumerate() {
        let rect = home_card_rect(body, index);
        let focused = desktop.app_focus == index;
        let tint = th.card_tints[index.min(3)];
        push_card(
            instances,
            rect,
            if focused { th.accent_soft } else { tint },
            if focused { th.accent } else { th.border },
            10.0,
        );
        glyphs += draw_text(
            text,
            instances,
            title,
            13.0,
            600.0,
            rect[0] + 12.0,
            rect[1] + 11.0,
            rect[2] - 24.0,
            if focused { th.accent } else { th.ink },
        );
        glyphs += draw_text(
            text,
            instances,
            desc,
            9.5,
            400.0,
            rect[0] + 12.0,
            rect[1] + 34.0,
            rect[2] - 24.0,
            th.ink_muted,
        );
    }
    glyphs += draw_text(
        text,
        instances,
        &format!(
            "{} notes · {} files",
            desktop.notes.len(),
            desktop.files.len()
        ),
        9.0,
        400.0,
        bx,
        by + bh - 12.0,
        bw,
        th.ink_subtle,
    );
    glyphs
}

fn render_notes(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    push_card(
        instances,
        [bx, by, 118.0, bh],
        th.surface_muted,
        th.border,
        8.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "Notes",
        9.5,
        600.0,
        bx + 12.0,
        by + 11.0,
        94.0,
        th.ink_muted,
    );
    let start = notes_scroll_start(desktop.note_index, desktop.notes.len());
    for row in 0..8 {
        let index = start + row;
        let Some(name) = desktop.notes.get(index) else {
            break;
        };
        let y = by + 28.0 + row as f32 * 24.0;
        let active = index == desktop.note_index;
        if active {
            push_rect(instances, [bx + 6.0, y, 106.0, 22.0], th.accent_soft, 4.0);
        }
        glyphs += draw_text(
            text,
            instances,
            &truncate(name, 12),
            9.5,
            if active { 600.0 } else { 400.0 },
            bx + 14.0,
            y + 5.0,
            94.0,
            if active { th.accent } else { th.ink_muted },
        );
    }
    let ex = bx + 126.0;
    let ew = bw - 126.0;
    push_card(instances, [ex, by, ew, bh], th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        &truncate(&desktop.editor_note, 22),
        11.0,
        600.0,
        ex + 14.0,
        by + 11.0,
        190.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        if desktop.editor_corrupt {
            "Corrupt file"
        } else if desktop.editor_dirty {
            "Editing…"
        } else {
            "Saved"
        },
        9.0,
        500.0,
        ex + ew - 14.0,
        by + 13.0,
        80.0,
        if desktop.editor_corrupt {
            th.danger_ink
        } else if desktop.editor_dirty {
            th.accent
        } else {
            th.success_ink
        },
    );
    push_rect(
        instances,
        [ex + 14.0, by + 32.0, ew - 28.0, 1.0],
        th.border,
        0.0,
    );
    if desktop.editor_corrupt {
        glyphs += draw_text(
            text,
            instances,
            "Workspace file corrupted",
            11.5,
            600.0,
            ex + 14.0,
            by + 54.0,
            ew - 28.0,
            th.danger_ink,
        );
        glyphs += draw_text(
            text,
            instances,
            "Autosave and save are blocked. Select another note.",
            9.0,
            400.0,
            ex + 14.0,
            by + 76.0,
            ew - 28.0,
            th.ink_muted,
        );
    } else {
        let content = desktop.editor.as_str();
        let cursor = desktop.editor.cursor();
        let size = 10.5;
        let line_height = 15.0;
        let max_w = ew - 28.0;
        let max_cols = ((max_w / (size * 0.54)).floor() as usize).clamp(20, 70);
        let max_rows = (((bh - 44.0 - 24.0) / line_height).floor() as usize).clamp(3, 14);
        let mut rows: Vec<(usize, &str)> = Vec::new();
        let mut line_start = 0usize;
        for line in content.split('\n') {
            for (start, end) in wrap_spans(line, max_cols) {
                rows.push((line_start + start, &line[start..end]));
            }
            line_start += line.len() + 1;
        }
        if rows.is_empty() {
            rows.push((0, ""));
        }
        let mut cursor_row = rows.len() - 1;
        for (index, (start, row)) in rows.iter().enumerate() {
            if cursor >= *start && cursor <= start + row.len() {
                cursor_row = index;
                break;
            }
        }
        let first_row = if cursor_row >= max_rows {
            cursor_row + 1 - max_rows
        } else {
            0
        };
        for row_index in 0..max_rows {
            let Some((_, row)) = rows.get(first_row + row_index) else {
                break;
            };
            glyphs += draw_text(
                text,
                instances,
                row,
                size,
                400.0,
                ex + 14.0,
                by + 42.0 + row_index as f32 * line_height,
                max_w,
                th.ink,
            );
        }
        if let Some((row_start, row)) = rows.get(cursor_row) {
            let col = cursor.saturating_sub(*row_start).min(row.len());
            let width = text_width(text, &row[..col], size, 400.0);
            let row_y = by + 42.0 + cursor_row.saturating_sub(first_row) as f32 * line_height;
            push_rect(
                instances,
                [
                    (ex + 14.0 + width).min(ex + ew - 16.0),
                    row_y - 1.0,
                    1.5,
                    12.0,
                ],
                th.accent,
                0.5,
            );
        }
    }
    glyphs += draw_text(
        text,
        instances,
        if desktop.editor_corrupt {
            "Corrupt file read-only · Tab: next note · Esc: desktop"
        } else {
            "Tab: next note · Esc: desktop · autosave on"
        },
        8.5,
        400.0,
        ex + 14.0,
        by + bh - 13.0,
        ew - 28.0,
        th.ink_subtle,
    );
    glyphs
}

fn render_files(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    let pane_w = 190.0;
    push_card(
        instances,
        [bx, by, pane_w, bh],
        th.surface_muted,
        th.border,
        8.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "Workspace files",
        9.5,
        600.0,
        bx + 12.0,
        by + 11.0,
        pane_w - 24.0,
        th.ink_muted,
    );
    let start = files_scroll_start(desktop.file_index, desktop.files.len());
    for row in 0..8 {
        let index = start + row;
        let Some(file) = desktop.files.get(index) else {
            break;
        };
        let y = by + 28.0 + row as f32 * 24.0;
        let selected = index == desktop.file_index;
        if selected {
            push_rect(
                instances,
                [bx + 6.0, y, pane_w - 12.0, 22.0],
                th.accent_soft,
                4.0,
            );
        }
        let name_weight = if selected { 600.0 } else { 400.0 };
        let name = truncate_to_width(text, &file.name, 9.5, name_weight, 116.0);
        glyphs += draw_text(
            text,
            instances,
            &name,
            9.5,
            name_weight,
            bx + 12.0,
            y + 5.0,
            116.0,
            if selected { th.accent } else { th.ink },
        );
        glyphs += draw_text_right(
            text,
            instances,
            &format_file_size(file.size),
            8.5,
            400.0,
            bx + pane_w - 10.0,
            y + 6.0,
            44.0,
            th.ink_subtle,
        );
    }
    let px = bx + pane_w + 8.0;
    let pw = bw - pane_w - 8.0;
    push_card(instances, [px, by, pw, bh], th.surface, th.border, 8.0);
    if let Some(file) = desktop.files.get(desktop.file_index) {
        glyphs += draw_text(
            text,
            instances,
            &truncate(&file.name, 26),
            11.0,
            600.0,
            px + 14.0,
            by + 11.0,
            pw - 28.0,
            th.ink,
        );
        let age_s = desktop.now_ms.saturating_sub(file.updated_ticks) / 1000;
        glyphs += draw_text(
            text,
            instances,
            &format!("{} bytes · updated {}s ago", file.size, age_s),
            8.5,
            400.0,
            px + 14.0,
            by + 30.0,
            pw - 28.0,
            th.ink_subtle,
        );
        push_rect(
            instances,
            [px + 14.0, by + 46.0, pw - 28.0, 1.0],
            th.border,
            0.0,
        );
        let preview_result = desktop.fs_read_result(&file.name);
        let preview_rows = (((bh - 46.0 - 30.0) / 14.0).floor() as usize).clamp(2, 12);
        match preview_result {
            Ok(bytes) => {
                let preview = String::from_utf8_lossy(&bytes).into_owned();
                glyphs += draw_wrapped_lines(
                    text,
                    instances,
                    &preview,
                    9.5,
                    400.0,
                    px + 14.0,
                    by + 54.0,
                    pw - 28.0,
                    14.0,
                    preview_rows,
                    th.ink_muted,
                );
            }
            Err("not_found") => {
                glyphs += draw_text(
                    text,
                    instances,
                    "File not found",
                    10.0,
                    500.0,
                    px + 14.0,
                    by + 56.0,
                    pw - 28.0,
                    th.danger_ink,
                );
            }
            Err(_) => {
                glyphs += draw_text(
                    text,
                    instances,
                    "Workspace file corrupted",
                    10.0,
                    600.0,
                    px + 14.0,
                    by + 56.0,
                    pw - 28.0,
                    th.danger_ink,
                );
                glyphs += draw_text(
                    text,
                    instances,
                    "Preview unavailable; file left untouched.",
                    8.5,
                    400.0,
                    px + 14.0,
                    by + 76.0,
                    pw - 28.0,
                    th.ink_muted,
                );
            }
        }
        if file.name.ends_with(".md") {
            glyphs += draw_text(
                text,
                instances,
                "Enter: open in Notes",
                8.5,
                500.0,
                px + 14.0,
                by + bh - 13.0,
                pw - 28.0,
                th.accent,
            );
        }
    } else {
        glyphs += draw_text(
            text,
            instances,
            "No files yet",
            10.0,
            400.0,
            px + 14.0,
            by + 20.0,
            pw - 28.0,
            th.ink_subtle,
        );
    }
    glyphs
}

fn render_terminal(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    push_card(
        instances,
        [bx, by, bw, bh],
        th.surface_muted,
        th.border,
        8.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "AuxFS shell",
        9.5,
        600.0,
        bx + 14.0,
        by + 11.0,
        160.0,
        th.ink_muted,
    );
    push_rect(
        instances,
        [bx + 14.0, by + 28.0, bw - 28.0, 1.0],
        th.border,
        0.0,
    );
    let lines = desktop.terminal.lines();
    let visible_rows = (((bh - 42.0 - 58.0) / 15.0).floor() as usize).clamp(2, 12);
    let start = lines.len().saturating_sub(visible_rows);
    let mut row = 0usize;
    for line in lines.iter().skip(start) {
        glyphs += draw_text(
            text,
            instances,
            &truncate(line, 74),
            9.5,
            400.0,
            bx + 14.0,
            by + 38.0 + row as f32 * 15.0,
            bw - 28.0,
            if line.starts_with('>') {
                th.ink
            } else {
                th.ink_muted
            },
        );
        row += 1;
    }
    let prompt_y = (by + 42.0 + row as f32 * 15.0).min(by + bh - 42.0);
    glyphs += draw_text(
        text,
        instances,
        "~ %",
        9.5,
        600.0,
        bx + 14.0,
        prompt_y,
        28.0,
        th.accent,
    );
    let shown = truncate(&desktop.terminal_input, 68);
    glyphs += draw_text(
        text,
        instances,
        &shown,
        9.5,
        400.0,
        bx + 44.0,
        prompt_y,
        bw - 70.0,
        th.ink,
    );
    let width = text_width(text, &shown, 9.5, 400.0);
    push_rect(
        instances,
        [(bx + 44.0 + width).min(bx + bw - 18.0), prompt_y, 1.5, 12.0],
        th.accent,
        0.5,
    );
    glyphs += draw_text(
        text,
        instances,
        "help · ls · cat · write · echo · clear · snap · apps · uptime",
        8.5,
        400.0,
        bx + 14.0,
        by + bh - 13.0,
        bw - 28.0,
        th.ink_subtle,
    );
    glyphs
}

fn render_draft(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    push_card(
        instances,
        [bx, by, 160.0, bh],
        th.surface_muted,
        th.border,
        8.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "Local draft",
        11.0,
        600.0,
        bx + 14.0,
        by + 12.0,
        132.0,
        th.ink,
    );
    glyphs += draw_wrapped_lines(
        text,
        instances,
        "Propose markdown notes for draft.md. Deterministic and offline; requires approval.",
        9.0,
        400.0,
        bx + 12.0,
        by + 34.0,
        136.0,
        13.0,
        4,
        th.ink_muted,
    );
    let button = draft_button_rect(body);
    push_card(instances, button, th.accent, th.accent, 6.0);
    glyphs += draw_text_centered(
        text,
        instances,
        "Create draft",
        10.0,
        600.0,
        button[0] + button[2] / 2.0,
        button[1] + 8.0,
        124.0,
        th.accent_on,
    );
    let note_list = desktop
        .notes
        .iter()
        .filter(|name| *name != "draft.md")
        .take(4)
        .map(|name| format!("· {}", truncate(name, 15)))
        .collect::<Vec<String>>()
        .join("\n");
    glyphs += draw_wrapped_lines(
        text,
        instances,
        if note_list.is_empty() {
            "No notes available."
        } else {
            &note_list
        },
        9.0,
        400.0,
        bx + 12.0,
        by + 142.0,
        136.0,
        15.0,
        4,
        th.ink_muted,
    );
    glyphs += draw_text(
        text,
        instances,
        "Enter: propose · X: clear",
        8.5,
        400.0,
        bx + 12.0,
        by + bh - 13.0,
        140.0,
        th.ink_subtle,
    );
    let px = bx + 170.0;
    let pw = bw - 170.0;
    push_card(instances, [px, by, pw, bh], th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "draft.md",
        11.0,
        600.0,
        px + 14.0,
        by + 12.0,
        pw - 28.0,
        th.ink,
    );
    let pending = desktop.draft_proposal.as_ref();
    let (divider_y, content_y, rows) = if let Some(proposal) = pending {
        let row = [px + 12.0, by + 32.0, pw - 24.0, 20.0];
        push_rect(instances, row, th.accent_soft, 6.0);
        glyphs += draw_text(
            text,
            instances,
            &format!("Pending review · effect #{}", proposal.effect_id),
            8.5,
            600.0,
            px + 18.0,
            by + 37.0,
            pw - 36.0,
            th.accent,
        );
        (
            by + 56.0,
            by + 66.0,
            (((bh - 66.0) / 15.0).floor() as usize).clamp(2, 11),
        )
    } else {
        (
            by + 32.0,
            by + 42.0,
            (((bh - 44.0) / 15.0).floor() as usize).clamp(2, 12),
        )
    };
    push_rect(
        instances,
        [px + 14.0, divider_y, pw - 28.0, 1.0],
        th.border,
        0.0,
    );
    match desktop.assistant.draft() {
        Some(draft) => {
            let max_cols = (((pw - 28.0) / (9.5 * 0.54)).floor() as usize).clamp(8, 90);
            let total_rows: usize = draft
                .split('\n')
                .map(|line| wrap_spans(line, max_cols).len())
                .sum();
            if total_rows > rows {
                glyphs += draw_text_right(
                    text,
                    instances,
                    &format!("+{} more lines", total_rows - rows),
                    8.5,
                    400.0,
                    px + pw - 14.0,
                    by + 13.0,
                    120.0,
                    th.ink_subtle,
                );
            }
            glyphs += draw_wrapped_lines(
                text,
                instances,
                draft,
                9.5,
                400.0,
                px + 14.0,
                content_y,
                pw - 28.0,
                15.0,
                rows,
                th.ink_muted,
            );
        }
        None => {
            glyphs += draw_text(
                text,
                instances,
                if pending.is_some() {
                    "Proposed draft awaiting approval."
                } else {
                    "No draft yet."
                },
                10.0,
                500.0,
                px + 14.0,
                content_y + 4.0,
                pw - 28.0,
                th.ink_subtle,
            );
            if pending.is_none() {
                glyphs += draw_text(
                    text,
                    instances,
                    "Press Enter or click Create draft.",
                    9.0,
                    400.0,
                    px + 14.0,
                    content_y + 22.0,
                    pw - 28.0,
                    th.ink_subtle,
                );
            }
        }
    }
    glyphs
}

fn render_settings(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    push_card(instances, [bx, by, bw, bh], th.surface, th.border, 8.0);
    let toggle = settings_toggle_rect(body);
    let focused = desktop.app_focus == 0;
    push_card(
        instances,
        toggle,
        if focused {
            th.accent_soft
        } else {
            th.surface_muted
        },
        if focused { th.accent } else { th.border },
        6.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "Appearance",
        11.0,
        600.0,
        bx + 26.0,
        by + 24.0,
        180.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        if desktop.palette_dark {
            "Graphite dark"
        } else {
            "Daylight sky"
        },
        9.0,
        400.0,
        bx + 26.0,
        by + 43.0,
        220.0,
        th.ink_muted,
    );
    glyphs += draw_text_right(
        text,
        instances,
        if desktop.palette_dark {
            "Dark"
        } else {
            "Light"
        },
        10.0,
        600.0,
        bx + bw - 28.0,
        by + 29.0,
        80.0,
        th.accent,
    );
    glyphs += draw_text(
        text,
        instances,
        "Enter or click switches between light and dark.",
        9.0,
        400.0,
        bx + 26.0,
        by + 74.0,
        bw - 52.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [bx + 14.0, by + 94.0, bw - 28.0, 1.0],
        th.border,
        0.0,
    );
    let rows = [
        (
            "Storage",
            if desktop.is_persistent() {
                "Persistent AuxFS disk"
            } else {
                "In-memory fallback"
            },
        ),
        ("Input", "PS/2 keyboard and pointer"),
        ("Isolation", "Unprivileged Ring-3 desktop"),
        ("Network", "Not enabled in this preview"),
    ];
    for (index, (label, value)) in rows.iter().enumerate() {
        let y = by + 106.0 + index as f32 * 28.0;
        glyphs += draw_text(
            text,
            instances,
            label,
            9.5,
            600.0,
            bx + 26.0,
            y,
            100.0,
            th.ink_muted,
        );
        glyphs += draw_text(
            text,
            instances,
            value,
            9.5,
            400.0,
            bx + 132.0,
            y,
            bw - 158.0,
            th.ink,
        );
    }
    glyphs += draw_text(
        text,
        instances,
        "Notes and settings persist to AuxFS with the raw disk image.",
        8.5,
        400.0,
        bx + 26.0,
        by + bh - 14.0,
        bw - 52.0,
        th.ink_subtle,
    );
    glyphs
}

fn service_state_label(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "defined · not started",
        ServiceState::Starting => "starting",
        ServiceState::Running { .. } => "running",
        ServiceState::Backoff { .. } => "backoff",
        ServiceState::Failed => "failed",
        ServiceState::Stopping => "stopping",
    }
}

fn preview_supervisor() -> Supervisor {
    const MANIFESTS: [&str; 3] = [
        "name=storage\nelf=services/storage.elf\ncaps=storage.read,storage.write\n",
        "name=supervisor\nelf=services/supervisor.elf\ncaps=supervisor.control\n",
        "name=network\nelf=services/network.elf\ncaps=network.client\n",
    ];
    let mut supervisor = Supervisor::new();
    for text in MANIFESTS {
        if let Ok(manifest) = ServiceManifest::parse(text) {
            let _ = supervisor.register(manifest);
        }
    }
    supervisor
}

fn render_system(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    let tabs = system_tab_rects(body);
    let active_tab = desktop.system_tab.min(SYSTEM_TABS.len() - 1);
    for (index, rect) in tabs.iter().enumerate() {
        let active = index == active_tab;
        push_card(
            instances,
            *rect,
            if active {
                th.accent_soft
            } else {
                th.surface_muted
            },
            if active { th.accent } else { th.border },
            6.0,
        );
        glyphs += draw_text_centered(
            text,
            instances,
            SYSTEM_TABS[index],
            9.0,
            if active { 600.0 } else { 400.0 },
            rect[0] + rect[2] / 2.0,
            rect[1] + 7.0,
            rect[2] - 8.0,
            if active { th.accent } else { th.ink_muted },
        );
    }
    let area = [bx, by + SYSTEM_TAB_H + 8.0, bw, bh - SYSTEM_TAB_H - 8.0];
    let content_glyphs = match active_tab {
        0 => render_system_tasks(text, instances, th, area),
        1 => render_system_grants(text, instances, th, area),
        2 => render_system_effects(text, instances, desktop, th, area),
        3 => render_system_audit(text, instances, desktop, th, area),
        _ => render_system_snapshots(text, instances, desktop, th, area),
    };
    glyphs += content_glyphs;
    glyphs
}

fn render_system_tasks(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    th: &Palette,
    area: [f32; 4],
) -> usize {
    let (x, y, w, h) = (area[0], area[1], area[2], area[3]);
    let mut glyphs = 0usize;
    push_card(instances, area, th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Preview registry",
        10.0,
        600.0,
        x + 14.0,
        y + 9.0,
        180.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        "static definitions · not processes",
        8.5,
        400.0,
        x + w - 14.0,
        y + 11.0,
        220.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [x + 14.0, y + 26.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    let mut rows: Vec<(String, String)> = Vec::new();
    rows.push((
        "Desktop shell".to_string(),
        "active · Ring-3 preview".to_string(),
    ));
    let views = [
        ("Notes view", "available · note editor"),
        ("Files view", "available · AuxFS browser"),
        ("Terminal view", "available · offline shell"),
        ("Draft view", "available · approval gated"),
        ("Settings view", "available · theme toggle"),
        ("Grant view", "available · revocable demo"),
    ];
    for (name, state) in views {
        rows.push((name.to_string(), state.to_string()));
    }
    for service in preview_supervisor().snapshot() {
        rows.push((
            service.name,
            format!("{} · {}", service_state_label(service.state), service.elf),
        ));
    }
    let max_rows = (((h - 34.0 - 6.0) / 14.0).floor() as usize).clamp(1, 10);
    for (index, (name, state)) in rows.iter().take(max_rows).enumerate() {
        let row_y = y + 33.0 + index as f32 * 14.0;
        glyphs += draw_text(
            text,
            instances,
            &truncate(name, 18),
            8.5,
            600.0,
            x + 14.0,
            row_y,
            116.0,
            th.ink,
        );
        glyphs += draw_text(
            text,
            instances,
            &truncate(state, 54),
            8.5,
            400.0,
            x + 134.0,
            row_y,
            w - 148.0,
            th.ink_muted,
        );
    }
    glyphs
}

fn render_system_grants(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    th: &Palette,
    area: [f32; 4],
) -> usize {
    let (x, y, w, h) = (area[0], area[1], area[2], area[3]);
    let mut glyphs = 0usize;
    push_card(instances, area, th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Preview capabilities",
        10.0,
        600.0,
        x + 14.0,
        y + 9.0,
        190.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        "preview grants · desktop",
        8.5,
        400.0,
        x + w - 14.0,
        y + 11.0,
        180.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [x + 14.0, y + 26.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    let caps = [
        ("storage.read", "granted"),
        ("storage.write", "granted"),
        ("display.present", "granted"),
        ("input.read", "granted"),
        ("input.mouse", "granted"),
        ("clock", "granted"),
        ("log", "granted"),
        ("network.client", "denied (offline)"),
    ];
    for (index, (cap, state)) in caps.iter().enumerate() {
        let row_y = y + 33.0 + index as f32 * 14.0;
        glyphs += draw_text(
            text,
            instances,
            cap,
            8.5,
            500.0,
            x + 14.0,
            row_y,
            168.0,
            th.ink,
        );
        glyphs += draw_text(
            text,
            instances,
            state,
            8.5,
            500.0,
            x + 186.0,
            row_y,
            w - 200.0,
            if *state == "granted" {
                th.success_ink
            } else {
                th.danger_ink
            },
        );
    }
    if h > 150.0 {
        glyphs += draw_text(
            text,
            instances,
            "Grant app: simulated document grant demo (revocable in preview)",
            8.0,
            400.0,
            x + 14.0,
            y + h - 14.0,
            w - 28.0,
            th.ink_subtle,
        );
    }
    glyphs
}

fn render_system_effects(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    area: [f32; 4],
) -> usize {
    let (x, y, w, h) = (area[0], area[1], area[2], area[3]);
    let mut glyphs = 0usize;
    push_card(instances, area, th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Effect requests",
        10.0,
        600.0,
        x + 14.0,
        y + 9.0,
        170.0,
        th.ink,
    );
    let counts = desktop.effects.counts();
    glyphs += draw_text_right(
        text,
        instances,
        &format!("total {}", counts.total()),
        8.5,
        400.0,
        x + w - 14.0,
        y + 11.0,
        90.0,
        th.ink_subtle,
    );
    glyphs += draw_text(
        text,
        instances,
        &format!(
            "proposed {} · approved {} · denied {} · applied {} · expired {}",
            counts.proposed, counts.approved, counts.denied, counts.applied, counts.expired
        ),
        8.5,
        400.0,
        x + 14.0,
        y + 25.0,
        w - 28.0,
        th.ink_muted,
    );
    push_rect(
        instances,
        [x + 14.0, y + 39.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    let recent = desktop.effects.recent();
    let max_rows = (((h - 46.0 - 8.0) / 14.0).floor() as usize).clamp(1, 9);
    if recent.is_empty() {
        glyphs += draw_text(
            text,
            instances,
            "No decided effects yet.",
            9.0,
            400.0,
            x + 14.0,
            y + 48.0,
            w - 28.0,
            th.ink_subtle,
        );
    }
    for (index, request) in recent.iter().take(max_rows).enumerate() {
        let line = format!(
            "#{:03} {} {} · origin={} · {}",
            request.id,
            request.state.label(),
            request.kind.label(),
            truncate(&request.origin_app, 16),
            request.summary
        );
        let fitted = truncate_to_width(text, &line, 8.5, 400.0, w - 28.0);
        glyphs += draw_text(
            text,
            instances,
            &fitted,
            8.5,
            400.0,
            x + 14.0,
            y + 47.0 + index as f32 * 14.0,
            w - 28.0,
            th.ink_muted,
        );
    }
    glyphs
}

fn render_system_audit(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    area: [f32; 4],
) -> usize {
    let (x, y, w, h) = (area[0], area[1], area[2], area[3]);
    let mut glyphs = 0usize;
    push_card(instances, area, th.surface, th.border, 8.0);
    let fx = x + 12.0;
    let inner_width = w - 24.0;
    let effect_rows = 4usize;
    let effect_block_h = 24.0 + effect_rows as f32 * 13.0 + 6.0;
    let effect_top = y + h - effect_block_h;
    let action_divider_y = y + 23.0;
    let action_rows_y = y + 29.0;
    let max_action_rows = (((effect_top - action_rows_y - 4.0) / 13.0).floor() as usize)
        .clamp(1, 8);
    let audit = desktop.audit.recent(max_action_rows);
    let effect_audit = desktop.effects.audit();

    glyphs += draw_text(
        text,
        instances,
        "Action audit",
        9.5,
        600.0,
        fx,
        y + 8.0,
        150.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        &format!("{} entries", desktop.audit.len()),
        8.0,
        400.0,
        x + w - 12.0,
        y + 9.0,
        100.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [fx, action_divider_y, inner_width, 1.0],
        th.border,
        0.0,
    );
    for (row, entry) in audit.iter().rev().enumerate() {
        let line = format!(
            "#{:04} {} {} {}",
            entry.seq,
            entry.result.as_str(),
            entry.action,
            entry.detail
        );
        let fitted = truncate_to_width(text, &line, 8.0, 400.0, inner_width);
        let fill = match entry.result {
            AuditResult::Ok => th.ink_muted,
            AuditResult::Denied | AuditResult::Error => th.danger_ink,
        };
        glyphs += draw_text(
            text,
            instances,
            &fitted,
            8.0,
            400.0,
            fx,
            action_rows_y + row as f32 * 13.0,
            inner_width,
            fill,
        );
    }
    if audit.is_empty() {
        glyphs += draw_text(
            text,
            instances,
            "No recorded actions yet.",
            8.5,
            400.0,
            fx,
            action_rows_y + 1.0,
            inner_width,
            th.ink_subtle,
        );
    }

    glyphs += draw_text(
        text,
        instances,
        "Effect audit",
        9.5,
        600.0,
        fx,
        effect_top + 8.0,
        150.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        &format!("{} events", effect_audit.len()),
        8.0,
        400.0,
        x + w - 12.0,
        effect_top + 9.0,
        100.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [fx, effect_top + 23.0, inner_width, 1.0],
        th.border,
        0.0,
    );
    let effect_start = effect_audit.len().saturating_sub(effect_rows);
    for (row, entry) in effect_audit.iter().skip(effect_start).rev().enumerate() {
        let line = format!(
            "#{} id={} {} {}",
            entry.seq,
            entry.id,
            entry.action.label(),
            entry.detail
        );
        let fitted = truncate_to_width(text, &line, 8.0, 400.0, inner_width);
        glyphs += draw_text(
            text,
            instances,
            &fitted,
            8.0,
            400.0,
            fx,
            effect_top + 29.0 + row as f32 * 13.0,
            inner_width,
            th.ink_muted,
        );
    }
    if effect_audit.is_empty() {
        glyphs += draw_text(
            text,
            instances,
            "No effect audit yet.",
            8.5,
            400.0,
            fx,
            effect_top + 30.0,
            inner_width,
            th.ink_subtle,
        );
    }
    glyphs
}

fn render_system_snapshots(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    area: [f32; 4],
) -> usize {
    let (x, y, w, h) = (area[0], area[1], area[2], area[3]);
    let mut glyphs = 0usize;
    push_card(instances, area, th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Workspace snapshots",
        10.0,
        600.0,
        x + 14.0,
        y + 9.0,
        210.0,
        th.ink,
    );
    glyphs += draw_text_right(
        text,
        instances,
        &format!("{} saved", desktop.snapshots.len()),
        8.5,
        400.0,
        x + w - 14.0,
        y + 11.0,
        100.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [x + 14.0, y + 26.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    let max_rows = (((h - 34.0 - 30.0) / 16.0).floor() as usize).clamp(1, 9);
    if desktop.snapshots.is_empty() {
        glyphs += draw_text(
            text,
            instances,
            "No snapshots yet. Press S to save the workspace.",
            9.0,
            400.0,
            x + 14.0,
            y + 40.0,
            w - 28.0,
            th.ink_subtle,
        );
    } else {
        let selected = desktop.snapshot_index.min(desktop.snapshots.len() - 1);
        let start = if desktop.snapshots.len() <= max_rows || selected < max_rows {
            0
        } else {
            selected + 1 - max_rows
        };
        for row in 0..max_rows {
            let index = start + row;
            let Some(snapshot) = desktop.snapshots.get(index) else {
                break;
            };
            let row_y = y + 32.0 + row as f32 * 16.0;
            let active = index == selected;
            if active {
                push_rect(
                    instances,
                    [x + 8.0, row_y - 2.0, w - 16.0, 15.0],
                    th.accent_soft,
                    4.0,
                );
            }
            glyphs += draw_text(
                text,
                instances,
                &truncate(&snapshot.name, 18),
                8.8,
                if active { 600.0 } else { 400.0 },
                x + 14.0,
                row_y,
                100.0,
                if active { th.accent } else { th.ink },
            );
            let meta = format!(
                "{} bytes · ticks={} · chunks={}",
                snapshot.bytes, snapshot.ticks, snapshot.chunks
            );
            glyphs += draw_text(
                text,
                instances,
                &truncate(&meta, 54),
                8.5,
                400.0,
                x + 126.0,
                row_y,
                w - 140.0,
                th.ink_muted,
            );
        }
    }
    glyphs += draw_text(
        text,
        instances,
        "S to save · Enter to restore · Up/Down select",
        8.5,
        400.0,
        x + 14.0,
        y + h - 14.0,
        w - 28.0,
        th.ink_subtle,
    );
    glyphs
}

fn render_effect_modal(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
) -> usize {
    let effect_id = desktop.pending_effect_id();
    if effect_id == 0 {
        return 0;
    }
    let Some(request) = desktop.effects.get(effect_id) else {
        return 0;
    };
    let (target_line, detail_line, preview_text) = if let Some(proposal) =
        desktop.draft_proposal.as_ref()
    {
        (
            format!("Target: draft.md · {} bytes", proposal.content.len()),
            format!("Digest: {}", digest_label(proposal.content.as_bytes())),
            proposal.content.clone(),
        )
    } else if let Some(proposal) = desktop.snapshot_proposal.as_ref() {
        (
                format!(
                    "Target: snapshot {} · {} bytes",
                    proposal.name, proposal.bytes
                ),
                format!(
                    "Restore: {} {} · replaces workspace files",
                    proposal.chunks,
                    if proposal.chunks == 1 { "chunk" } else { "chunks" }
                ),
                format!(
                    "Restoring snapshot {} replaces workspace files with the encrypted snapshot contents.\nSettings, audit log, and saved snapshots are preserved.",
                    proposal.name
                ),
            )
    } else {
        return 0;
    };
    let card = EFFECT_CARD;
    let (x, y, w) = (card[0], card[1], card[2]);
    let mut glyphs = 0usize;
    push_card(instances, card, th.surface, th.border_strong, 12.0);
    glyphs += draw_text(
        text,
        instances,
        "Approve effect?",
        13.0,
        700.0,
        x + 16.0,
        y + 11.0,
        220.0,
        th.ink,
    );
    let remaining_ms = request.expires_ms.saturating_sub(desktop.now_ms);
    let remaining_s = remaining_ms.saturating_add(999) / 1000;
    glyphs += draw_text_right(
        text,
        instances,
        &format!("Review within {remaining_s}s"),
        9.0,
        500.0,
        x + w - 16.0,
        y + 14.0,
        160.0,
        th.ink_muted,
    );
    push_rect(
        instances,
        [x + 14.0, y + 31.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    glyphs += draw_text(
        text,
        instances,
        &format!(
            "Origin: {} · Kind: {}",
            truncate(&request.origin_app, 18),
            request.kind.label()
        ),
        9.5,
        600.0,
        x + 16.0,
        y + 38.0,
        w - 32.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        &format!("Summary: {}", truncate(&request.summary, 52)),
        9.0,
        400.0,
        x + 16.0,
        y + 52.0,
        w - 32.0,
        th.ink_muted,
    );
    glyphs += draw_text(
        text,
        instances,
        &target_line,
        9.0,
        500.0,
        x + 16.0,
        y + 66.0,
        w - 32.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        &detail_line,
        8.5,
        400.0,
        x + 16.0,
        y + 80.0,
        w - 32.0,
        th.ink_subtle,
    );
    let panel = [x + 14.0, y + 96.0, w - 28.0, 96.0];
    push_card(instances, panel, th.surface_muted, th.border, 8.0);
    glyphs += draw_wrapped_lines(
        text,
        instances,
        &preview_text,
        9.0,
        400.0,
        panel[0] + 10.0,
        panel[1] + 8.0,
        panel[2] - 20.0,
        13.0,
        6,
        th.ink_muted,
    );
    let buttons = effect_modal_button_rects();
    let labels = ["Deny", "Approve"];
    for (index, rect) in buttons.iter().enumerate() {
        let focused = desktop.effect_focus == index as u8;
        push_card(
            instances,
            *rect,
            if focused {
                th.accent_soft
            } else {
                th.surface_muted
            },
            if focused { th.accent } else { th.border },
            6.0,
        );
        glyphs += draw_text_centered(
            text,
            instances,
            labels[index],
            10.0,
            600.0,
            rect[0] + rect[2] / 2.0,
            rect[1] + 8.5,
            rect[2] - 16.0,
            if focused { th.accent } else { th.ink },
        );
    }
    glyphs
}

fn render_grant(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
    body: [f32; 4],
) -> usize {
    let (bx, by, bw, bh) = (body[0], body[1], body[2], body[3]);
    let mut glyphs = 0usize;
    let grant = &desktop.grant;
    push_card(instances, [bx, by, bw, 120.0], th.surface, th.border, 8.0);
    glyphs += draw_text(
        text,
        instances,
        "Document grant",
        15.0,
        600.0,
        bx + 16.0,
        by + 12.0,
        220.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        "A revocable handle bound to the inspector view.",
        9.5,
        400.0,
        bx + 16.0,
        by + 38.0,
        300.0,
        th.ink_muted,
    );
    let (badge_bg, badge_ink, badge_text) = if grant.granted {
        (th.success_bg, th.success_ink, "Grant: GRANTED")
    } else {
        (th.danger_bg, th.danger_ink, "Grant: REVOKED")
    };
    push_rect(
        instances,
        [bx + bw - 146.0, by + 12.0, 130.0, 24.0],
        badge_bg,
        12.0,
    );
    glyphs += draw_text_centered(
        text,
        instances,
        badge_text,
        9.5,
        600.0,
        bx + bw - 81.0,
        by + 18.0,
        122.0,
        badge_ink,
    );
    glyphs += draw_text(
        text,
        instances,
        &format!(
            "Reads allowed {}    Access denied {}    Counter {}",
            grant.reads_ok, grant.reads_denied, grant.counter
        ),
        10.0,
        500.0,
        bx + 16.0,
        by + 68.0,
        bw - 32.0,
        th.ink,
    );
    glyphs += draw_text(
        text,
        instances,
        grant.last,
        9.5,
        400.0,
        bx + 16.0,
        by + 88.0,
        bw - 32.0,
        th.ink_muted,
    );
    let buttons = grant_button_rects(body);
    let labels = [
        "Read document",
        "Increment counter",
        if grant.granted {
            "Revoke grant"
        } else {
            "Restore grant"
        },
    ];
    for (index, rect) in buttons.iter().enumerate() {
        let focused = index < 2 && grant.focus == index as u8;
        push_card(
            instances,
            *rect,
            if focused {
                th.accent_soft
            } else {
                th.surface_muted
            },
            if focused { th.accent } else { th.border },
            6.0,
        );
        glyphs += draw_text_centered(
            text,
            instances,
            labels[index],
            10.0,
            600.0,
            rect[0] + rect[2] / 2.0,
            rect[1] + 8.0,
            rect[2] - 16.0,
            if focused { th.accent } else { th.ink },
        );
    }
    let hint_y = by + 168.0;
    let hint_h = bh - 168.0;
    push_card(
        instances,
        [bx, hint_y, bw, hint_h],
        th.surface_muted,
        th.border,
        8.0,
    );
    glyphs += draw_text(
        text,
        instances,
        "Keyboard",
        9.0,
        600.0,
        bx + 14.0,
        hint_y + 10.0,
        140.0,
        th.ink_muted,
    );
    glyphs += draw_text(
        text,
        instances,
        "Tab cycles focus · Enter activates · R toggles grant · Esc closes window",
        9.0,
        400.0,
        bx + 14.0,
        hint_y + 28.0,
        bw - 28.0,
        th.ink_muted,
    );
    if hint_h > 46.0 {
        glyphs += draw_text(
            text,
            instances,
            "Revoking bars new document reads while the unrelated counter keeps working.",
            8.5,
            400.0,
            bx + 14.0,
            hint_y + 44.0,
            bw - 28.0,
            th.ink_subtle,
        );
    }
    glyphs
}

fn render_apps_overlay(
    text: &mut TextSystem,
    instances: &mut Vec<Instance>,
    desktop: &Desktop,
    th: &Palette,
) -> usize {
    let panel = APPS_PANEL;
    let (x, y, w, h) = (panel[0], panel[1], panel[2], panel[3]);
    let mut glyphs = 0usize;
    push_card(instances, panel, th.surface, th.border_strong, 12.0);
    glyphs += draw_text(
        text,
        instances,
        "Apps",
        13.0,
        700.0,
        x + 16.0,
        y + 10.0,
        140.0,
        th.ink,
    );
    let entries = desktop.launcher_entries();
    let builtin = entries
        .iter()
        .filter(|entry| entry.kind == LaunchKind::View)
        .count();
    glyphs += draw_text_right(
        text,
        instances,
        &format!(
            "{} builtin · {} installed",
            builtin,
            entries.len().saturating_sub(builtin)
        ),
        8.5,
        500.0,
        x + w - 16.0,
        y + 13.0,
        220.0,
        th.ink_subtle,
    );
    push_rect(
        instances,
        [x + 14.0, y + 30.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    if entries.is_empty() {
        glyphs += draw_text(
            text,
            instances,
            "No launcher entries available.",
            9.0,
            400.0,
            x + 16.0,
            y + 44.0,
            w - 32.0,
            th.ink_subtle,
        );
    } else {
        let selected = desktop.apps_index.min(entries.len() - 1);
        let start = apps_scroll_start(selected, entries.len());
        for row in 0..APP_MAX_ROWS {
            let index = start + row;
            let Some(entry) = entries.get(index) else {
                break;
            };
            let rect = apps_row_rect(panel, row);
            let active = index == selected;
            if active {
                push_rect(instances, rect, th.accent_soft, 5.0);
            }
            let title = match entry.version.as_ref() {
                Some(vm_app_manifest::AppVersion::Numeric(value)) => {
                    format!("{} {value}", entry.title)
                }
                Some(vm_app_manifest::AppVersion::Semver {
                    major,
                    minor,
                    patch,
                }) => format!("{} {major}.{minor}.{patch}", entry.title),
                None => entry.title.clone(),
            };
            glyphs += draw_text(
                text,
                instances,
                &truncate(&title, 24),
                9.0,
                if active { 600.0 } else { 400.0 },
                rect[0] + 10.0,
                rect[1] + 4.0,
                180.0,
                if active { th.accent } else { th.ink },
            );
            glyphs += draw_text_right(
                text,
                instances,
                &truncate(&entry.status, 52),
                8.0,
                400.0,
                rect[0] + rect[2] - 8.0,
                rect[1] + 5.0,
                240.0,
                if active { th.accent } else { th.ink_subtle },
            );
        }
    }
    push_rect(
        instances,
        [x + 14.0, y + h - 42.0, w - 28.0, 1.0],
        th.border,
        0.0,
    );
    let footer = if desktop.launch_status.is_empty() {
        String::from("Up/Down select · Enter open · Esc close")
    } else {
        truncate(&desktop.launch_status, 78)
    };
    glyphs += draw_text(
        text,
        instances,
        &footer,
        8.5,
        500.0,
        x + 16.0,
        y + h - 34.0,
        w - 32.0,
        if desktop.launch_status.is_empty() {
            th.ink_subtle
        } else {
            th.ink
        },
    );
    glyphs += draw_text(
        text,
        instances,
        "Built-in views run in-desktop; installed packages show manifest status only.",
        8.0,
        400.0,
        x + 16.0,
        y + h - 18.0,
        w - 32.0,
        th.ink_subtle,
    );
    glyphs
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = rune_sha::sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn present(renderer: &mut Renderer, desktop: &mut Desktop, bytes: &mut [u8]) -> String {
    let instances = match renderer.render(desktop, bytes) {
        Ok(instances) => instances,
        Err(reason) => fail(reason),
    };
    if let Err(code) = std::auxos_sys::present_bgra(bytes.as_ptr(), WIDTH, HEIGHT) {
        vm_emit!("AUXOS_VM_DESKTOP_FAIL reason=present_rejected code={code}");
        std::process::exit(1);
    }
    let digest = sha256_hex(bytes);
    vm_emit!(
        "AUXOS_VM_DESKTOP status=frame app={} windows={} instances={} storage={} draft={} grant={} sha256={}",
        desktop.app.label(),
        desktop.windows.len(),
        instances,
        desktop.storage_label(),
        if desktop.has_draft() {
            1
        } else {
            0
        },
        if desktop.grant.granted {
            "GRANTED"
        } else {
            "REVOKED"
        },
        digest
    );
    digest
}

#[unsafe(no_mangle)]
pub extern "C" fn auxos_vm_main() -> ! {
    vm_emit!("AUXOS_VM_DESKTOP status=start width=640 height=400");
    let mut desktop = Desktop::new();
    let mut renderer = Renderer::new();
    let mut bytes = vec![0u8; (WIDTH as usize) * (HEIGHT as usize) * 4];
    let _digest = present(&mut renderer, &mut desktop, &mut bytes);
    vm_emit!(
        "AUXOS_VM_LOCK status=locked mode={}",
        desktop.lock_mode.label()
    );
    if desktop.lock_mode == LockMode::Unlock && desktop.auth_corrupt {
        vm_emit!("AUXOS_VM_LOCK status=error mode=unlock reason=auth_corrupt attempts=0");
    }

    loop {
        let now = std::auxos_sys::clock_ticks();
        desktop.now_ms = now;
        let mut changed = false;
        if desktop.locked {
            let _ = desktop.session.tick(now);
        }
        if desktop.has_pending_modal() {
            changed |= desktop.expire_effects(now);
        }
        loop {
            let key = std::auxos_sys::read_key();
            if key == 0 {
                break;
            }
            changed |= desktop.handle_key(key);
        }
        while let Some((dx, dy, buttons)) = std::auxos_sys::mouse_read() {
            changed |= desktop.handle_mouse(dx, dy, buttons);
        }
        if desktop.mouse_active_ms != 0 && now.saturating_sub(desktop.mouse_active_ms) > 2000 {
            desktop.mouse_active_ms = 0;
            changed = true;
        }
        if desktop.editor_dirty && now.saturating_sub(desktop.last_edit_ms) >= 700 {
            desktop.save_editor(true);
            changed = true;
        }
        if desktop.unlock_ready {
            desktop.unlock_ready = false;
            let _digest = present(&mut renderer, &mut desktop, &mut bytes);
            desktop.last_render_ms = now;
            vm_emit!(
                "AUXOS_VM_DESKTOP status=ready mode=interactive storage={} notes={}",
                desktop.storage_label(),
                desktop.notes.len()
            );
            changed = false;
        }
        if changed && now.saturating_sub(desktop.last_render_ms) >= 25 {
            let _digest = present(&mut renderer, &mut desktop, &mut bytes);
            desktop.last_render_ms = now;
        }
        let _ = std::auxos_sys::sleep_ms(16);
    }
}
