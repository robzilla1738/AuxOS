//! AuxOS Release 1 desktop shell model (`SHELL`).
//!
//! Provides workspaces, keyboard launcher, window management, spring motion with reduced-motion
//! mode, notifications, file view/search/editor, terminal, task inspector, IME composition,
//! scaling, bidirectional text analysis, screen-reader announcements, and persistent edits
//! through `services/storage`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use auxos_block_service::BlockDevice;
use auxos_storage_service::{
    BranchId, DomainId, MAX_CHUNK_BYTES, MAX_OBJECT_CHUNKS, MAX_OBJECTS, StorageError,
    StorageService,
};

pub const DEFAULT_SCALE_PERCENT: u32 = 100;
pub const SCALE_STEPS: [u32; 3] = [100, 125, 150];
pub const MAX_WORKSPACES: usize = 2;
pub const MAX_FILES_PER_WORKSPACE: usize = 3;
pub const MAX_PERSIST_FILES: usize = 3;
pub const MAX_EDITOR_PERSIST_BYTES: usize = 256;
pub const MAX_OBJECT_BYTES: usize = MAX_CHUNK_BYTES * MAX_OBJECT_CHUNKS;
pub const MAX_NOTIFICATIONS: usize = 8;
pub const MAX_TERMINAL_LINES: usize = 16;
pub const STATE_SCHEMA_VERSION: u16 = 1;
const STATE_MAGIC: [u8; 8] = *b"AUXSH001";
const SESSION_OBJECT: &[u8] = b"session";
const FILE_OBJECT_NAMES: [&[u8]; MAX_PERSIST_FILES] = [b"file-0", b"file-1", b"file-2"];

const SPRING_STIFFNESS: f32 = 180.0;
const SPRING_DAMPING: f32 = 22.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellError {
    InvalidWorkspace,
    InvalidFile,
    InvalidState,
    StateTooLarge,
    BranchNotEmpty,
    UnsupportedSchema,
    CorruptState,
    Storage(StorageError),
}

impl fmt::Display for ShellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage:{error}"),
            other => f.write_str(match other {
                Self::InvalidWorkspace => "invalid_workspace",
                Self::InvalidFile => "invalid_file",
                Self::InvalidState => "invalid_state",
                Self::StateTooLarge => "state_too_large",
                Self::BranchNotEmpty => "branch_not_empty",
                Self::UnsupportedSchema => "unsupported_schema",
                Self::CorruptState => "corrupt_state",
                Self::Storage(_) => "storage",
            }),
        }
    }
}

impl From<StorageError> for ShellError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    Editor,
    Files,
    Search,
    Terminal,
    Tasks,
}

impl WindowKind {
    const fn code(self) -> u8 {
        match self {
            Self::Editor => 0,
            Self::Files => 1,
            Self::Search => 2,
            Self::Terminal => 3,
            Self::Tasks => 4,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Editor),
            1 => Some(Self::Files),
            2 => Some(Self::Search),
            3 => Some(Self::Terminal),
            4 => Some(Self::Tasks),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Editor => "Editor",
            Self::Files => "Files",
            Self::Search => "Search",
            Self::Terminal => "Terminal",
            Self::Tasks => "Task Inspector",
        }
    }

    pub const fn logical_rect(self) -> [f32; 4] {
        match self {
            Self::Editor => [40.0, 40.0, 460.0, 280.0],
            Self::Files => [80.0, 60.0, 300.0, 220.0],
            Self::Search => [100.0, 80.0, 360.0, 180.0],
            Self::Terminal => [60.0, 120.0, 480.0, 200.0],
            Self::Tasks => [140.0, 100.0, 380.0, 240.0],
        }
    }
}

pub const LAUNCHER_ITEMS: [WindowKind; 5] = [
    WindowKind::Editor,
    WindowKind::Files,
    WindowKind::Search,
    WindowKind::Terminal,
    WindowKind::Tasks,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKey {
    Launcher,
    Tab,
    BackTab,
    ArrowUp,
    ArrowDown,
    Enter,
    Escape,
    Backspace,
    Char(char),
    WorkspaceNext,
    FocusNext,
    CloseWindow,
    Save,
    Search,
    Terminal,
    Inspector,
    ScaleCycle,
    ToggleReducedMotion,
    ImePreedit(char),
    ImeCommit,
    ImeCancel,
    DismissNotification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    None,
    LauncherToggled(bool),
    WindowOpened(WindowKind),
    WindowFocused(WindowKind),
    WindowClosed(WindowKind),
    WorkspaceSwitched(usize),
    FileOpened(String),
    EditorEdited,
    ImePreedit,
    ImeCommitted,
    Saved(String),
    SearchUpdated(usize),
    TerminalOutput(String),
    NotificationAdded(u32),
    NotificationDismissed(u32),
    ScaleChanged(u32),
    ReducedMotionChanged(bool),
    TaskSelection(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorState {
    pub content: String,
    pub cursor_byte: usize,
    pub dirty: bool,
    pub preedit: String,
}

impl EditorState {
    fn new(content: String) -> Self {
        let cursor_byte = content.len();
        Self {
            content,
            cursor_byte,
            dirty: false,
            preedit: String::new(),
        }
    }

    pub fn insert_char(&mut self, ch: char) {
        self.cursor_byte = self.cursor_byte.min(self.content.len());
        while !self.content.is_char_boundary(self.cursor_byte) {
            self.cursor_byte = self.cursor_byte.saturating_sub(1);
        }
        self.content.insert(self.cursor_byte, ch);
        self.cursor_byte += ch.len_utf8();
        self.dirty = true;
    }

    pub fn backspace(&mut self) -> bool {
        self.cursor_byte = self.cursor_byte.min(self.content.len());
        while self.cursor_byte > 0 && !self.content.is_char_boundary(self.cursor_byte) {
            self.cursor_byte -= 1;
        }
        if self.cursor_byte == 0 {
            return false;
        }
        let mut previous = self.cursor_byte - 1;
        while previous > 0 && !self.content.is_char_boundary(previous) {
            previous -= 1;
        }
        self.content.replace_range(previous..self.cursor_byte, "");
        self.cursor_byte = previous;
        self.dirty = true;
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceState {
    pub name: String,
    pub files: Vec<FileEntry>,
    pub active_file: usize,
    pub editor: EditorState,
}

impl WorkspaceState {
    fn new(name: &str, file_name: &str, content: &str) -> Self {
        let files = vec![FileEntry {
            name: file_name.to_string(),
            content: content.to_string(),
        }];
        Self {
            name: name.to_string(),
            files,
            active_file: 0,
            editor: EditorState::new(content.to_string()),
        }
    }

    pub fn active_file(&self) -> Option<&FileEntry> {
        self.files.get(self.active_file)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WindowInfo {
    pub kind: WindowKind,
    pub logical_rect: [f32; 4],
    pub physical_rect: [f32; 4],
    pub z: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskItem {
    pub id: String,
    pub title: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub id: u32,
    pub text: String,
    pub created_tick: u64,
    pub read: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spring {
    pub position: f32,
    pub velocity: f32,
    pub target: f32,
    pub settled: bool,
}

impl Spring {
    pub const fn new(target: f32) -> Self {
        Self {
            position: target,
            velocity: 0.0,
            target,
            settled: true,
        }
    }

    pub fn set_target(&mut self, target: f32, reduced_motion: bool) {
        self.target = target;
        if reduced_motion {
            self.position = target;
            self.velocity = 0.0;
            self.settled = true;
        } else {
            self.settled = false;
        }
    }

    pub fn step(&mut self, dt: f32, reduced_motion: bool) {
        if reduced_motion {
            self.position = self.target;
            self.velocity = 0.0;
            self.settled = true;
            return;
        }
        if !(dt > 0.0 && dt.is_finite()) {
            return;
        }
        let step_dt = dt.min(0.05);
        let displacement = self.position - self.target;
        let accel = -SPRING_STIFFNESS * displacement - SPRING_DAMPING * self.velocity;
        self.velocity += accel * step_dt;
        self.position += self.velocity * step_dt;
        if (self.position - self.target).abs() < 0.01 && self.velocity.abs() < 0.01 {
            self.position = self.target;
            self.velocity = 0.0;
            self.settled = true;
        } else {
            self.settled = false;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidiRun {
    pub text: String,
    pub rtl: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidiParagraph {
    pub base_rtl: bool,
    pub runs: Vec<BidiRun>,
}

fn is_rtl_char(ch: char) -> bool {
    let code = ch as u32;
    (0x0590..=0x05FF).contains(&code)
        || (0x0600..=0x06FF).contains(&code)
        || (0x0750..=0x077F).contains(&code)
        || (0x08A0..=0x08FF).contains(&code)
        || (0xFB1D..=0xFDFF).contains(&code)
        || (0xFE70..=0xFEFF).contains(&code)
}

fn classify_strong(ch: char) -> Option<bool> {
    if is_rtl_char(ch) {
        Some(true)
    } else if ch.is_alphabetic() {
        Some(false)
    } else {
        None
    }
}

/// Simple directional run analysis preserving logical text for editing/screen readers.
pub fn analyze_bidi(text: &str) -> BidiParagraph {
    let base_rtl = text.chars().find_map(classify_strong).unwrap_or(false);
    let mut runs: Vec<BidiRun> = Vec::new();
    let mut current = String::new();
    let mut current_rtl: Option<bool> = None;
    for ch in text.chars() {
        let direction = classify_strong(ch).unwrap_or(current_rtl.unwrap_or(base_rtl));
        if let Some(active) = current_rtl
            && active != direction
        {
            runs.push(BidiRun {
                text: current,
                rtl: active,
            });
            current = String::new();
        }
        current_rtl = Some(direction);
        current.push(ch);
    }
    if let Some(rtl) = current_rtl {
        runs.push(BidiRun { text: current, rtl });
    }
    BidiParagraph { base_rtl, runs }
}

/// Visual-order rendering string: RTL runs reverse characters and base-RTL reverses run order.
pub fn visual_text(text: &str) -> String {
    let paragraph = analyze_bidi(text);
    let mut out = String::new();
    if paragraph.base_rtl {
        for run in paragraph.runs.iter().rev() {
            if run.rtl {
                for ch in run.text.chars().rev() {
                    out.push(ch);
                }
            } else {
                out.push_str(&run.text);
            }
        }
    } else {
        for run in &paragraph.runs {
            if run.rtl {
                for ch in run.text.chars().rev() {
                    out.push(ch);
                }
            } else {
                out.push_str(&run.text);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct ShellState {
    pub workspaces: Vec<WorkspaceState>,
    pub current_workspace: usize,
    pub launcher_open: bool,
    pub launcher_selection: usize,
    pub windows: Vec<WindowInfo>,
    pub focused_window: Option<WindowKind>,
    pub next_z: u32,
    pub files_selection: usize,
    pub tasks_selection: usize,
    pub terminal_lines: Vec<String>,
    pub terminal_command: String,
    pub search_query: String,
    pub search_results: Vec<String>,
    pub tasks: Vec<TaskItem>,
    pub notifications: Vec<Notification>,
    pub next_notification_id: u32,
    pub scale_percent: u32,
    pub reduced_motion: bool,
    pub spring: Spring,
    pub now_tick: u64,
    pub screen_reader_announcement: String,
}

impl ShellState {
    pub fn new(start_tick: u64) -> Self {
        let workspaces = vec![
            WorkspaceState::new("Personal", "notes.md", "Release checklist\n"),
            WorkspaceState::new("Project", "plan.md", "Project plan\n"),
        ];
        let tasks = vec![
            TaskItem {
                id: "TASK".to_string(),
                title: "Versioned task/effect/approval schemas".to_string(),
                state: "passed".to_string(),
            },
            TaskItem {
                id: "STORE".to_string(),
                title: "Encrypted domain-local storage".to_string(),
                state: "passed".to_string(),
            },
            TaskItem {
                id: "COMP".to_string(),
                title: "Protected compositor policy".to_string(),
                state: "passed".to_string(),
            },
            TaskItem {
                id: "DIRECT".to_string(),
                title: "Direct notes-to-draft action".to_string(),
                state: "passed".to_string(),
            },
        ];
        let mut state = Self {
            workspaces,
            current_workspace: 0,
            launcher_open: false,
            launcher_selection: 0,
            windows: Vec::new(),
            focused_window: None,
            next_z: 1,
            files_selection: 0,
            tasks_selection: 0,
            terminal_lines: Vec::new(),
            terminal_command: String::new(),
            search_query: String::new(),
            search_results: Vec::new(),
            tasks,
            notifications: Vec::new(),
            next_notification_id: 1,
            scale_percent: DEFAULT_SCALE_PERCENT,
            reduced_motion: false,
            spring: Spring::new(0.0),
            now_tick: start_tick,
            screen_reader_announcement: String::new(),
        };
        state.update_announcement();
        state
    }

    pub fn current_workspace(&self) -> &WorkspaceState {
        &self.workspaces[self.current_workspace]
    }

    pub fn current_workspace_mut(&mut self) -> &mut WorkspaceState {
        &mut self.workspaces[self.current_workspace]
    }

    pub fn scaled_rect(&self, logical: [f32; 4]) -> [f32; 4] {
        let factor = self.scale_percent as f32 / 100.0;
        [
            logical[0] * factor,
            logical[1] * factor,
            logical[2] * factor,
            logical[3] * factor,
        ]
    }

    pub fn window(&self, kind: WindowKind) -> Option<&WindowInfo> {
        self.windows.iter().find(|window| window.kind == kind)
    }

    fn open_window(&mut self, kind: WindowKind) -> ShellEvent {
        let physical = self.scaled_rect(kind.logical_rect());
        if let Some(window) = self.windows.iter_mut().find(|window| window.kind == kind) {
            window.z = self.next_z;
            self.next_z = self.next_z.wrapping_add(1);
        } else {
            let z = self.next_z;
            self.next_z = self.next_z.wrapping_add(1);
            self.windows.push(WindowInfo {
                kind,
                logical_rect: kind.logical_rect(),
                physical_rect: physical,
                z,
            });
        }
        self.focused_window = Some(kind);
        self.launcher_open = false;
        if self.files_selection >= self.current_workspace().files.len() {
            self.files_selection = 0;
        }
        self.spring
            .set_target(kind.logical_rect()[0], self.reduced_motion);
        self.update_announcement();
        ShellEvent::WindowOpened(kind)
    }

    fn refresh_scaled_rects(&mut self, kind: Option<WindowKind>) {
        let factor = self.scale_percent as f32 / 100.0;
        for window in &mut self.windows {
            let logical = window.kind.logical_rect();
            window.logical_rect = logical;
            window.physical_rect = [
                logical[0] * factor,
                logical[1] * factor,
                logical[2] * factor,
                logical[3] * factor,
            ];
        }
        if let Some(kind) = kind {
            let x = kind.logical_rect()[0];
            self.spring.set_target(x, self.reduced_motion);
        }
    }

    fn cycle_focus(&mut self) -> ShellEvent {
        if self.windows.is_empty() {
            self.focused_window = None;
            self.update_announcement();
            return ShellEvent::None;
        }
        self.windows.sort_by_key(|window| window.kind.code());
        let index = self
            .focused_window
            .and_then(|focused| {
                self.windows
                    .iter()
                    .position(|window| window.kind == focused)
            })
            .map(|index| (index + 1) % self.windows.len())
            .unwrap_or(0);
        self.focused_window = Some(self.windows[index].kind);
        let kind = self.windows[index].kind;
        self.spring
            .set_target(kind.logical_rect()[0], self.reduced_motion);
        self.update_announcement();
        ShellEvent::WindowFocused(kind)
    }

    fn cycle_focus_backwards(&mut self) -> ShellEvent {
        if self.windows.is_empty() {
            return ShellEvent::None;
        }
        self.windows.sort_by_key(|window| window.kind.code());
        let index = self
            .focused_window
            .and_then(|focused| {
                self.windows
                    .iter()
                    .position(|window| window.kind == focused)
            })
            .map(|index| (index + self.windows.len() - 1) % self.windows.len())
            .unwrap_or(0);
        let kind = self.windows[index].kind;
        self.focused_window = Some(kind);
        self.spring
            .set_target(kind.logical_rect()[0], self.reduced_motion);
        self.update_announcement();
        ShellEvent::WindowFocused(kind)
    }

    fn close_focused_window(&mut self) -> ShellEvent {
        let Some(kind) = self.focused_window else {
            return ShellEvent::None;
        };
        self.windows.retain(|window| window.kind != kind);
        self.focused_window = self.windows.first().map(|window| window.kind);
        self.update_announcement();
        ShellEvent::WindowClosed(kind)
    }

    fn update_search_results(&mut self) {
        let query = self.search_query.to_ascii_lowercase();
        let workspace = self.current_workspace();
        self.search_results = workspace
            .files
            .iter()
            .filter(|file| {
                query.is_empty()
                    || file.name.to_ascii_lowercase().contains(&query)
                    || file.content.to_ascii_lowercase().contains(&query)
            })
            .map(|file| file.name.clone())
            .collect();
    }

    fn open_file_by_name(&mut self, name: &str) -> Option<ShellEvent> {
        let file_index = self
            .current_workspace()
            .files
            .iter()
            .position(|file| file.name == name)?;
        {
            let workspace = self.current_workspace_mut();
            workspace.active_file = file_index;
            workspace.editor = EditorState::new(workspace.files[file_index].content.clone());
        }
        self.files_selection = file_index;
        let _ = self.open_window(WindowKind::Editor);
        Some(ShellEvent::FileOpened(name.to_string()))
    }

    fn save_editor(&mut self) -> ShellEvent {
        let workspace = self.current_workspace_mut();
        let Some(file) = workspace.files.get_mut(workspace.active_file) else {
            return ShellEvent::None;
        };
        file.content = workspace.editor.content.clone();
        workspace.editor.dirty = false;
        let name = file.name.clone();
        self.update_announcement();
        ShellEvent::Saved(name)
    }

    fn execute_terminal(&mut self) -> ShellEvent {
        let command = self.terminal_command.trim().to_string();
        self.terminal_command.clear();
        if command.is_empty() {
            return ShellEvent::None;
        }
        self.terminal_lines.push(format!("$ {command}"));
        let output = if command == "help" {
            "commands: help ls open <file> tasks notify <text> clear".to_string()
        } else if command == "ls" {
            self.current_workspace()
                .files
                .iter()
                .map(|file| file.name.clone())
                .collect::<Vec<_>>()
                .join(" ")
        } else if let Some(name) = command.strip_prefix("open ") {
            if self.open_file_by_name(name.trim()).is_some() {
                return ShellEvent::TerminalOutput(format!("opened {name}"));
            }
            format!("error: file not found: {name}")
        } else if command == "tasks" {
            let _ = self.open_window(WindowKind::Tasks);
            "task inspector opened".to_string()
        } else if let Some(text) = command.strip_prefix("notify ") {
            if text.trim().is_empty() {
                "error: empty notification".to_string()
            } else {
                let id = self.push_notification(text.trim());
                format!("notification {id} queued")
            }
        } else if command == "clear" {
            self.terminal_lines.clear();
            return ShellEvent::TerminalOutput("cleared".to_string());
        } else {
            format!("error: unknown command: {command}")
        };
        self.terminal_lines.push(output.clone());
        while self.terminal_lines.len() > MAX_TERMINAL_LINES {
            let _ = self.terminal_lines.remove(0);
        }
        self.update_announcement();
        ShellEvent::TerminalOutput(output)
    }

    pub fn push_notification(&mut self, text: &str) -> u32 {
        let id = self.next_notification_id;
        self.next_notification_id = self.next_notification_id.wrapping_add(1).max(1);
        if self.notifications.len() >= MAX_NOTIFICATIONS {
            let _ = self.notifications.remove(0);
        }
        self.notifications.push(Notification {
            id,
            text: text.to_string(),
            created_tick: self.now_tick,
            read: false,
        });
        self.update_announcement();
        id
    }

    pub fn dismiss_oldest_unread(&mut self) -> Option<u32> {
        let mut dismissed = None;
        for notification in &mut self.notifications {
            if !notification.read {
                notification.read = true;
                dismissed = Some(notification.id);
                break;
            }
        }
        self.notifications.retain(|notification| !notification.read);
        self.update_announcement();
        dismissed
    }

    pub fn unread_notifications(&self) -> usize {
        self.notifications
            .iter()
            .filter(|notification| !notification.read)
            .count()
    }

    pub fn advance_spring(&mut self, dt: f32) {
        self.spring.step(dt, self.reduced_motion);
        self.now_tick = self.now_tick.saturating_add(16);
    }

    pub fn update_announcement(&mut self) {
        let workspace = self.current_workspace();
        let focus = self.focused_window.map(WindowKind::label).unwrap_or("none");
        let announcement = if self.launcher_open {
            format!(
                "Launcher open {} selected {}",
                LAUNCHER_ITEMS[self.launcher_selection].label(),
                LAUNCHER_ITEMS[self.launcher_selection].label()
            )
        } else if self.focused_window == Some(WindowKind::Editor) {
            format!(
                "Editor window workspace {} file {} text {}",
                workspace.name,
                workspace
                    .active_file()
                    .map(|file| file.name.as_str())
                    .unwrap_or("-"),
                workspace.editor.content
            )
        } else if self.focused_window == Some(WindowKind::Files) {
            format!(
                "Files window workspace {} selected {}",
                workspace.name,
                workspace
                    .files
                    .get(self.files_selection)
                    .map(|file| file.name.as_str())
                    .unwrap_or("-")
            )
        } else if self.focused_window == Some(WindowKind::Tasks) {
            format!(
                "Task Inspector selected {} state {}",
                self.tasks
                    .get(self.tasks_selection)
                    .map(|task| task.id.as_str())
                    .unwrap_or("-"),
                self.tasks
                    .get(self.tasks_selection)
                    .map(|task| task.state.as_str())
                    .unwrap_or("-")
            )
        } else if self.focused_window == Some(WindowKind::Terminal) {
            format!("Terminal window command {}", self.terminal_command)
        } else if self.focused_window == Some(WindowKind::Search) {
            format!(
                "Search window query {} results {}",
                self.search_query,
                self.search_results.len()
            )
        } else {
            format!(
                "Workspace {} focus {} scale {} reduced_motion {} notifications {}",
                workspace.name,
                focus,
                self.scale_percent,
                if self.reduced_motion { "on" } else { "off" },
                self.unread_notifications()
            )
        };
        self.screen_reader_announcement = announcement;
    }

    pub fn accessibility_elements(&self) -> Vec<String> {
        let mut elements = Vec::new();
        elements.push(format!("workspace: {}", self.current_workspace().name));
        if self.launcher_open {
            for (index, kind) in LAUNCHER_ITEMS.iter().enumerate() {
                elements.push(format!(
                    "launcher:{} {} {}",
                    index,
                    kind.label(),
                    if index == self.launcher_selection {
                        "selected"
                    } else {
                        "item"
                    }
                ));
            }
        }
        for window in &self.windows {
            elements.push(format!(
                "window: {} {}",
                window.kind.label(),
                if self.focused_window == Some(window.kind) {
                    "focused"
                } else {
                    "open"
                }
            ));
        }
        let workspace = self.current_workspace();
        if workspace.files.get(self.files_selection).is_some() {
            elements.push(format!(
                "file:{} {}",
                workspace.name, workspace.files[self.files_selection].name
            ));
        }
        if !self.search_query.is_empty() {
            elements.push(format!("search: {}", self.search_query));
        }
        elements.push(format!("editor: {}", workspace.editor.content));
        for task in &self.tasks {
            elements.push(format!("task: {} {}", task.id, task.state));
        }
        for notification in &self.notifications {
            elements.push(format!("notification: {}", notification.text));
        }
        elements
    }

    pub fn handle_key(&mut self, key: ShellKey) -> ShellEvent {
        if key == ShellKey::Launcher {
            self.launcher_open = !self.launcher_open;
            if self.launcher_open {
                self.launcher_selection = 0;
            }
            self.update_announcement();
            return ShellEvent::LauncherToggled(self.launcher_open);
        }
        if self.launcher_open {
            match key {
                ShellKey::Tab | ShellKey::ArrowDown => {
                    self.launcher_selection = (self.launcher_selection + 1) % LAUNCHER_ITEMS.len();
                    self.update_announcement();
                }
                ShellKey::BackTab | ShellKey::ArrowUp => {
                    self.launcher_selection =
                        (self.launcher_selection + LAUNCHER_ITEMS.len() - 1) % LAUNCHER_ITEMS.len();
                    self.update_announcement();
                }
                ShellKey::Enter => {
                    let kind = LAUNCHER_ITEMS[self.launcher_selection];
                    return self.open_window(kind);
                }
                ShellKey::Escape => {
                    self.launcher_open = false;
                    self.update_announcement();
                }
                _ => {}
            }
            return ShellEvent::None;
        }
        match key {
            ShellKey::Tab | ShellKey::FocusNext => self.cycle_focus(),
            ShellKey::BackTab => self.cycle_focus_backwards(),
            ShellKey::CloseWindow | ShellKey::Escape => self.close_focused_window(),
            ShellKey::WorkspaceNext => {
                self.current_workspace = (self.current_workspace + 1) % self.workspaces.len();
                self.files_selection = 0;
                self.update_announcement();
                ShellEvent::WorkspaceSwitched(self.current_workspace)
            }
            ShellKey::Search => self.open_window(WindowKind::Search),
            ShellKey::Terminal => self.open_window(WindowKind::Terminal),
            ShellKey::Inspector => self.open_window(WindowKind::Tasks),
            ShellKey::ScaleCycle => {
                let current = SCALE_STEPS
                    .iter()
                    .position(|&step| step == self.scale_percent)
                    .unwrap_or(0);
                self.scale_percent = SCALE_STEPS[(current + 1) % SCALE_STEPS.len()];
                self.refresh_scaled_rects(self.focused_window);
                self.update_announcement();
                ShellEvent::ScaleChanged(self.scale_percent)
            }
            ShellKey::ToggleReducedMotion => {
                self.reduced_motion = !self.reduced_motion;
                if self.reduced_motion {
                    self.spring.position = self.spring.target;
                    self.spring.velocity = 0.0;
                    self.spring.settled = true;
                }
                self.update_announcement();
                ShellEvent::ReducedMotionChanged(self.reduced_motion)
            }
            ShellKey::Save => self.save_editor(),
            ShellKey::DismissNotification => match self.dismiss_oldest_unread() {
                Some(id) => ShellEvent::NotificationDismissed(id),
                None => ShellEvent::None,
            },
            ShellKey::ImePreedit(ch) => {
                if self.focused_window == Some(WindowKind::Editor) {
                    self.current_workspace_mut().editor.preedit.push(ch);
                    self.update_announcement();
                    ShellEvent::ImePreedit
                } else {
                    ShellEvent::None
                }
            }
            ShellKey::ImeCancel => {
                if self.focused_window == Some(WindowKind::Editor) {
                    self.current_workspace_mut().editor.preedit.clear();
                    self.update_announcement();
                }
                ShellEvent::None
            }
            ShellKey::ImeCommit => {
                if self.focused_window == Some(WindowKind::Editor) {
                    let preedit = {
                        let editor = &mut self.current_workspace_mut().editor;
                        core::mem::take(&mut editor.preedit)
                    };
                    for ch in preedit.chars() {
                        self.current_workspace_mut().editor.insert_char(ch);
                    }
                    self.update_announcement();
                    ShellEvent::ImeCommitted
                } else {
                    ShellEvent::None
                }
            }
            ShellKey::Char(ch) => match self.focused_window {
                Some(WindowKind::Editor) => {
                    self.current_workspace_mut().editor.insert_char(ch);
                    self.update_announcement();
                    ShellEvent::EditorEdited
                }
                Some(WindowKind::Search) => {
                    self.search_query.push(ch);
                    self.update_search_results();
                    let count = self.search_results.len();
                    self.update_announcement();
                    ShellEvent::SearchUpdated(count)
                }
                Some(WindowKind::Terminal) => {
                    self.terminal_command.push(ch);
                    self.update_announcement();
                    ShellEvent::None
                }
                _ => ShellEvent::None,
            },
            ShellKey::Backspace => match self.focused_window {
                Some(WindowKind::Editor) => {
                    if self.current_workspace_mut().editor.backspace() {
                        self.update_announcement();
                        ShellEvent::EditorEdited
                    } else {
                        ShellEvent::None
                    }
                }
                Some(WindowKind::Search) => {
                    let _ = self.search_query.pop();
                    self.update_search_results();
                    let count = self.search_results.len();
                    self.update_announcement();
                    ShellEvent::SearchUpdated(count)
                }
                Some(WindowKind::Terminal) => {
                    let _ = self.terminal_command.pop();
                    self.update_announcement();
                    ShellEvent::None
                }
                _ => ShellEvent::None,
            },
            ShellKey::Enter => match self.focused_window {
                Some(WindowKind::Editor) => {
                    self.current_workspace_mut().editor.insert_char('\n');
                    self.update_announcement();
                    ShellEvent::EditorEdited
                }
                Some(WindowKind::Search) => {
                    let result = self.search_results.first().cloned();
                    match result {
                        Some(name) => self.open_file_by_name(&name).unwrap_or(ShellEvent::None),
                        None => ShellEvent::None,
                    }
                }
                Some(WindowKind::Terminal) => self.execute_terminal(),
                Some(WindowKind::Files) => {
                    let file = self
                        .current_workspace()
                        .files
                        .get(self.files_selection)
                        .map(|file| file.name.clone());
                    match file {
                        Some(name) => self.open_file_by_name(&name).unwrap_or(ShellEvent::None),
                        None => ShellEvent::None,
                    }
                }
                Some(WindowKind::Tasks) => {
                    self.tasks_selection = (self.tasks_selection + 1) % self.tasks.len().max(1);
                    self.update_announcement();
                    ShellEvent::TaskSelection(self.tasks_selection)
                }
                None => ShellEvent::None,
            },
            ShellKey::ArrowDown => match self.focused_window {
                Some(WindowKind::Files) => {
                    let count = self.current_workspace().files.len();
                    if count > 0 {
                        self.files_selection = (self.files_selection + 1) % count;
                    }
                    self.update_announcement();
                    ShellEvent::None
                }
                Some(WindowKind::Tasks) => {
                    self.tasks_selection = (self.tasks_selection + 1) % self.tasks.len().max(1);
                    self.update_announcement();
                    ShellEvent::TaskSelection(self.tasks_selection)
                }
                _ => ShellEvent::None,
            },
            ShellKey::ArrowUp => match self.focused_window {
                Some(WindowKind::Files) => {
                    let count = self.current_workspace().files.len();
                    if count > 0 {
                        self.files_selection = (self.files_selection + count - 1) % count;
                    }
                    self.update_announcement();
                    ShellEvent::None
                }
                Some(WindowKind::Tasks) => {
                    let count = self.tasks.len().max(1);
                    self.tasks_selection = (self.tasks_selection + count - 1) % count;
                    self.update_announcement();
                    ShellEvent::TaskSelection(self.tasks_selection)
                }
                _ => ShellEvent::None,
            },
            _ => ShellEvent::None,
        }
    }
}

// Session serialization helpers -------------------------------------------------------------

fn write_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), ShellError> {
    if bytes.len() > limit || bytes.len() > usize::from(u16::MAX) {
        return Err(ShellError::StateTooLarge);
    }
    write_u16(out, bytes.len() as u16);
    out.extend_from_slice(bytes);
    Ok(())
}

struct SessionReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SessionReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, ShellError> {
        let value = *self
            .bytes
            .get(self.offset)
            .ok_or(ShellError::CorruptState)?;
        self.offset += 1;
        Ok(value)
    }

    fn read_u16(&mut self) -> Result<u16, ShellError> {
        let slice = self.read_slice(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ShellError> {
        let slice = self.read_slice(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], ShellError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ShellError::CorruptState)?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(ShellError::CorruptState)?;
        self.offset = end;
        Ok(slice)
    }

    fn read_bytes(&mut self, limit: usize) -> Result<&'a [u8], ShellError> {
        let len = usize::from(self.read_u16()?);
        if len > limit {
            return Err(ShellError::CorruptState);
        }
        self.read_slice(len)
    }

    fn read_string(&mut self, limit: usize) -> Result<String, ShellError> {
        let slice = self.read_bytes(limit)?;
        let text = core::str::from_utf8(slice).map_err(|_| ShellError::CorruptState)?;
        Ok(text.to_string())
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }
}

/// Save the current workspace files, editor state, open windows, scale, and reduced motion
/// into a fresh STORE branch.
pub fn persist_shell<S: BlockDevice>(
    state: &ShellState,
    store: &mut StorageService<S>,
    domain: DomainId,
    branch: BranchId,
) -> Result<usize, ShellError> {
    if branch == 0 {
        return Err(ShellError::InvalidState);
    }
    match store.branch_object_count(domain, branch) {
        Ok(0) => {}
        Ok(_) => return Err(ShellError::BranchNotEmpty),
        Err(StorageError::BranchNotFound) => return Err(ShellError::InvalidState),
        Err(error) => return Err(ShellError::Storage(error)),
    }
    let workspace = state.current_workspace();
    if workspace.files.len() > MAX_PERSIST_FILES {
        return Err(ShellError::StateTooLarge);
    }
    let mut session = Vec::new();
    session.extend_from_slice(&STATE_MAGIC);
    write_u16(&mut session, STATE_SCHEMA_VERSION);
    write_u16(&mut session, state.workspaces.len() as u16);
    write_u16(&mut session, state.current_workspace as u16);
    write_bytes(&mut session, workspace.name.as_bytes(), 32)?;
    let mut open_mask = 0u8;
    for window in &state.windows {
        open_mask |= 1 << window.kind.code();
    }
    write_u8(&mut session, open_mask);
    let focused_code = state.focused_window.map(WindowKind::code).unwrap_or(0xFF);
    write_u8(&mut session, focused_code);
    write_u16(&mut session, state.scale_percent as u16);
    write_u8(&mut session, u8::from(state.reduced_motion));
    write_u8(&mut session, workspace.files.len() as u8);
    write_u8(&mut session, workspace.active_file as u8);
    for file in &workspace.files {
        write_bytes(&mut session, file.name.as_bytes(), 32)?;
        if file.content.len() > MAX_OBJECT_BYTES {
            return Err(ShellError::StateTooLarge);
        }
    }
    write_bytes(
        &mut session,
        workspace.editor.content.as_bytes(),
        MAX_EDITOR_PERSIST_BYTES,
    )?;
    write_u32(&mut session, workspace.editor.cursor_byte as u32);
    write_u8(&mut session, u8::from(workspace.editor.dirty));
    if session.len() > MAX_OBJECT_BYTES {
        return Err(ShellError::StateTooLarge);
    }

    for (index, file) in workspace.files.iter().enumerate() {
        let name = FILE_OBJECT_NAMES[index];
        let _object_id = store.put_object(domain, branch, name, file.content.as_bytes())?;
    }
    let _object_id = store.put_object(domain, branch, SESSION_OBJECT, &session)?;
    Ok(session.len())
}

/// Restore a shell state from a previously persisted STORE branch.
pub fn restore_shell<S: BlockDevice>(
    store: &StorageService<S>,
    domain: DomainId,
    branch: BranchId,
) -> Result<ShellState, ShellError> {
    let session_id = match store.object_id_by_name(domain, branch, SESSION_OBJECT) {
        Ok(id) => id,
        Err(StorageError::ObjectNotFound) | Err(StorageError::BranchNotFound) => {
            return Err(ShellError::CorruptState);
        }
        Err(error) => return Err(ShellError::Storage(error)),
    };
    let mut session_buffer = vec![0u8; MAX_OBJECT_BYTES];
    let session_len = match store.read_object(domain, branch, session_id, &mut session_buffer) {
        Ok(length) => length,
        Err(error) => return Err(ShellError::Storage(error)),
    };
    session_buffer.truncate(session_len);
    let mut reader = SessionReader::new(&session_buffer);
    if reader.read_slice(8)? != STATE_MAGIC {
        return Err(ShellError::CorruptState);
    }
    let schema = reader.read_u16()?;
    if schema != STATE_SCHEMA_VERSION {
        return Err(ShellError::UnsupportedSchema);
    }
    let workspace_count = usize::from(reader.read_u16()?);
    if workspace_count == 0 || workspace_count > MAX_WORKSPACES {
        return Err(ShellError::CorruptState);
    }
    let current_workspace = usize::from(reader.read_u16()?);
    if current_workspace >= workspace_count {
        return Err(ShellError::CorruptState);
    }
    let workspace_name = reader.read_string(32)?;
    let open_mask = reader.read_u8()?;
    if open_mask & !0x1F != 0 {
        return Err(ShellError::CorruptState);
    }
    let focused_code = reader.read_u8()?;
    let focused_window = if focused_code == 0xFF {
        None
    } else {
        let kind = WindowKind::from_code(focused_code).ok_or(ShellError::CorruptState)?;
        if open_mask & (1 << kind.code()) == 0 {
            return Err(ShellError::CorruptState);
        }
        Some(kind)
    };
    let scale_percent = u32::from(reader.read_u16()?);
    if !SCALE_STEPS.contains(&scale_percent) {
        return Err(ShellError::CorruptState);
    }
    let reduced_motion = match reader.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(ShellError::CorruptState),
    };
    let file_count = usize::from(reader.read_u8()?);
    if file_count > MAX_PERSIST_FILES {
        return Err(ShellError::CorruptState);
    }
    let active_file = usize::from(reader.read_u8()?);
    if file_count > 0 && active_file >= file_count {
        return Err(ShellError::CorruptState);
    }
    let mut file_names = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        file_names.push(reader.read_string(32)?);
    }
    let editor_content = reader.read_string(MAX_EDITOR_PERSIST_BYTES)?;
    let cursor_byte = reader.read_u32()? as usize;
    let dirty = match reader.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(ShellError::CorruptState),
    };
    if reader.remaining() != 0 || cursor_byte > editor_content.len() {
        return Err(ShellError::CorruptState);
    }

    let mut files = Vec::with_capacity(file_count);
    for (index, name) in file_names.into_iter().enumerate() {
        let object_id = match store.object_id_by_name(domain, branch, FILE_OBJECT_NAMES[index]) {
            Ok(id) => id,
            Err(StorageError::ObjectNotFound) => return Err(ShellError::CorruptState),
            Err(error) => return Err(ShellError::Storage(error)),
        };
        let mut content = vec![0u8; MAX_OBJECT_BYTES];
        let length = match store.read_object(domain, branch, object_id, &mut content) {
            Ok(length) => length,
            Err(error) => return Err(ShellError::Storage(error)),
        };
        content.truncate(length);
        let content = String::from_utf8(content).map_err(|_| ShellError::CorruptState)?;
        files.push(FileEntry { name, content });
    }
    let mut state = ShellState::new(0);
    state.workspaces.resize_with(workspace_count, || {
        WorkspaceState::new("Workspace", "untitled.md", "")
    });
    state.current_workspace = current_workspace;
    let workspace = &mut state.workspaces[current_workspace];
    workspace.name = workspace_name;
    workspace.files = files;
    workspace.active_file = active_file.min(workspace.files.len().saturating_sub(1));
    workspace.editor = EditorState {
        content: editor_content,
        cursor_byte,
        dirty,
        preedit: String::new(),
    };
    state.windows.clear();
    state.next_z = 1;
    state.scale_percent = scale_percent;
    state.reduced_motion = reduced_motion;
    for kind in LAUNCHER_ITEMS {
        if open_mask & (1 << kind.code()) != 0 {
            let logical = kind.logical_rect();
            let physical = state.scaled_rect(logical);
            let z = state.next_z;
            state.next_z = state.next_z.wrapping_add(1);
            state.windows.push(WindowInfo {
                kind,
                logical_rect: logical,
                physical_rect: physical,
                z,
            });
        }
    }
    state.focused_window = focused_window;
    state.spring = Spring::new(
        focused_window
            .map(|kind| kind.logical_rect()[0])
            .unwrap_or(0.0),
    );
    state.update_announcement();
    Ok(state)
}

// Silence an unused constant warning if MAX_OBJECTS changes in future storage configs.
const _: () = assert!(MAX_PERSIST_FILES < MAX_OBJECTS);
