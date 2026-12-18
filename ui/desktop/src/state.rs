//! Deterministic headless desktop controller integrating the real `auxos-shell`,
//! `auxos-generated-ui`, `auxos-accessibility`, `auxos-compositor` and `auxos-graphics` models.

use core::fmt::{self, Write as _};

use auxos_accessibility::contrast::ContrastMode;
use auxos_accessibility::error::AccessError;
use auxos_accessibility::geometry::{LayoutDirection, Rect};
use auxos_accessibility::session::{
    AccessibilitySession, InputSource, Key as AccessKey, Preferences,
};
use auxos_accessibility::tree::{AccessibleNode, AccessibleTree, Action, LiveKind, NodeId, Role};
use auxos_compositor::{Compositor, InputKind, InputResult, SurfaceId};
use auxos_generated_ui::{
    GeneratedUi, InputProvenance as UiProvenance, Node as ViewNode, Role as ViewRole, UiEvent,
    ViewError,
};
use auxos_graphics::{GraphicsError, ProtectedSurface};
use auxos_shell::{
    EditorState, FileEntry, LAUNCHER_ITEMS, ShellEvent, ShellKey, ShellState, WindowKind,
    WorkspaceState,
};
use auxos_surface_platform::input::InputProvenance;
use auxos_surface_platform::inspector::{
    PROTECTED_DETAIL_KEY, PROTECTED_REGION_KEY, PROTECTED_TITLE_KEY, ROOT_KEY,
};
use auxos_surface_platform::semantic::{
    PROTECTED_DETAIL_PATH, PROTECTED_KEY_PATH, PROTECTED_TITLE_PATH, TinyText,
};
use auxos_theme::Appearance;

use crate::layout::{
    DesignRect, PROTECTED_BAND, WindowId, assistant_content_box, control_center_rect,
    control_center_toggle_rect, editor_file_row_rect, editor_main_rect, map_generated_rect,
    monitor_live_rect, palette_input_rect, palette_item_rect, palette_rect, protected_cancel_rect,
    protected_confirm_rect, terminal_input_rect, to_logical_float_rect, to_logical_rect,
    top_bar_command_rect, top_bar_control_center_rect, top_bar_notifications_rect, top_bar_rect,
    top_bar_workspace_rect,
};
use crate::model::{
    APP_NAME, ASSISTANT_VIEW_SOURCE, Accent, AssistantNodeScene, AssistantScene, CLOCK_DATE,
    CLOCK_TIME, CONTROL_TOGGLES, ControlCenterScene, DesktopScene, EditorScene, FileScene,
    MONITOR_METRICS, MONITOR_PROCESSES, MonitorScene, NotificationScene, PALETTE_COMMANDS,
    PROTECTED_CANCEL_KEY, PROTECTED_CANCEL_LABEL, PROTECTED_CONFIRM_KEY, PROTECTED_CONFIRM_LABEL,
    PROTECTED_REQUEST, PROTECTED_TITLE, PaletteCommand, PaletteItemScene, PaletteScene,
    ProtectedPromptScene, TerminalScene, ToggleScene, WindowScene,
};
use crate::theme::Theme;

const SHELL_CLIENT: u32 = 10;
const ASSISTANT_CLIENT: u32 = 20;
const BASE_TICK: u64 = 840_000;
const EDITOR_BUFFER_KEY: &str = "editor-buffer";
const TERMINAL_INPUT_KEY: &str = "terminal-input";
const PALETTE_INPUT_KEY: &str = "palette-input";
const TOPBAR_WORKSPACE_KEY: &str = "topbar-workspace";
const TOPBAR_COMMAND_KEY: &str = "topbar-command";
const TOPBAR_NOTIFICATIONS_KEY: &str = "topbar-notifications";
const TOPBAR_CONTROL_CENTER_KEY: &str = "topbar-control-center";
const MONITOR_LIVE_KEY: &str = "monitor-live";
const PROTECTED_DIALOG_KEY: &str = "protected-dialog";

const STUDIO_NOTES: &str = "# Studio notes\n- Ship a calm, local-first desktop\n- Protected approval is system-owned\n- Every surface is keyboard reachable\n- Tokens drive preview and product UI\n\n## Today\n- Review release notes\n- Run the offline build\n";
const STUDIO_PLAN: &str = "# Project plan\n- Finalize desktop shell polish\n- Verify protected approval flow\n- Run the deterministic preview check\n";
const RELEASE_NOTES: &str = "# Release notes\n- Verified offline build\n- Zero warnings across the workspace\n- Protected approval remains system-owned\n";
const READING_LIST: &str =
    "# Reading list\n- Calm interfaces\n- Local-first systems\n- Accessible defaults\n";
const IDEAS: &str =
    "# Ideas\n- Soft ambient depth\n- Warm amber highlights\n- Quiet, confident typography\n";

/// Errors surfaced while constructing or validating the showcase state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopError {
    Accessibility(AccessError),
    Generated(ViewError),
    Graphics(GraphicsError),
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accessibility(error) => write!(f, "accessibility:{error}"),
            Self::Generated(error) => write!(f, "generated:{error}"),
            Self::Graphics(error) => write!(f, "graphics:{error}"),
        }
    }
}

impl std::error::Error for DesktopError {}

impl From<AccessError> for DesktopError {
    fn from(error: AccessError) -> Self {
        Self::Accessibility(error)
    }
}

impl From<ViewError> for DesktopError {
    fn from(error: ViewError) -> Self {
        Self::Generated(error)
    }
}

impl From<GraphicsError> for DesktopError {
    fn from(error: GraphicsError) -> Self {
        Self::Graphics(error)
    }
}

/// Keyboard events understood by the desktop controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopKey {
    Tab,
    BackTab,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Home,
    End,
    Enter,
    Escape,
    Backspace,
    Char(char),
    OpenPalette,
    ToggleControlCenter,
    NextWorkspace,
    CloseWindow,
    Save,
    CycleScale,
    ToggleReducedMotion,
    ToggleDirection,
    CycleContrast,
    SecureAttention,
    DismissNotification,
}

/// Result of a keyboard or activation interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopEvent {
    None,
    Ignored,
    ProtectedBlocked,
    FocusChanged(Option<String>),
    PaletteToggled(bool),
    PaletteQueryChanged,
    PaletteSelectionChanged(usize),
    WindowOpened(WindowId),
    WindowFocused(WindowId),
    WindowClosed(WindowId),
    WorkspaceSwitched(usize),
    FileOpened(String),
    EditorEdited,
    Saved(String),
    TerminalOutput(String),
    AssistantEdited,
    AssistantAction(String),
    AssistantToggled(bool),
    GeneratedDenied,
    ToggleChanged(String, bool),
    ControlCenterToggled(bool),
    ScaleChanged(u32),
    DirectionChanged(LayoutDirection),
    ReducedMotionChanged(bool),
    ContrastChanged(ContrastMode),
    NotificationDismissed(u32),
    ProtectedPromptShown,
    ProtectedApproved,
    ProtectedCancelled,
    ProtectedInputDenied,
}

struct TreeInputs<'a> {
    shell: &'a ShellState,
    generated: &'a GeneratedUi,
    open_windows: &'a [bool; 4],
    palette_open: bool,
    palette_query: &'a str,
    control_center_open: bool,
    toggles: &'a [bool; 4],
    assistant_pinned: bool,
    monitor_live: bool,
    status_message: &'a str,
    prompt_visible: bool,
}

/// Headless AuxOS desktop showcase state machine.
#[derive(Debug)]
pub struct DesktopState {
    shell: ShellState,
    compositor: Compositor,
    generated: GeneratedUi,
    session: AccessibilitySession,
    open_windows: [bool; 4],
    surfaces: [Option<SurfaceId>; 4],
    palette_open: bool,
    palette_query: String,
    palette_selection: usize,
    control_center_open: bool,
    toggles: [bool; 4],
    brightness: u8,
    volume: u8,
    assistant_pinned: bool,
    monitor_live: bool,
    appearance: Appearance,
    status_message: String,
    accessibility_error: Option<AccessError>,
}

impl DesktopState {
    /// Build the ready desktop (protected prompt hidden, two notifications not yet seeded).
    pub fn new() -> Result<Self, DesktopError> {
        let shell = seed_shell();
        let mut compositor = Compositor::new(SHELL_CLIENT);
        let mut surfaces: [Option<SurfaceId>; 4] = [None; 4];
        for id in WindowId::ALL {
            let client = if id == WindowId::Notes {
                ASSISTANT_CLIENT
            } else {
                SHELL_CLIENT
            };
            let rect = to_logical_float_rect(id.base_rect());
            if let Ok(surface) = compositor.create_surface(client, rect, true) {
                surfaces[id.index()] = Some(surface);
            }
        }
        let generated = GeneratedUi::new(ASSISTANT_VIEW_SOURCE)?;
        let open_windows = [true; 4];
        let palette_open = false;
        let palette_query = String::new();
        let palette_selection = 0;
        let control_center_open = true;
        let toggles = [true, true, false, true];
        let brightness = 72;
        let volume = 38;
        let assistant_pinned = false;
        let monitor_live = true;
        let status_message = "Ready. Protected approval requires hardware input.".to_string();
        let prompt_visible = compositor.prompt_visible();
        let tree = {
            let inputs = TreeInputs {
                shell: &shell,
                generated: &generated,
                open_windows: &open_windows,
                palette_open,
                palette_query: &palette_query,
                control_center_open,
                toggles: &toggles,
                assistant_pinned,
                monitor_live,
                status_message: &status_message,
                prompt_visible,
            };
            build_accessible_tree(&inputs)?
        };
        let session = AccessibilitySession::new(tree, Preferences::default())?;
        let state = Self {
            shell,
            compositor,
            generated,
            session,
            open_windows,
            surfaces,
            palette_open,
            palette_query,
            palette_selection,
            control_center_open,
            toggles,
            brightness,
            volume,
            assistant_pinned,
            monitor_live,
            appearance: Appearance::Dark,
            status_message,
            accessibility_error: None,
        };
        state.validate_protected_layout()?;
        Ok(state)
    }

    /// Build the canonical preview scene: seeded terminal/notifications and the active
    /// system-owned protected approval prompt.
    pub fn showcase() -> Result<Self, DesktopError> {
        let mut state = Self::new()?;
        state.seed_showcase();
        Ok(state)
    }

    /// Build the canonical preview scene in an explicit Ink & Lumen appearance.
    pub fn showcase_with_appearance(appearance: Appearance) -> Result<Self, DesktopError> {
        let mut state = Self::showcase()?;
        state.set_appearance(appearance);
        Ok(state)
    }

    pub fn appearance(&self) -> Appearance {
        self.appearance
    }

    /// Select the presentation appearance. High contrast switches the accessibility contrast mode
    /// to High; leaving high contrast returns to Normal contrast.
    pub fn set_appearance(&mut self, appearance: Appearance) {
        let contrast_mode = self.session.contrast_mode();
        let target_mode = match appearance {
            Appearance::HighContrast => ContrastMode::High,
            Appearance::Dark | Appearance::Light if contrast_mode == ContrastMode::High => {
                ContrastMode::Normal
            }
            Appearance::Dark | Appearance::Light => contrast_mode,
        };
        if self.appearance == appearance && contrast_mode == target_mode {
            return;
        }
        self.appearance = appearance;
        if target_mode != contrast_mode {
            self.session.set_contrast_mode(target_mode);
        }
        self.status_message = format!("Appearance {}.", appearance.name());
        self.sync_accessibility();
    }

    pub fn shell(&self) -> &ShellState {
        &self.shell
    }

    pub fn compositor(&self) -> &Compositor {
        &self.compositor
    }

    pub fn session(&self) -> &AccessibilitySession {
        &self.session
    }

    pub fn generated_ui(&self) -> &GeneratedUi {
        &self.generated
    }

    pub fn accessibility_error(&self) -> Option<AccessError> {
        self.accessibility_error
    }

    pub fn open_windows(&self) -> [bool; 4] {
        self.open_windows
    }

    pub fn status_message(&self) -> &str {
        &self.status_message
    }

    /// Current focus order from the accessibility session (modal-aware).
    pub fn focus_order(&self) -> Vec<String> {
        let tree = self.session.tree();
        self.session
            .focus_order()
            .into_iter()
            .filter_map(|id| tree.node(id))
            .map(|node| node.key.clone())
            .collect()
    }

    /// Advance spring/motion by `dt_seconds` (capped internally by the shell spring).
    pub fn advance_motion(&mut self, dt_seconds: f32) {
        self.shell.advance_spring(dt_seconds);
    }

    /// Validate the preview layout and system-owned protected band with `auxos-graphics`.
    pub fn validate_protected_layout(&self) -> Result<(), GraphicsError> {
        let protected = ProtectedSurface::system();
        let mut nodes = vec![
            semantic_node(ROOT_KEY, ROOT_KEY, "group", [0.0, 0.0, 640.0, 400.0], ""),
            semantic_node(
                PROTECTED_REGION_KEY,
                PROTECTED_KEY_PATH,
                "region",
                protected.rect(),
                "",
            ),
            semantic_node(
                PROTECTED_TITLE_KEY,
                PROTECTED_TITLE_PATH,
                "text",
                [14.0, 334.0, 500.0, 8.0],
                protected.title(),
            ),
            semantic_node(
                PROTECTED_DETAIL_KEY,
                PROTECTED_DETAIL_PATH,
                "text",
                [14.0, 354.0, 500.0, 8.0],
                protected.detail(),
            ),
        ];
        let window_nodes: [(&'static str, &'static str, WindowId); 4] = [
            (
                "window-files-editor",
                "desktop/window-files-editor",
                WindowId::FilesEditor,
            ),
            (
                "window-terminal",
                "desktop/window-terminal",
                WindowId::Terminal,
            ),
            ("window-notes", "desktop/window-notes", WindowId::Notes),
            (
                "window-monitor",
                "desktop/window-monitor",
                WindowId::Monitor,
            ),
        ];
        let rtl = self.session.preferences().direction == LayoutDirection::Rtl;
        for (key, path, id) in window_nodes {
            if self.open_windows[id.index()] {
                nodes.push(semantic_node(
                    key,
                    path,
                    "region",
                    to_logical_float_rect(id.rect(rtl)),
                    id.title(),
                ));
            }
        }
        protected.validate_semantics(&nodes)
    }

    /// Snapshot the deterministic scene consumed by the SVG renderer.
    pub fn scene(&self) -> DesktopScene {
        let prefs = self.session.preferences();
        let direction = prefs.direction;
        let rtl = direction == LayoutDirection::Rtl;
        let focus_key = self.session.focused_key().map(str::to_string);
        let workspace = self.shell.current_workspace();
        let workspace_names = self
            .shell
            .workspaces
            .iter()
            .map(|item| item.name.clone())
            .collect();
        let focused_window = self.focused_window_id();
        let windows = WindowId::ALL
            .iter()
            .filter(|id| self.open_windows[id.index()])
            .map(|id| WindowScene {
                id: *id,
                title: id.title().to_string(),
                subtitle: match id {
                    WindowId::FilesEditor => workspace.name.clone(),
                    WindowId::Terminal => "auxos-shell".to_string(),
                    WindowId::Notes => "local · private".to_string(),
                    WindowId::Monitor => {
                        if self.monitor_live {
                            "live".to_string()
                        } else {
                            "paused".to_string()
                        }
                    }
                },
                rect: id.rect(rtl),
                focused: focused_window == Some(*id),
            })
            .collect();
        let editor = self.editor_scene(workspace);
        let terminal = TerminalScene {
            lines: self.shell.terminal_lines.clone(),
            input: self.shell.terminal_command.clone(),
        };
        let assistant = self.assistant_scene(rtl, focus_key.as_deref());
        let monitor = MonitorScene {
            metrics: MONITOR_METRICS.to_vec(),
            processes: MONITOR_PROCESSES.to_vec(),
            live: self.monitor_live,
            uptime: "4h 12m",
        };
        let toggles = CONTROL_TOGGLES
            .iter()
            .enumerate()
            .map(|(index, spec)| {
                let on = self.toggles[index];
                ToggleScene {
                    key: spec.key.to_string(),
                    label: spec.label.to_string(),
                    detail: if on {
                        spec.on_detail.to_string()
                    } else {
                        spec.off_detail.to_string()
                    },
                    on,
                    icon: spec.icon,
                }
            })
            .collect();
        let notifications = self.notification_scenes();
        let control_center = ControlCenterScene {
            open: self.control_center_open,
            toggles,
            notifications,
            brightness: self.brightness,
            volume: self.volume,
        };
        let palette = if self.palette_open {
            let commands = filtered_palette_commands(&self.palette_query);
            let items: Vec<PaletteItemScene> = commands
                .iter()
                .map(|command| PaletteItemScene {
                    key: command.key.to_string(),
                    label: command.label.to_string(),
                    hint: command.hint.to_string(),
                    icon: command.icon,
                })
                .collect();
            let count = items.len();
            let selected = if let Some(index) = focus_key
                .as_deref()
                .and_then(|key| items.iter().position(|item| item.key == key))
            {
                index
            } else if count == 0 {
                0
            } else {
                self.palette_selection.min(count - 1)
            };
            Some(PaletteScene {
                query: self.palette_query.clone(),
                items,
                selected,
                input_focused: focus_key.as_deref() == Some(PALETTE_INPUT_KEY),
            })
        } else {
            None
        };
        let protected_prompt = if self.compositor.prompt_visible() {
            let protected = ProtectedSurface::system();
            Some(ProtectedPromptScene {
                overline: protected.title().to_string(),
                title: PROTECTED_TITLE.to_string(),
                detail: protected.detail().to_string(),
                request: PROTECTED_REQUEST.to_string(),
                cancel_key: PROTECTED_CANCEL_KEY.to_string(),
                confirm_key: PROTECTED_CONFIRM_KEY.to_string(),
                focused_key: focus_key.clone(),
                hardware_only: true,
            })
        } else {
            None
        };
        let theme = Theme::for_scene(
            self.session.contrast_mode(),
            self.appearance,
            rtl,
            prefs.reduced_motion,
        );
        DesktopScene {
            theme,
            app_name: APP_NAME,
            clock_time: CLOCK_TIME,
            clock_date: CLOCK_DATE,
            workspace_index: self.shell.current_workspace,
            workspace_names,
            workspace_name: workspace.name.clone(),
            rtl,
            direction,
            scale_percent: prefs.scale_percent,
            reduced_motion: prefs.reduced_motion,
            contrast_mode: theme.mode,
            appearance: theme.appearance,
            focus_key,
            status_message: self.status_message.clone(),
            windows,
            editor,
            terminal,
            assistant,
            monitor,
            control_center,
            palette,
            protected_prompt,
            unread_notifications: self.shell.unread_notifications(),
        }
    }

    /// Dispatch one keyboard interaction with the given input provenance.
    pub fn handle_key(&mut self, key: DesktopKey, provenance: InputProvenance) -> DesktopEvent {
        if self.compositor.prompt_visible() {
            return self.handle_protected_key(key, provenance);
        }
        if self.palette_open {
            return self.handle_palette_key(key, provenance);
        }
        match key {
            DesktopKey::OpenPalette => self.open_palette(),
            DesktopKey::ToggleControlCenter => self.toggle_control_center(),
            DesktopKey::NextWorkspace => self.next_workspace(),
            DesktopKey::CloseWindow => self.close_focused_window(),
            DesktopKey::Save => self.save_editor(),
            DesktopKey::CycleScale => self.cycle_scale(),
            DesktopKey::ToggleReducedMotion => self.toggle_reduced_motion(),
            DesktopKey::ToggleDirection => self.toggle_direction(),
            DesktopKey::CycleContrast => self.cycle_contrast(),
            DesktopKey::SecureAttention => self.request_secure_attention(provenance),
            DesktopKey::DismissNotification => self.dismiss_notification(),
            DesktopKey::Tab
            | DesktopKey::BackTab
            | DesktopKey::ArrowUp
            | DesktopKey::ArrowDown
            | DesktopKey::ArrowLeft
            | DesktopKey::ArrowRight
            | DesktopKey::Home
            | DesktopKey::End => self.handle_navigation(key),
            DesktopKey::Escape => self.handle_escape(),
            DesktopKey::Enter => self.handle_enter(provenance),
            DesktopKey::Char(ch) => self.handle_text_key(DesktopKey::Char(ch)),
            DesktopKey::Backspace => self.handle_text_key(DesktopKey::Backspace),
        }
    }

    fn editor_scene(&self, workspace: &WorkspaceState) -> EditorScene {
        let active_file = workspace.active_file();
        let file_name = active_file
            .map(|file| file.name.clone())
            .unwrap_or_else(|| "-".to_string());
        let editor_content = &workspace.editor.content;
        let mut cursor = workspace.editor.cursor_byte.min(editor_content.len());
        while cursor > 0 && !editor_content.is_char_boundary(cursor) {
            cursor -= 1;
        }
        let before = &editor_content[..cursor];
        let cursor_line = before.matches('\n').count();
        let cursor_column = before
            .rsplit('\n')
            .next()
            .map(|tail| tail.chars().count())
            .unwrap_or(0);
        let files = workspace
            .files
            .iter()
            .enumerate()
            .map(|(index, file)| {
                let slug = slugify(&file.name);
                FileScene {
                    name: file.name.clone(),
                    key: format!("file-{slug}"),
                    slug,
                    active: index == workspace.active_file,
                    selected: index == self.shell.files_selection,
                }
            })
            .collect();
        EditorScene {
            file_name,
            content: workspace.editor.content.clone(),
            dirty: workspace.editor.dirty,
            files,
            cursor_line,
            cursor_column,
        }
    }

    fn assistant_scene(&self, rtl: bool, focus_key: Option<&str>) -> AssistantScene {
        let window = WindowId::Notes.rect(rtl);
        let target = assistant_content_box(window);
        let mut nodes = Vec::new();
        let view = self.generated.view();
        collect_assistant_nodes(
            view.root(),
            target,
            focus_key,
            self.assistant_pinned,
            &mut nodes,
        );
        AssistantScene {
            pinned: self.assistant_pinned,
            model: view.model(),
            nodes,
        }
    }

    fn notification_scenes(&self) -> Vec<NotificationScene> {
        self.shell
            .notifications
            .iter()
            .enumerate()
            .map(|(index, notification)| {
                let (title, detail) = match notification.text.split_once(" · ") {
                    Some((title, detail)) => (title.to_string(), detail.to_string()),
                    None => (notification.text.clone(), String::new()),
                };
                let seconds = self
                    .shell
                    .now_tick
                    .saturating_sub(notification.created_tick)
                    / 1000;
                let time = if seconds < 60 {
                    "now".to_string()
                } else if seconds < 3600 {
                    format!("{}m", seconds / 60)
                } else {
                    format!("{}h", seconds / 3600)
                };
                let accent = match index % 4 {
                    0 => Accent::Amber,
                    1 => Accent::Teal,
                    2 => Accent::Indigo,
                    _ => Accent::Rose,
                };
                NotificationScene {
                    id: notification.id,
                    title,
                    detail,
                    time,
                    unread: !notification.read,
                    accent,
                }
            })
            .collect()
    }

    fn focused_window_id(&self) -> Option<WindowId> {
        if let Some(id) = self
            .session
            .focused_key()
            .and_then(window_of_focus_key)
            .filter(|id| self.open_windows[id.index()])
        {
            return Some(id);
        }
        let mapped = match self.shell.focused_window {
            Some(WindowKind::Editor) | Some(WindowKind::Files) => Some(WindowId::FilesEditor),
            Some(WindowKind::Terminal) => Some(WindowId::Terminal),
            Some(WindowKind::Tasks) => Some(WindowId::Monitor),
            Some(WindowKind::Search) => Some(WindowId::Notes),
            None => None,
        }?;
        if self.open_windows[mapped.index()] {
            Some(mapped)
        } else {
            WindowId::ALL
                .iter()
                .find(|id| self.open_windows[id.index()])
                .copied()
        }
    }

    fn tree_inputs(&self) -> TreeInputs<'_> {
        TreeInputs {
            shell: &self.shell,
            generated: &self.generated,
            open_windows: &self.open_windows,
            palette_open: self.palette_open,
            palette_query: &self.palette_query,
            control_center_open: self.control_center_open,
            toggles: &self.toggles,
            assistant_pinned: self.assistant_pinned,
            monitor_live: self.monitor_live,
            status_message: &self.status_message,
            prompt_visible: self.compositor.prompt_visible(),
        }
    }

    fn sync_accessibility(&mut self) {
        let tree = {
            let inputs = self.tree_inputs();
            build_accessible_tree(&inputs)
        };
        match tree {
            Ok(tree) => match self.session.sync_tree(tree) {
                Ok(()) => {
                    self.accessibility_error = None;
                    self.reconcile_focus();
                }
                Err(error) => self.accessibility_error = Some(error),
            },
            Err(error) => self.accessibility_error = Some(error),
        }
    }

    fn reconcile_focus(&mut self) {
        let Some(key) = self.session.focused_key().map(str::to_string) else {
            return;
        };
        if key.starts_with("assistant-") {
            let _ = self.generated.focus_key(&key);
            return;
        }
        self.focus_shell_for_key(&key);
    }

    fn focus_shell_for_key(&mut self, key: &str) {
        match key {
            value if value.starts_with("file-") => {
                shell_focus_window(&mut self.shell, WindowKind::Files);
            }
            EDITOR_BUFFER_KEY => shell_focus_window(&mut self.shell, WindowKind::Editor),
            TERMINAL_INPUT_KEY => shell_focus_window(&mut self.shell, WindowKind::Terminal),
            MONITOR_LIVE_KEY => shell_focus_window(&mut self.shell, WindowKind::Tasks),
            _ => {}
        }
    }

    fn focus_node(&mut self, key: &str) -> bool {
        match self.session.focus_key(key) {
            Ok(_) => {
                self.reconcile_focus();
                true
            }
            Err(_) => false,
        }
    }

    fn seed_showcase(&mut self) {
        self.shell.now_tick = 600_000;
        let _ = self
            .shell
            .push_notification("Build completed · 12s, 0 warnings");
        self.shell.now_tick = 720_000;
        let _ = self
            .shell
            .push_notification("Design review · Starts in 20 minutes");
        self.shell.now_tick = BASE_TICK;
        for command in ["ls", "tasks", "open release.md", "open notes.md"] {
            shell_focus_window(&mut self.shell, WindowKind::Terminal);
            for ch in command.chars() {
                let _ = self.shell.handle_key(ShellKey::Char(ch));
            }
            let _ = self.shell.handle_key(ShellKey::Enter);
        }
        shell_focus_window(&mut self.shell, WindowKind::Editor);
        self.sync_accessibility();
        let _ = self.handle_key(
            DesktopKey::SecureAttention,
            InputProvenance::HardwareTrusted,
        );
    }

    fn open_palette(&mut self) -> DesktopEvent {
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_selection = 0;
        self.status_message = "Command palette opened.".to_string();
        self.sync_accessibility();
        let _ = self.focus_node(PALETTE_INPUT_KEY);
        DesktopEvent::PaletteToggled(true)
    }

    fn close_palette(&mut self, return_focus: bool) -> DesktopEvent {
        if !self.palette_open {
            return DesktopEvent::Ignored;
        }
        self.palette_open = false;
        self.palette_query.clear();
        self.palette_selection = 0;
        self.sync_accessibility();
        if return_focus && !self.compositor.prompt_visible() {
            let _ = self.focus_node(TOPBAR_COMMAND_KEY);
        }
        DesktopEvent::PaletteToggled(false)
    }

    fn edit_palette_query(&mut self, ch: Option<char>) -> DesktopEvent {
        match ch {
            Some(value) => self.palette_query.push(value),
            None => {
                let _ = self.palette_query.pop();
            }
        }
        self.palette_selection = 0;
        self.sync_accessibility();
        if self.session.focused_key() != Some(PALETTE_INPUT_KEY) {
            let _ = self.focus_node(PALETTE_INPUT_KEY);
        }
        DesktopEvent::PaletteQueryChanged
    }

    fn move_palette_selection(&mut self, delta: i32) -> DesktopEvent {
        let count = filtered_palette_commands(&self.palette_query).len();
        if count == 0 {
            self.palette_selection = 0;
            return DesktopEvent::PaletteSelectionChanged(0);
        }
        if self.session.focused_key() == Some(PALETTE_INPUT_KEY) {
            let step = if delta >= 0 { 1 } else { count - 1 };
            self.palette_selection = (self.palette_selection.min(count - 1) + step) % count;
            return DesktopEvent::PaletteSelectionChanged(self.palette_selection);
        }
        let nav_key = if delta >= 0 {
            DesktopKey::ArrowDown
        } else {
            DesktopKey::ArrowUp
        };
        let event = self.handle_navigation(nav_key);
        self.sync_palette_selection_to_focus();
        event
    }

    fn sync_palette_selection_to_focus(&mut self) {
        let Some(focused) = self.session.focused_key().map(str::to_string) else {
            return;
        };
        let commands = filtered_palette_commands(&self.palette_query);
        if let Some(index) = commands.iter().position(|command| command.key == focused) {
            self.palette_selection = index;
        }
    }

    fn handle_palette_key(&mut self, key: DesktopKey, provenance: InputProvenance) -> DesktopEvent {
        match key {
            DesktopKey::OpenPalette | DesktopKey::Escape => self.close_palette(true),
            DesktopKey::SecureAttention => self.request_secure_attention(provenance),
            DesktopKey::ToggleControlCenter => {
                let _ = self.close_palette(false);
                self.toggle_control_center()
            }
            DesktopKey::Enter => self.activate_palette_item(provenance),
            DesktopKey::Char(ch) => self.edit_palette_query(Some(ch)),
            DesktopKey::Backspace => self.edit_palette_query(None),
            DesktopKey::ArrowDown => self.move_palette_selection(1),
            DesktopKey::ArrowUp => self.move_palette_selection(-1),
            DesktopKey::Tab
            | DesktopKey::BackTab
            | DesktopKey::ArrowLeft
            | DesktopKey::ArrowRight
            | DesktopKey::Home
            | DesktopKey::End => {
                let event = self.handle_navigation(key);
                self.sync_palette_selection_to_focus();
                event
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn activate_palette_item(&mut self, provenance: InputProvenance) -> DesktopEvent {
        let commands = filtered_palette_commands(&self.palette_query);
        if commands.is_empty() {
            return DesktopEvent::Ignored;
        }
        let focused = self.session.focused_key().map(str::to_string);
        let command = focused
            .as_deref()
            .and_then(|key| commands.iter().copied().find(|command| command.key == key))
            .or_else(|| {
                commands
                    .get(self.palette_selection.min(commands.len() - 1))
                    .copied()
            });
        let Some(command) = command else {
            return DesktopEvent::Ignored;
        };
        self.palette_open = false;
        self.palette_query.clear();
        self.palette_selection = 0;
        self.execute_palette_command(command, provenance)
    }

    fn execute_palette_command(
        &mut self,
        command: &'static PaletteCommand,
        provenance: InputProvenance,
    ) -> DesktopEvent {
        match command.id {
            "open-editor" => self.open_window(WindowId::FilesEditor, EDITOR_BUFFER_KEY),
            "open-terminal" => self.open_window(WindowId::Terminal, TERMINAL_INPUT_KEY),
            "open-notes" => self.open_window(WindowId::Notes, "assistant-note"),
            "open-monitor" => self.open_window(WindowId::Monitor, MONITOR_LIVE_KEY),
            "toggle-controls" => self.toggle_control_center(),
            "next-workspace" => self.next_workspace(),
            "cycle-scale" => self.cycle_scale(),
            "toggle-motion" => self.toggle_reduced_motion(),
            "toggle-rtl" => self.toggle_direction(),
            "cycle-contrast" => self.cycle_contrast(),
            "secure-attention" => self.request_secure_attention(provenance),
            _ => DesktopEvent::Ignored,
        }
    }

    fn open_window(&mut self, id: WindowId, focus_key: &str) -> DesktopEvent {
        let was_open = self.open_windows[id.index()];
        if !was_open {
            self.open_windows[id.index()] = true;
            if let Some(surface) = self.surfaces[id.index()] {
                let _ = self.compositor.set_surface_visible(surface, true);
            }
        }
        self.open_shell_window(id);
        self.status_message = format!("{} window ready.", id.title());
        self.sync_accessibility();
        let _ = self.focus_node(focus_key);
        if was_open {
            DesktopEvent::WindowFocused(id)
        } else {
            DesktopEvent::WindowOpened(id)
        }
    }

    fn open_shell_window(&mut self, id: WindowId) {
        match id {
            WindowId::FilesEditor => {
                shell_focus_window(&mut self.shell, WindowKind::Files);
                shell_focus_window(&mut self.shell, WindowKind::Editor);
            }
            WindowId::Terminal => shell_focus_window(&mut self.shell, WindowKind::Terminal),
            WindowId::Notes => {}
            WindowId::Monitor => shell_focus_window(&mut self.shell, WindowKind::Tasks),
        }
    }

    fn close_focused_window(&mut self) -> DesktopEvent {
        let Some(id) = self.session.focused_key().and_then(window_of_focus_key) else {
            return DesktopEvent::Ignored;
        };
        if !self.open_windows[id.index()] {
            return DesktopEvent::Ignored;
        }
        self.open_windows[id.index()] = false;
        if let Some(surface) = self.surfaces[id.index()] {
            let _ = self.compositor.set_surface_visible(surface, false);
        }
        match id {
            WindowId::FilesEditor => {
                if matches!(
                    self.shell.focused_window,
                    Some(WindowKind::Editor) | Some(WindowKind::Files)
                ) {
                    shell_focus_window(&mut self.shell, WindowKind::Editor);
                    let _ = self.shell.handle_key(ShellKey::CloseWindow);
                }
            }
            WindowId::Terminal => {
                if self.shell.focused_window == Some(WindowKind::Terminal) {
                    let _ = self.shell.handle_key(ShellKey::CloseWindow);
                }
            }
            WindowId::Monitor => {
                if self.shell.focused_window == Some(WindowKind::Tasks) {
                    let _ = self.shell.handle_key(ShellKey::CloseWindow);
                }
            }
            WindowId::Notes => {}
        }
        self.status_message = format!("{} window closed.", id.title());
        self.sync_accessibility();
        let _ = self.focus_node(TOPBAR_COMMAND_KEY);
        DesktopEvent::WindowClosed(id)
    }

    fn save_editor(&mut self) -> DesktopEvent {
        match self.shell.handle_key(ShellKey::Save) {
            ShellEvent::Saved(name) => {
                self.status_message = format!("Saved {name}.");
                self.sync_accessibility();
                DesktopEvent::Saved(name)
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn next_workspace(&mut self) -> DesktopEvent {
        match self.shell.handle_key(ShellKey::WorkspaceNext) {
            ShellEvent::WorkspaceSwitched(index) => {
                let name = self.shell.current_workspace().name.clone();
                self.status_message = format!("Workspace {name}.");
                self.sync_accessibility();
                DesktopEvent::WorkspaceSwitched(index)
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn toggle_control_center(&mut self) -> DesktopEvent {
        self.control_center_open = !self.control_center_open;
        self.status_message = if self.control_center_open {
            "Control center opened.".to_string()
        } else {
            "Control center closed.".to_string()
        };
        self.sync_accessibility();
        let target = if self.control_center_open {
            "control-wifi"
        } else {
            TOPBAR_CONTROL_CENTER_KEY
        };
        let _ = self.focus_node(target);
        DesktopEvent::ControlCenterToggled(self.control_center_open)
    }

    fn cycle_scale(&mut self) -> DesktopEvent {
        let ShellEvent::ScaleChanged(percent) = self.shell.handle_key(ShellKey::ScaleCycle) else {
            return DesktopEvent::Ignored;
        };
        if self.session.set_scale(percent).is_err() {
            return DesktopEvent::Ignored;
        }
        self.status_message = format!("Display scale {percent} percent.");
        self.sync_accessibility();
        DesktopEvent::ScaleChanged(percent)
    }

    fn toggle_reduced_motion(&mut self) -> DesktopEvent {
        let next = !self.shell.reduced_motion;
        if self.shell.reduced_motion != next {
            let _ = self.shell.handle_key(ShellKey::ToggleReducedMotion);
        }
        self.session.set_reduced_motion(next);
        self.status_message = if next {
            "Reduced motion enabled.".to_string()
        } else {
            "Reduced motion disabled.".to_string()
        };
        self.sync_accessibility();
        DesktopEvent::ReducedMotionChanged(next)
    }

    fn toggle_direction(&mut self) -> DesktopEvent {
        let next = self.session.preferences().direction.toggled();
        self.session.set_direction(next);
        self.status_message = format!("Layout {}.", next.label());
        self.sync_accessibility();
        DesktopEvent::DirectionChanged(next)
    }

    fn cycle_contrast(&mut self) -> DesktopEvent {
        self.session.next_contrast();
        let mode = self.session.contrast_mode();
        self.status_message = format!("Contrast {}.", mode.label());
        self.sync_accessibility();
        DesktopEvent::ContrastChanged(mode)
    }

    fn dismiss_notification(&mut self) -> DesktopEvent {
        match self.shell.handle_key(ShellKey::DismissNotification) {
            ShellEvent::NotificationDismissed(id) => {
                self.status_message = "Notification dismissed.".to_string();
                self.sync_accessibility();
                DesktopEvent::NotificationDismissed(id)
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn request_secure_attention(&mut self, provenance: InputProvenance) -> DesktopEvent {
        match self
            .compositor
            .handle_input(InputKind::SecureAttention, provenance)
        {
            InputResult::SecureAttentionActivated => {
                self.palette_open = false;
                self.palette_query.clear();
                self.palette_selection = 0;
                self.status_message = "Protected approval requires hardware input.".to_string();
                self.sync_accessibility();
                DesktopEvent::ProtectedPromptShown
            }
            InputResult::DeniedSynthetic | InputResult::Ignored => {
                self.status_message = "Synthetic secure attention denied.".to_string();
                self.sync_accessibility();
                DesktopEvent::ProtectedInputDenied
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn cancel_protected(&mut self, provenance: InputProvenance) -> DesktopEvent {
        match provenance {
            InputProvenance::HardwareTrusted => match self
                .compositor
                .handle_input(InputKind::KeyEscape, provenance)
            {
                InputResult::PromptCancelled => {
                    self.status_message = "Protected approval cancelled.".to_string();
                    self.sync_accessibility();
                    DesktopEvent::ProtectedCancelled
                }
                _ => DesktopEvent::Ignored,
            },
            InputProvenance::SyntheticScripted => {
                let _ = self
                    .compositor
                    .handle_input(InputKind::KeyEscape, provenance);
                self.status_message = "Synthetic input denied at protected prompt.".to_string();
                self.sync_accessibility();
                DesktopEvent::ProtectedInputDenied
            }
        }
    }

    fn activate_protected(&mut self, key: &str, provenance: InputProvenance) -> DesktopEvent {
        match key {
            PROTECTED_CONFIRM_KEY => match self
                .compositor
                .handle_input(InputKind::KeyEnter, provenance)
            {
                InputResult::PromptApproved => {
                    self.status_message =
                        "Release notes approved and sent to the release channel.".to_string();
                    let _ = self
                        .shell
                        .push_notification("Release notes sent · Protected approval verified");
                    self.sync_accessibility();
                    DesktopEvent::ProtectedApproved
                }
                InputResult::DeniedSynthetic => {
                    self.status_message =
                        "Synthetic approval denied: hardware input required.".to_string();
                    self.sync_accessibility();
                    DesktopEvent::ProtectedInputDenied
                }
                _ => DesktopEvent::Ignored,
            },
            PROTECTED_CANCEL_KEY => self.cancel_protected(provenance),
            _ => DesktopEvent::ProtectedBlocked,
        }
    }

    fn handle_protected_key(
        &mut self,
        key: DesktopKey,
        provenance: InputProvenance,
    ) -> DesktopEvent {
        match key {
            DesktopKey::Tab
            | DesktopKey::BackTab
            | DesktopKey::ArrowUp
            | DesktopKey::ArrowDown
            | DesktopKey::ArrowLeft
            | DesktopKey::ArrowRight
            | DesktopKey::Home
            | DesktopKey::End => self.handle_navigation(key),
            DesktopKey::Enter => self.activate_focused(provenance),
            DesktopKey::Escape => self.cancel_protected(provenance),
            _ => DesktopEvent::ProtectedBlocked,
        }
    }

    fn handle_navigation(&mut self, key: DesktopKey) -> DesktopEvent {
        let access_key = match key {
            DesktopKey::Tab => AccessKey::Tab,
            DesktopKey::BackTab => AccessKey::BackTab,
            DesktopKey::ArrowUp => AccessKey::ArrowUp,
            DesktopKey::ArrowDown => AccessKey::ArrowDown,
            DesktopKey::ArrowLeft => AccessKey::ArrowLeft,
            DesktopKey::ArrowRight => AccessKey::ArrowRight,
            DesktopKey::Home => AccessKey::Home,
            DesktopKey::End => AccessKey::End,
            _ => return DesktopEvent::Ignored,
        };
        match self.session.handle_key(InputSource::Keyboard, access_key) {
            Ok(_) => {
                self.reconcile_focus();
                DesktopEvent::FocusChanged(self.session.focused_key().map(str::to_string))
            }
            Err(_) => DesktopEvent::Ignored,
        }
    }

    fn handle_escape(&mut self) -> DesktopEvent {
        if self.control_center_open
            && self
                .session
                .focused_key()
                .is_some_and(|key| key.starts_with("control-"))
        {
            return self.toggle_control_center();
        }
        DesktopEvent::Ignored
    }

    fn handle_enter(&mut self, provenance: InputProvenance) -> DesktopEvent {
        match self.session.focused_key() {
            Some(EDITOR_BUFFER_KEY) | Some(TERMINAL_INPUT_KEY) => {
                self.handle_text_key(DesktopKey::Enter)
            }
            _ => self.activate_focused(provenance),
        }
    }

    fn handle_text_key(&mut self, key: DesktopKey) -> DesktopEvent {
        let Some(focused) = self.session.focused_key().map(str::to_string) else {
            return DesktopEvent::Ignored;
        };
        match focused.as_str() {
            EDITOR_BUFFER_KEY => {
                self.focus_shell_for_key(EDITOR_BUFFER_KEY);
                let shell_key = match key {
                    DesktopKey::Char(ch) => ShellKey::Char(ch),
                    DesktopKey::Backspace => ShellKey::Backspace,
                    DesktopKey::Enter => ShellKey::Char('\n'),
                    _ => return DesktopEvent::Ignored,
                };
                let _ = self.shell.handle_key(shell_key);
                self.sync_accessibility();
                DesktopEvent::EditorEdited
            }
            TERMINAL_INPUT_KEY => {
                self.focus_shell_for_key(TERMINAL_INPUT_KEY);
                match key {
                    DesktopKey::Char(ch) => {
                        let _ = self.shell.handle_key(ShellKey::Char(ch));
                        self.sync_accessibility();
                        DesktopEvent::None
                    }
                    DesktopKey::Backspace => {
                        let _ = self.shell.handle_key(ShellKey::Backspace);
                        self.sync_accessibility();
                        DesktopEvent::None
                    }
                    DesktopKey::Enter => match self.shell.handle_key(ShellKey::Enter) {
                        ShellEvent::TerminalOutput(output) => {
                            self.status_message = format!("Terminal: {output}");
                            self.sync_accessibility();
                            DesktopEvent::TerminalOutput(output)
                        }
                        _ => DesktopEvent::Ignored,
                    },
                    _ => DesktopEvent::Ignored,
                }
            }
            "assistant-note" => {
                let Some(node) = self.generated.view().node("assistant-note") else {
                    return DesktopEvent::Ignored;
                };
                let next = match key {
                    DesktopKey::Char(ch) => format!("{}{ch}", node.value),
                    DesktopKey::Backspace => {
                        let mut chars: Vec<char> = node.value.chars().collect();
                        let _ = chars.pop();
                        chars.into_iter().collect::<String>()
                    }
                    _ => return DesktopEvent::Ignored,
                };
                match self.generated.edit("assistant-note", &next) {
                    Ok(UiEvent::Edited { .. }) => {
                        self.sync_accessibility();
                        DesktopEvent::AssistantEdited
                    }
                    Ok(_) => DesktopEvent::Ignored,
                    Err(_) => DesktopEvent::GeneratedDenied,
                }
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn activate_focused(&mut self, provenance: InputProvenance) -> DesktopEvent {
        let Some(key) = self.session.focused_key().map(str::to_string) else {
            return DesktopEvent::Ignored;
        };
        if self.compositor.prompt_visible() {
            return self.activate_protected(&key, provenance);
        }
        match key.as_str() {
            TOPBAR_WORKSPACE_KEY => self.next_workspace(),
            TOPBAR_COMMAND_KEY => self.open_palette(),
            TOPBAR_NOTIFICATIONS_KEY | TOPBAR_CONTROL_CENTER_KEY => self.toggle_control_center(),
            MONITOR_LIVE_KEY => {
                self.monitor_live = !self.monitor_live;
                self.status_message = if self.monitor_live {
                    "Live metrics resumed.".to_string()
                } else {
                    "Metrics paused.".to_string()
                };
                self.sync_accessibility();
                DesktopEvent::ToggleChanged(MONITOR_LIVE_KEY.to_string(), self.monitor_live)
            }
            value if value.starts_with("file-") => self.open_file_by_key(&key),
            value if value.starts_with("assistant-") => self.activate_generated(&key, provenance),
            value if value.starts_with("control-") => self.toggle_control(&key),
            _ => DesktopEvent::Ignored,
        }
    }

    fn open_file_by_key(&mut self, key: &str) -> DesktopEvent {
        let Some(slug) = key.strip_prefix("file-") else {
            return DesktopEvent::Ignored;
        };
        let workspace = self.shell.current_workspace();
        let Some(index) = workspace
            .files
            .iter()
            .position(|file| slugify(&file.name) == slug)
        else {
            return DesktopEvent::Ignored;
        };
        let file_count = workspace.files.len().max(1);
        shell_focus_window(&mut self.shell, WindowKind::Files);
        let mut guard = 0usize;
        while self.shell.files_selection != index && guard < file_count * 2 + 2 {
            let _ = self.shell.handle_key(ShellKey::ArrowDown);
            guard += 1;
        }
        match self.shell.handle_key(ShellKey::Enter) {
            ShellEvent::FileOpened(name) => {
                self.status_message = format!("Opened {name}.");
                self.sync_accessibility();
                let _ = self.focus_node(EDITOR_BUFFER_KEY);
                DesktopEvent::FileOpened(name)
            }
            _ => DesktopEvent::Ignored,
        }
    }

    fn activate_generated(&mut self, key: &str, provenance: InputProvenance) -> DesktopEvent {
        let ui_provenance = match provenance {
            InputProvenance::HardwareTrusted => UiProvenance::HardwareTrusted,
            InputProvenance::SyntheticScripted => UiProvenance::SyntheticScripted,
        };
        match self.generated.activate_key(key, ui_provenance) {
            Ok(UiEvent::Activated { action_id, .. }) => match action_id.as_str() {
                "summarize" => {
                    self.status_message = "Summary refreshed by local assistant.".to_string();
                    self.sync_accessibility();
                    DesktopEvent::AssistantAction(action_id)
                }
                "insert" => self.insert_assistant_note(),
                "pin" => {
                    self.assistant_pinned = !self.assistant_pinned;
                    self.status_message = if self.assistant_pinned {
                        "Release draft pinned to workspace.".to_string()
                    } else {
                        "Release draft unpinned.".to_string()
                    };
                    self.sync_accessibility();
                    DesktopEvent::AssistantToggled(self.assistant_pinned)
                }
                _ => {
                    self.status_message = format!("Assistant action {action_id}.");
                    self.sync_accessibility();
                    DesktopEvent::AssistantAction(action_id)
                }
            },
            Ok(_) => DesktopEvent::Ignored,
            Err(_) => DesktopEvent::GeneratedDenied,
        }
    }

    fn insert_assistant_note(&mut self) -> DesktopEvent {
        let Some(node) = self.generated.view().node("assistant-note") else {
            return DesktopEvent::Ignored;
        };
        let note = node.value.clone();
        if note.trim().is_empty() {
            self.status_message = "Assistant note is empty; nothing inserted.".to_string();
            self.sync_accessibility();
            return DesktopEvent::AssistantAction("insert".to_string());
        }
        shell_focus_window(&mut self.shell, WindowKind::Editor);
        let _ = self.shell.handle_key(ShellKey::Char('\n'));
        for ch in note.chars() {
            let _ = self.shell.handle_key(ShellKey::Char(ch));
        }
        self.status_message = "Inserted assistant note into the editor.".to_string();
        self.sync_accessibility();
        DesktopEvent::AssistantAction("insert".to_string())
    }

    fn toggle_control(&mut self, key: &str) -> DesktopEvent {
        for (index, spec) in CONTROL_TOGGLES.iter().enumerate() {
            if spec.key == key {
                self.toggles[index] = !self.toggles[index];
                self.status_message = format!(
                    "{} {}.",
                    spec.label,
                    if self.toggles[index] { "on" } else { "off" }
                );
                self.sync_accessibility();
                return DesktopEvent::ToggleChanged(spec.key.to_string(), self.toggles[index]);
            }
        }
        DesktopEvent::Ignored
    }
}

fn window_of_focus_key(key: &str) -> Option<WindowId> {
    if key.starts_with("file-") || key == EDITOR_BUFFER_KEY {
        Some(WindowId::FilesEditor)
    } else if key == TERMINAL_INPUT_KEY {
        Some(WindowId::Terminal)
    } else if key.starts_with("assistant-") {
        Some(WindowId::Notes)
    } else if key == MONITOR_LIVE_KEY {
        Some(WindowId::Monitor)
    } else {
        None
    }
}

fn slugify(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

pub(crate) fn filtered_palette_commands(query: &str) -> Vec<&'static PaletteCommand> {
    let needle = query.trim().to_lowercase();
    PALETTE_COMMANDS
        .iter()
        .filter(|command| {
            needle.is_empty()
                || command.label.to_lowercase().contains(&needle)
                || command.hint.to_lowercase().contains(&needle)
        })
        .collect()
}

fn seed_shell() -> ShellState {
    let mut shell = ShellState::new(0);
    shell.workspaces = vec![
        seed_workspace(
            "Studio",
            &[
                ("notes.md", STUDIO_NOTES),
                ("plan.md", STUDIO_PLAN),
                ("release.md", RELEASE_NOTES),
            ],
        ),
        seed_workspace(
            "Research",
            &[("reading.md", READING_LIST), ("ideas.md", IDEAS)],
        ),
    ];
    shell.current_workspace = 0;
    shell.windows.clear();
    shell.focused_window = None;
    shell.next_z = 1;
    shell.launcher_open = false;
    shell.files_selection = 0;
    shell.tasks_selection = 0;
    shell.terminal_lines.clear();
    shell.terminal_command.clear();
    shell.search_query.clear();
    shell.search_results.clear();
    shell.notifications.clear();
    shell.next_notification_id = 1;
    shell.scale_percent = 100;
    shell.reduced_motion = false;
    shell.now_tick = BASE_TICK;
    shell_focus_window(&mut shell, WindowKind::Files);
    shell_focus_window(&mut shell, WindowKind::Terminal);
    shell_focus_window(&mut shell, WindowKind::Tasks);
    shell_focus_window(&mut shell, WindowKind::Editor);
    shell
}

fn seed_workspace(name: &str, entries: &[(&str, &str)]) -> WorkspaceState {
    let files: Vec<FileEntry> = entries
        .iter()
        .map(|(file_name, content)| FileEntry {
            name: (*file_name).to_string(),
            content: (*content).to_string(),
        })
        .collect();
    let content = entries
        .first()
        .map(|(_, content)| (*content).to_string())
        .unwrap_or_default();
    let editor = EditorState {
        cursor_byte: content.len(),
        content,
        dirty: false,
        preedit: String::new(),
    };
    WorkspaceState {
        name: name.to_string(),
        files,
        active_file: 0,
        editor,
    }
}

fn shell_focus_window(shell: &mut ShellState, kind: WindowKind) {
    if shell.focused_window == Some(kind) {
        return;
    }
    if shell.launcher_open {
        let _ = shell.handle_key(ShellKey::Escape);
    }
    let _ = shell.handle_key(ShellKey::Launcher);
    let Some(index) = LAUNCHER_ITEMS.iter().position(|item| *item == kind) else {
        return;
    };
    for _ in 0..index {
        let _ = shell.handle_key(ShellKey::ArrowDown);
    }
    let _ = shell.handle_key(ShellKey::Enter);
}

fn build_accessible_tree(inputs: &TreeInputs<'_>) -> Result<AccessibleTree, AccessError> {
    let mut tree = AccessibleTree::application("AuxOS Desktop")?;
    let root = tree.root_id();
    let unread = inputs.shell.unread_notifications();

    let topbar = tree.add_child(
        root,
        AccessibleNode::new(
            "topbar",
            Role::Region,
            "Top bar",
            to_logical_rect(top_bar_rect()),
        ),
    )?;
    let workspace_name = inputs.shell.current_workspace().name.clone();
    let _ = tree.add_child(
        topbar,
        AccessibleNode::new(
            TOPBAR_WORKSPACE_KEY,
            Role::Button,
            &format!("Workspace: {workspace_name}. Switch workspace."),
            to_logical_rect(top_bar_workspace_rect(false)),
        )
        .with_focusable()
        .with_action(Action::Inspect),
    )?;
    let _ = tree.add_child(
        topbar,
        AccessibleNode::new(
            TOPBAR_COMMAND_KEY,
            Role::Button,
            "Open command palette",
            to_logical_rect(top_bar_command_rect()),
        )
        .with_focusable()
        .with_action(Action::Inspect),
    )?;
    let unread_description = if unread == 0 {
        "No unread notifications".to_string()
    } else {
        format!("{unread} unread")
    };
    let _ = tree.add_child(
        topbar,
        AccessibleNode::new(
            TOPBAR_NOTIFICATIONS_KEY,
            Role::Button,
            &format!("Notifications, {unread_description}"),
            to_logical_rect(top_bar_notifications_rect(false)),
        )
        .with_description("Open notifications and quick controls")
        .with_focusable()
        .with_action(Action::Inspect),
    )?;
    let _ = tree.add_child(
        topbar,
        AccessibleNode::new(
            TOPBAR_CONTROL_CENTER_KEY,
            Role::Toggle,
            "Control center",
            to_logical_rect(top_bar_control_center_rect(false)),
        )
        .with_focusable()
        .with_checked(inputs.control_center_open)
        .with_action(Action::Toggle),
    )?;

    if inputs.open_windows[WindowId::FilesEditor.index()] {
        let window = WindowId::FilesEditor.base_rect();
        let region = tree.add_child(
            root,
            AccessibleNode::new(
                "window-files-editor",
                Role::Region,
                "Files and Editor window",
                to_logical_rect(window),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "window-files-editor-title",
                Role::Heading,
                "Files & Editor",
                to_logical_rect(DesignRect::new(window.x, window.y, window.width, 40)),
            ),
        )?;
        let workspace = inputs.shell.current_workspace();
        for (index, file) in workspace.files.iter().enumerate() {
            let slug = slugify(&file.name);
            let key = format!("file-{slug}");
            let name = format!("Open {} in editor", file.name);
            let _ = tree.add_child(
                region,
                AccessibleNode::new(
                    &key,
                    Role::Button,
                    &name,
                    to_logical_rect(editor_file_row_rect(window, index, false)),
                )
                .with_focusable()
                .with_action(Action::Inspect),
            )?;
        }
        let active_name = workspace
            .active_file()
            .map(|file| file.name.clone())
            .unwrap_or_default();
        let editor = AccessibleNode::new(
            EDITOR_BUFFER_KEY,
            Role::TextInput,
            &format!("Editor buffer for {active_name}"),
            to_logical_rect(editor_main_rect(window, false)),
        )
        .with_value(&workspace.editor.content)
        .with_focusable()
        .with_action(Action::Edit);
        let _ = tree.add_child(region, editor)?;
    }

    if inputs.open_windows[WindowId::Terminal.index()] {
        let window = WindowId::Terminal.base_rect();
        let region = tree.add_child(
            root,
            AccessibleNode::new(
                "window-terminal",
                Role::Region,
                "Terminal window",
                to_logical_rect(window),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "window-terminal-title",
                Role::Heading,
                "Terminal",
                to_logical_rect(DesignRect::new(window.x, window.y, window.width, 40)),
            ),
        )?;
        let input = AccessibleNode::new(
            TERMINAL_INPUT_KEY,
            Role::TextInput,
            "Terminal command",
            to_logical_rect(terminal_input_rect(window)),
        )
        .with_value(&inputs.shell.terminal_command)
        .with_focusable()
        .with_action(Action::Edit);
        let _ = tree.add_child(region, input)?;
    }

    if inputs.open_windows[WindowId::Notes.index()] {
        let window = WindowId::Notes.base_rect();
        let region = tree.add_child(
            root,
            AccessibleNode::new(
                "window-notes",
                Role::Region,
                "Notes and Assistant window",
                to_logical_rect(window),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "window-notes-title",
                Role::Heading,
                "Notes & Assistant",
                to_logical_rect(DesignRect::new(window.x, window.y, window.width, 40)),
            ),
        )?;
        let target = assistant_content_box(window);
        add_generated_accessibility(
            &mut tree,
            region,
            inputs.generated.view().root(),
            target,
            inputs.assistant_pinned,
        )?;
    }

    if inputs.open_windows[WindowId::Monitor.index()] {
        let window = WindowId::Monitor.base_rect();
        let region = tree.add_child(
            root,
            AccessibleNode::new(
                "window-monitor",
                Role::Region,
                "System Monitor window",
                to_logical_rect(window),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "window-monitor-title",
                Role::Heading,
                "System Monitor",
                to_logical_rect(DesignRect::new(window.x, window.y, window.width, 40)),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                MONITOR_LIVE_KEY,
                Role::Toggle,
                "Live metrics",
                to_logical_rect(monitor_live_rect(window, false)),
            )
            .with_focusable()
            .with_checked(inputs.monitor_live)
            .with_action(Action::Toggle),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "monitor-summary",
                Role::Status,
                "System monitor",
                to_logical_rect(DesignRect::new(
                    window.x,
                    window.bottom() - 36,
                    window.width,
                    24,
                )),
            )
            .with_value("CPU 23 percent. Memory 5.8 gigabytes of 16. Mesh 3 peers. Uptime 4 hours 12 minutes."),
        )?;
    }

    if inputs.control_center_open {
        let window = control_center_rect(false);
        let region = tree.add_child(
            root,
            AccessibleNode::new(
                "control-center",
                Role::Region,
                "Control center",
                to_logical_rect(window),
            ),
        )?;
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "control-center-title",
                Role::Heading,
                "Control center",
                to_logical_rect(DesignRect::new(window.x, window.y, window.width, 42)),
            ),
        )?;
        for (index, spec) in CONTROL_TOGGLES.iter().enumerate() {
            let on = inputs.toggles[index];
            let detail = if on { spec.on_detail } else { spec.off_detail };
            let _ = tree.add_child(
                region,
                AccessibleNode::new(
                    spec.key,
                    Role::Toggle,
                    spec.label,
                    to_logical_rect(control_center_toggle_rect(window, index, false)),
                )
                .with_description(detail)
                .with_focusable()
                .with_checked(on)
                .with_action(Action::Toggle),
            )?;
        }
        let summary = notifications_summary(inputs.shell);
        let _ = tree.add_child(
            region,
            AccessibleNode::new(
                "notifications-summary",
                Role::Status,
                "Notifications",
                to_logical_rect(DesignRect::new(
                    window.x + 14,
                    window.bottom() - 96,
                    window.width - 28,
                    40,
                )),
            )
            .with_value(&summary)
            .with_live(LiveKind::Polite),
        )?;
    }

    if inputs.palette_open {
        let commands = filtered_palette_commands(inputs.palette_query);
        let palette = tree.add_child(
            root,
            AccessibleNode::new(
                "palette",
                Role::Region,
                "Command palette",
                to_logical_rect(palette_rect(commands.len())),
            ),
        )?;
        let _ = tree.add_child(
            palette,
            AccessibleNode::new(
                PALETTE_INPUT_KEY,
                Role::TextInput,
                "Search commands",
                to_logical_rect(palette_input_rect()),
            )
            .with_value(inputs.palette_query)
            .with_focusable()
            .with_action(Action::Edit),
        )?;
        for (index, command) in commands.iter().enumerate() {
            let _ = tree.add_child(
                palette,
                AccessibleNode::new(
                    command.key,
                    Role::Button,
                    command.label,
                    to_logical_rect(palette_item_rect(index)),
                )
                .with_description(command.hint)
                .with_focusable()
                .with_action(Action::Inspect),
            )?;
        }
    }

    if inputs.prompt_visible {
        let protected = ProtectedSurface::system();
        let dialog = AccessibleNode::new(
            PROTECTED_DIALOG_KEY,
            Role::ProtectedConfirmation,
            &format!("Protected approval: {PROTECTED_TITLE}"),
            to_logical_rect(PROTECTED_BAND),
        )
        .with_description(protected.detail())
        .with_protected()
        .with_modal();
        let dialog_id = tree.add_child(root, dialog)?;
        let _ = tree.add_child(
            dialog_id,
            AccessibleNode::new(
                "protected-title",
                Role::Heading,
                PROTECTED_TITLE,
                to_logical_rect(DesignRect::new(180, 752, 700, 24)),
            ),
        )?;
        let _ = tree.add_child(
            dialog_id,
            AccessibleNode::new(
                "protected-detail",
                Role::Paragraph,
                protected.detail(),
                to_logical_rect(DesignRect::new(180, 780, 700, 20)),
            ),
        )?;
        let cancel = AccessibleNode::new(
            PROTECTED_CANCEL_KEY,
            Role::Button,
            PROTECTED_CANCEL_LABEL,
            to_logical_rect(protected_cancel_rect(false)),
        )
        .with_focusable()
        .with_action(Action::Cancel);
        let _ = tree.add_child(dialog_id, cancel)?;
        let confirm = AccessibleNode::new(
            PROTECTED_CONFIRM_KEY,
            Role::Button,
            PROTECTED_CONFIRM_LABEL,
            to_logical_rect(protected_confirm_rect(false)),
        )
        .with_focusable()
        .with_protected()
        .with_action(Action::Confirm);
        let _ = tree.add_child(dialog_id, confirm)?;
    }

    let _ = tree.add_child(
        root,
        AccessibleNode::new(
            "desktop-status",
            Role::Status,
            "Status",
            Rect::new(8, 2, 200, 6),
        )
        .with_value(inputs.status_message)
        .with_live(LiveKind::Polite),
    )?;
    Ok(tree)
}

fn add_generated_accessibility(
    tree: &mut AccessibleTree,
    parent: NodeId,
    node: &ViewNode,
    target: DesignRect,
    pinned: bool,
) -> Result<(), AccessError> {
    let bounds = to_logical_rect(map_generated_rect(
        DesignRect::new(
            node.bounds.x,
            node.bounds.y,
            node.bounds.width,
            node.bounds.height,
        ),
        target,
    ));
    match node.role {
        ViewRole::Group => {
            for child in &node.children {
                add_generated_accessibility(tree, parent, child, target, pinned)?;
            }
        }
        ViewRole::Text => {
            let name = if node.name.is_empty() {
                node.text.clone()
            } else {
                node.name.clone()
            };
            let _ = tree.add_child(
                parent,
                AccessibleNode::new(&node.key, Role::Paragraph, &name, bounds),
            )?;
        }
        ViewRole::Input => {
            let mut accessible =
                AccessibleNode::new(&node.key, Role::TextInput, &node.name, bounds)
                    .with_value(&node.value)
                    .with_required();
            if node.editable {
                accessible = accessible.with_focusable().with_action(Action::Edit);
            }
            let _ = tree.add_child(parent, accessible)?;
        }
        ViewRole::Button => {
            let _ = tree.add_child(
                parent,
                AccessibleNode::new(&node.key, Role::Button, &node.name, bounds)
                    .with_focusable()
                    .with_action(Action::Inspect),
            )?;
        }
        ViewRole::Checkbox => {
            let _ = tree.add_child(
                parent,
                AccessibleNode::new(&node.key, Role::Toggle, &node.name, bounds)
                    .with_focusable()
                    .with_checked(pinned)
                    .with_action(Action::Toggle),
            )?;
        }
    }
    Ok(())
}

fn notifications_summary(shell: &ShellState) -> String {
    let unread = shell.unread_notifications();
    if shell.notifications.is_empty() {
        return "No notifications.".to_string();
    }
    let mut out = format!("{unread} unread notifications.");
    for notification in &shell.notifications {
        out.push(' ');
        out.push_str(&notification.text);
        out.push('.');
    }
    out
}

fn collect_assistant_nodes(
    node: &ViewNode,
    target: DesignRect,
    focus_key: Option<&str>,
    pinned: bool,
    out: &mut Vec<AssistantNodeScene>,
) {
    if node.role == ViewRole::Group {
        for child in &node.children {
            collect_assistant_nodes(child, target, focus_key, pinned, out);
        }
        return;
    }
    out.push(AssistantNodeScene {
        key: node.key.clone(),
        role: node.role.as_str().to_string(),
        name: node.name.clone(),
        text: node.text.clone(),
        value: node.value.clone(),
        rect: map_generated_rect(
            DesignRect::new(
                node.bounds.x,
                node.bounds.y,
                node.bounds.width,
                node.bounds.height,
            ),
            target,
        ),
        focused: focus_key == Some(node.key.as_str()),
        checked: if node.role == ViewRole::Checkbox {
            Some(pinned)
        } else {
            None
        },
        action: node.action.clone(),
    });
}

fn semantic_node(
    key: &'static str,
    path: &'static str,
    role: &'static str,
    rect: [f32; 4],
    text: &str,
) -> auxos_graphics::SemanticNode {
    let label = tiny_text(text);
    auxos_graphics::SemanticNode {
        key,
        path,
        role,
        label,
        accessible_name: label,
        text: label,
        focusable: false,
        focused: false,
        bound_action: None,
        rect,
    }
}

fn tiny_text(value: &str) -> TinyText {
    let mut out = TinyText::empty();
    if out.write_str(value).is_err() {
        return TinyText::empty();
    }
    out
}
