//! Scene snapshot types and deterministic showcase content shared by state, tests and renderer.

use auxos_accessibility::contrast::ContrastMode;
use auxos_accessibility::geometry::LayoutDirection;
use auxos_theme::Appearance;

use crate::layout::{DesignRect, WindowId};
use crate::theme::Theme;

pub const APP_NAME: &str = "AuxOS";
pub const CLOCK_TIME: &str = "09:41";
pub const CLOCK_DATE: &str = "Fri, Dec 18";
pub const PROTECTED_TITLE: &str = "Send release notes to the release channel?";
pub const PROTECTED_REQUEST: &str =
    "Requested by Notes & Assistant · local draft · awaiting hardware approval";
pub const PROTECTED_CONFIRM_LABEL: &str = "Approve with hardware key";
pub const PROTECTED_CANCEL_LABEL: &str = "Cancel";
pub const PROTECTED_CANCEL_KEY: &str = "protected-cancel";
pub const PROTECTED_CONFIRM_KEY: &str = "protected-confirm";

/// Generated Rune view source for the Notes & Assistant window. It is compiled and validated by
/// `auxos-generated-ui`; all interactive controls are bound to declared, non-protected actions.
pub const ASSISTANT_VIEW_SOURCE: &str = r#"view width=640 height=400 model=1 {
  action summarize name="Summarize release notes"
  action insert name="Insert release note into the editor"
  action pin name="Pin release draft"
  group key=assistant-root bounds=0,0,640,320 name="Release assistant" {
    text key=assistant-summary bounds=16,8,608,44 text="Release notes are ready: 3 verified fixes, 0 warnings. Everything stays on this device."
    input key=assistant-note bounds=16,64,360,56 name="Release note" value="Verified offline build" editable=true
    button key=assistant-summarize bounds=392,64,232,56 name="Summarize" action=summarize
    button key=assistant-insert bounds=16,136,300,56 name="Insert into notes" action=insert
    checkbox key=assistant-pin bounds=332,136,292,56 name="Pin to workspace" action=pin
    text key=assistant-status bounds=16,232,608,40 text="Local model · nothing leaves this device"
  }
}"#;

/// Accent family used by tiles, dots and chart marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accent {
    Indigo,
    Teal,
    Amber,
    Rose,
    Green,
}

/// Palette command category icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteIcon {
    Window,
    System,
    Workspace,
    Accessibility,
    Security,
}

/// Control center toggle icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleIcon {
    Wifi,
    Focus,
    NightLight,
    Sound,
}

/// Static description of one command palette action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaletteCommand {
    pub id: &'static str,
    pub key: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub icon: PaletteIcon,
}

pub const PALETTE_COMMANDS: [PaletteCommand; 11] = [
    PaletteCommand {
        id: "open-editor",
        key: "palette-open-editor",
        label: "Open Files & Editor",
        hint: "Window",
        icon: PaletteIcon::Window,
    },
    PaletteCommand {
        id: "open-terminal",
        key: "palette-open-terminal",
        label: "Open Terminal",
        hint: "Window",
        icon: PaletteIcon::Window,
    },
    PaletteCommand {
        id: "open-notes",
        key: "palette-open-notes",
        label: "Open Notes & Assistant",
        hint: "Window",
        icon: PaletteIcon::Window,
    },
    PaletteCommand {
        id: "open-monitor",
        key: "palette-open-monitor",
        label: "Open System Monitor",
        hint: "Window",
        icon: PaletteIcon::Window,
    },
    PaletteCommand {
        id: "toggle-controls",
        key: "palette-toggle-controls",
        label: "Toggle Control Center",
        hint: "System",
        icon: PaletteIcon::System,
    },
    PaletteCommand {
        id: "next-workspace",
        key: "palette-next-workspace",
        label: "Switch Workspace",
        hint: "Workspace",
        icon: PaletteIcon::Workspace,
    },
    PaletteCommand {
        id: "cycle-scale",
        key: "palette-cycle-scale",
        label: "Cycle Display Scale",
        hint: "Accessibility",
        icon: PaletteIcon::Accessibility,
    },
    PaletteCommand {
        id: "toggle-motion",
        key: "palette-toggle-motion",
        label: "Toggle Reduced Motion",
        hint: "Accessibility",
        icon: PaletteIcon::Accessibility,
    },
    PaletteCommand {
        id: "toggle-rtl",
        key: "palette-toggle-rtl",
        label: "Toggle Right-to-Left Layout",
        hint: "Accessibility",
        icon: PaletteIcon::Accessibility,
    },
    PaletteCommand {
        id: "cycle-contrast",
        key: "palette-cycle-contrast",
        label: "Cycle Contrast",
        hint: "Accessibility",
        icon: PaletteIcon::Accessibility,
    },
    PaletteCommand {
        id: "secure-attention",
        key: "palette-secure-attention",
        label: "Request Protected Approval",
        hint: "Security",
        icon: PaletteIcon::Security,
    },
];

/// Static description of one control center toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToggleSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub on_detail: &'static str,
    pub off_detail: &'static str,
    pub icon: ToggleIcon,
    pub default_on: bool,
}

pub const CONTROL_TOGGLES: [ToggleSpec; 4] = [
    ToggleSpec {
        key: "control-wifi",
        label: "Wi-Fi",
        on_detail: "Mesh · 3 peers",
        off_detail: "Offline",
        icon: ToggleIcon::Wifi,
        default_on: true,
    },
    ToggleSpec {
        key: "control-focus",
        label: "Focus",
        on_detail: "Notifications off",
        off_detail: "Notifications on",
        icon: ToggleIcon::Focus,
        default_on: true,
    },
    ToggleSpec {
        key: "control-nightlight",
        label: "Night light",
        on_detail: "Warm · 3200 K",
        off_detail: "Sunset · 18:42",
        icon: ToggleIcon::NightLight,
        default_on: false,
    },
    ToggleSpec {
        key: "control-sound",
        label: "Sound",
        on_detail: "Display · 38%",
        off_detail: "Muted",
        icon: ToggleIcon::Sound,
        default_on: true,
    },
];

/// One window in the scene snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowScene {
    pub id: WindowId,
    pub title: String,
    pub subtitle: String,
    pub rect: DesignRect,
    pub focused: bool,
}

/// One workspace file row in the file browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileScene {
    pub name: String,
    pub slug: String,
    pub key: String,
    pub active: bool,
    pub selected: bool,
}

/// Editor buffer and file browser state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorScene {
    pub file_name: String,
    pub content: String,
    pub dirty: bool,
    pub files: Vec<FileScene>,
    pub cursor_line: usize,
    pub cursor_column: usize,
}

/// Terminal scrollback and pending input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalScene {
    pub lines: Vec<String>,
    pub input: String,
}

/// One generated-ui node mapped into the assistant box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantNodeScene {
    pub key: String,
    pub role: String,
    pub name: String,
    pub text: String,
    pub value: String,
    pub rect: DesignRect,
    pub focused: bool,
    pub checked: Option<bool>,
    pub action: Option<String>,
}

/// Notes & Assistant window snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantScene {
    pub pinned: bool,
    pub model: u64,
    pub nodes: Vec<AssistantNodeScene>,
}

/// One system monitor metric tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricScene {
    pub label: &'static str,
    pub value: &'static str,
    pub detail: &'static str,
    pub percent: u8,
    pub accent: Accent,
}

/// One process row in the system monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessScene {
    pub name: &'static str,
    pub cpu_percent: u8,
    pub cpu_label: &'static str,
    pub accent: Accent,
}

/// System monitor snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorScene {
    pub metrics: Vec<MetricScene>,
    pub processes: Vec<ProcessScene>,
    pub live: bool,
    pub uptime: &'static str,
}

pub const MONITOR_METRICS: [MetricScene; 3] = [
    MetricScene {
        label: "CPU",
        value: "23%",
        detail: "8 cores",
        percent: 23,
        accent: Accent::Indigo,
    },
    MetricScene {
        label: "Memory",
        value: "5.8 GB",
        detail: "of 16 GB",
        percent: 36,
        accent: Accent::Teal,
    },
    MetricScene {
        label: "Mesh",
        value: "3 peers",
        detail: "encrypted",
        percent: 64,
        accent: Accent::Amber,
    },
];

pub const MONITOR_PROCESSES: [ProcessScene; 4] = [
    ProcessScene {
        name: "AuxOS Compositor",
        cpu_percent: 4,
        cpu_label: "4.2%",
        accent: Accent::Indigo,
    },
    ProcessScene {
        name: "Rune Shell",
        cpu_percent: 3,
        cpu_label: "2.8%",
        accent: Accent::Teal,
    },
    ProcessScene {
        name: "Assistant · local",
        cpu_percent: 6,
        cpu_label: "6.1%",
        accent: Accent::Amber,
    },
    ProcessScene {
        name: "AuxFS Storage",
        cpu_percent: 1,
        cpu_label: "0.6%",
        accent: Accent::Green,
    },
];

/// One control center toggle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToggleScene {
    pub key: String,
    pub label: String,
    pub detail: String,
    pub on: bool,
    pub icon: ToggleIcon,
}

/// One notification card in the control center.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationScene {
    pub id: u32,
    pub title: String,
    pub detail: String,
    pub time: String,
    pub unread: bool,
    pub accent: Accent,
}

/// Notification and quick-control center snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlCenterScene {
    pub open: bool,
    pub toggles: Vec<ToggleScene>,
    pub notifications: Vec<NotificationScene>,
    pub brightness: u8,
    pub volume: u8,
}

/// One filtered command palette row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteItemScene {
    pub key: String,
    pub label: String,
    pub hint: String,
    pub icon: PaletteIcon,
}

/// Open command palette snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteScene {
    pub query: String,
    pub items: Vec<PaletteItemScene>,
    pub selected: usize,
    pub input_focused: bool,
}

/// Active system-owned protected approval prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedPromptScene {
    pub overline: String,
    pub title: String,
    pub detail: String,
    pub request: String,
    pub cancel_key: String,
    pub confirm_key: String,
    pub focused_key: Option<String>,
    pub hardware_only: bool,
}

/// Complete deterministic snapshot consumed by the SVG renderer and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopScene {
    pub theme: Theme,
    pub app_name: &'static str,
    pub clock_time: &'static str,
    pub clock_date: &'static str,
    pub workspace_index: usize,
    pub workspace_names: Vec<String>,
    pub workspace_name: String,
    pub rtl: bool,
    pub direction: LayoutDirection,
    pub scale_percent: u32,
    pub reduced_motion: bool,
    pub contrast_mode: ContrastMode,
    pub appearance: Appearance,
    pub focus_key: Option<String>,
    pub status_message: String,
    pub windows: Vec<WindowScene>,
    pub editor: EditorScene,
    pub terminal: TerminalScene,
    pub assistant: AssistantScene,
    pub monitor: MonitorScene,
    pub control_center: ControlCenterScene,
    pub palette: Option<PaletteScene>,
    pub protected_prompt: Option<ProtectedPromptScene>,
    pub unread_notifications: usize,
}

impl DesktopScene {
    pub fn window(&self, id: WindowId) -> Option<&WindowScene> {
        self.windows.iter().find(|window| window.id == id)
    }

    pub fn is_window_open(&self, id: WindowId) -> bool {
        self.window(id).is_some()
    }
}
