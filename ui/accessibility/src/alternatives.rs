//! Alternative control channels: single-switch scanning and deterministic voice commands.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlScheme {
    #[default]
    Keyboard,
    SingleSwitch,
    Voice,
}

impl ControlScheme {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::SingleSwitch => "single-switch",
            Self::Voice => "voice",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Keyboard => Self::SingleSwitch,
            Self::SingleSwitch => Self::Voice,
            Self::Voice => Self::Keyboard,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SwitchScanner {
    cursor: usize,
    ticks: u64,
    selections: u64,
}

impl SwitchScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    pub const fn ticks(&self) -> u64 {
        self.ticks
    }

    pub const fn selections(&self) -> u64 {
        self.selections
    }

    /// Synchronizes the scanner highlight with the currently focused focusable item.
    pub fn sync(&mut self, cursor: usize, len: usize) {
        if len == 0 {
            self.cursor = 0;
        } else if cursor >= len {
            self.cursor = len - 1;
        } else {
            self.cursor = cursor;
        }
    }

    /// Advances the scan highlight to the next focusable item, wrapping at the end.
    pub fn tick(&mut self, len: usize) -> Option<usize> {
        if len == 0 {
            self.cursor = 0;
            return None;
        }
        self.ticks = self.ticks.saturating_add(1);
        if self.cursor >= len {
            self.cursor = 0;
        }
        self.cursor = (self.cursor + 1) % len;
        Some(self.cursor)
    }

    pub fn note_selection(&mut self) {
        self.selections = self.selections.saturating_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceIntent {
    Next,
    Previous,
    Activate,
    Confirm,
    Back,
    Stop,
    ReadCurrent,
    ReadAll,
    NextHeading,
    NextRegion,
    MagnifyIn,
    MagnifyOut,
    ToggleMagnifier,
    ContrastNext,
    ContrastPrevious,
}

impl VoiceIntent {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Previous => "previous",
            Self::Activate => "activate",
            Self::Confirm => "confirm",
            Self::Back => "back",
            Self::Stop => "stop",
            Self::ReadCurrent => "read-current",
            Self::ReadAll => "read-all",
            Self::NextHeading => "next-heading",
            Self::NextRegion => "next-region",
            Self::MagnifyIn => "magnify-in",
            Self::MagnifyOut => "magnify-out",
            Self::ToggleMagnifier => "toggle-magnifier",
            Self::ContrastNext => "contrast-next",
            Self::ContrastPrevious => "contrast-previous",
        }
    }
}

/// Parses a bounded, closed vocabulary of voice commands without any model inference.
pub fn parse_voice_command(command: &str) -> Option<VoiceIntent> {
    let words: Vec<&str> = command.split_whitespace().collect();
    let normalized = words.join(" ").to_lowercase();
    let intent = match normalized.as_str() {
        "next" | "next item" => VoiceIntent::Next,
        "previous" | "previous item" => VoiceIntent::Previous,
        "activate" | "press" | "select" => VoiceIntent::Activate,
        "confirm" | "confirm send" => VoiceIntent::Confirm,
        "back" | "cancel" | "escape" => VoiceIntent::Back,
        "stop" | "stop workflow" => VoiceIntent::Stop,
        "read" | "read current" | "read item" => VoiceIntent::ReadCurrent,
        "read all" | "read everything" => VoiceIntent::ReadAll,
        "next heading" => VoiceIntent::NextHeading,
        "next region" | "next landmark" => VoiceIntent::NextRegion,
        "magnify in" | "zoom in" => VoiceIntent::MagnifyIn,
        "magnify out" | "zoom out" => VoiceIntent::MagnifyOut,
        "toggle magnifier" | "magnifier" => VoiceIntent::ToggleMagnifier,
        "more contrast" | "increase contrast" => VoiceIntent::ContrastNext,
        "less contrast" | "decrease contrast" => VoiceIntent::ContrastPrevious,
        _ => return None,
    };
    Some(intent)
}

/// Converts a spoken command to a normalized form for deterministic logging.
pub fn normalized_voice_command(command: &str) -> String {
    command
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .to_lowercase()
}
