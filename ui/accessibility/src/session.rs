//! Accessibility state machine: tree synchronization, semantic navigation, focus,
//! screen-reader speech, IME routing, magnification, contrast and alternative controls.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::alternatives::{ControlScheme, SwitchScanner, VoiceIntent, parse_voice_command};
use crate::contrast::{ContrastMode, Palette};
use crate::error::AccessError;
use crate::geometry::{LayoutDirection, Rect, is_valid_scale, scaled_viewport, transform_rect};
use crate::input_method::{ImeKey, ImeOutcome, InputLanguage, InputMethod};
use crate::magnifier::{
    DEFAULT_MAGNIFIER_ZOOM_PERCENT, Magnifier, is_valid_zoom, next_zoom_in, next_zoom_out,
};
use crate::reader::{
    Politeness, ScreenReader, SpeechVerbosity, format_dialog_prompt, format_spoken_node,
    write_speech_projection,
};
use crate::tree::{
    AccessibleNode, AccessibleTree, Action, LiveKind, NodeId, Role, write_screen_reader_projection,
};

const MAX_FOCUS_HISTORY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preferences {
    pub scale_percent: u32,
    pub direction: LayoutDirection,
    pub reduced_motion: bool,
    pub contrast_mode: ContrastMode,
    pub screen_reader_enabled: bool,
    pub speech_verbosity: SpeechVerbosity,
    pub control_scheme: ControlScheme,
    pub input_language: InputLanguage,
    pub magnifier_enabled: bool,
    pub magnifier_zoom_percent: u32,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            scale_percent: 100,
            direction: LayoutDirection::Ltr,
            reduced_motion: false,
            contrast_mode: ContrastMode::Normal,
            screen_reader_enabled: true,
            speech_verbosity: SpeechVerbosity::Standard,
            control_scheme: ControlScheme::Keyboard,
            input_language: InputLanguage::Latin,
            magnifier_enabled: false,
            magnifier_zoom_percent: DEFAULT_MAGNIFIER_ZOOM_PERCENT,
        }
    }
}

impl Preferences {
    pub fn validate(&self) -> Result<(), AccessError> {
        if !is_valid_scale(self.scale_percent) {
            return Err(AccessError::InvalidScale);
        }
        if !is_valid_zoom(self.magnifier_zoom_percent) {
            return Err(AccessError::InvalidZoom);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Tab,
    BackTab,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Home,
    End,
    Enter,
    Space,
    Escape,
    Backspace,
    Delete,
    Char(char),
    F2,
    F3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    Key(Key),
    SwitchTick,
    SwitchSelect,
    Voice(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSource {
    Keyboard,
    AssistiveSwitch,
    VoiceControl,
    Synthetic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    FocusChanged { key: String },
    Activated { key: String, action: Action },
    TextCommit { key: String, text: String },
    TextBackspace { key: String },
    BackRequested,
    StopRequested,
}

#[derive(Debug, Clone)]
pub struct AccessibilitySession {
    tree: AccessibleTree,
    focus: Option<NodeId>,
    prefs: Preferences,
    reader: ScreenReader,
    magnifier: Magnifier,
    contrast_mode: ContrastMode,
    ime: InputMethod,
    scanner: SwitchScanner,
    focus_history: Vec<String>,
    presented_modal: Option<String>,
    presented_prompt: Option<String>,
}

impl AccessibilitySession {
    pub fn new(tree: AccessibleTree, prefs: Preferences) -> Result<Self, AccessError> {
        prefs.validate()?;
        tree.validate()?;
        let reader = ScreenReader::new(prefs.screen_reader_enabled, prefs.speech_verbosity);
        let ime = InputMethod::new(prefs.input_language);
        let surface = physical_surface_rect(prefs.scale_percent);
        let mut magnifier = Magnifier::new();
        magnifier.set_surface(surface, true);
        magnifier.set_zoom_percent(prefs.magnifier_zoom_percent, None, true)?;
        let modal = tree.active_modal();
        let focus = initial_focus_id(&tree, modal);
        if prefs.magnifier_enabled {
            let focus_rect = focus.and_then(|id| {
                tree.node(id)
                    .map(|node| transform_rect(node.bounds, prefs.scale_percent, prefs.direction))
            });
            magnifier.set_enabled(true, focus_rect, true);
        }
        let mut session = Self {
            tree,
            focus,
            prefs,
            reader,
            magnifier,
            contrast_mode: prefs.contrast_mode,
            ime,
            scanner: SwitchScanner::new(),
            focus_history: Vec::new(),
            presented_modal: None,
            presented_prompt: None,
        };
        session.sync_scanner();
        if let Some(modal_id) = session.tree.active_modal() {
            session.present_modal(modal_id);
        }
        session.announce_focus(Politeness::Polite);
        Ok(session)
    }

    pub fn tree(&self) -> &AccessibleTree {
        &self.tree
    }

    pub fn focus(&self) -> Option<NodeId> {
        self.focus
    }

    pub fn focused_key(&self) -> Option<&str> {
        self.focused_node().map(|node| node.key.as_str())
    }

    pub fn focused_node(&self) -> Option<&AccessibleNode> {
        self.focus.and_then(|id| self.tree.node(id))
    }

    pub const fn preferences(&self) -> Preferences {
        self.prefs
    }

    pub fn reader(&self) -> &ScreenReader {
        &self.reader
    }

    pub fn magnifier(&self) -> &Magnifier {
        &self.magnifier
    }

    pub const fn contrast_mode(&self) -> ContrastMode {
        self.contrast_mode
    }

    pub const fn palette(&self) -> Palette {
        self.contrast_mode.palette()
    }

    pub fn input_method(&self) -> &InputMethod {
        &self.ime
    }

    pub const fn input_language(&self) -> InputLanguage {
        self.ime.language()
    }

    pub const fn control_scheme(&self) -> ControlScheme {
        self.prefs.control_scheme
    }

    pub fn scanner(&self) -> &SwitchScanner {
        &self.scanner
    }

    pub fn presented_modal_key(&self) -> Option<&str> {
        self.presented_modal.as_deref()
    }

    pub fn focus_order(&self) -> Vec<NodeId> {
        self.tree.focus_order(self.tree.active_modal())
    }

    fn focus_position(&self, id: NodeId) -> Option<(usize, usize)> {
        let order = self.focus_order();
        let index = order.iter().position(|&item| item == id)?;
        Some((index + 1, order.len()))
    }

    fn sync_scanner(&mut self) {
        let order = self.focus_order();
        let cursor = self
            .focus
            .and_then(|id| order.iter().position(|&item| item == id))
            .unwrap_or(0);
        self.scanner.sync(cursor, order.len());
    }

    fn follow_magnifier_focus(&mut self) {
        if !self.magnifier.enabled() {
            return;
        }
        let reduced = self.prefs.reduced_motion;
        if let Some(rect) = self.focused_physical_rect() {
            self.magnifier.follow_focus(rect, reduced);
        }
    }

    fn push_history(&mut self, key: &str) {
        if self
            .focus_history
            .last()
            .is_some_and(|last| last.as_str() == key)
        {
            return;
        }
        while self.focus_history.len() >= MAX_FOCUS_HISTORY {
            let _ = self.focus_history.remove(0);
        }
        self.focus_history.push(key.to_string());
    }

    fn history_focus(&self, order: &[NodeId]) -> Option<NodeId> {
        for key in self.focus_history.iter().rev() {
            if let Some(id) = self.tree.by_key(key)
                && order.contains(&id)
            {
                return Some(id);
            }
        }
        None
    }

    fn present_modal(&mut self, modal_id: NodeId) {
        let info = self
            .tree
            .node(modal_id)
            .map(|node| (node.key.clone(), format_dialog_prompt(node)));
        if let Some((key, prompt)) = info {
            self.presented_modal = Some(key);
            self.presented_prompt = Some(prompt.clone());
            let _ = self.reader.speak(&prompt, Politeness::Assertive);
        }
    }

    fn spoken_text_for(&self, id: NodeId, include_position: bool) -> Option<String> {
        let node = self.tree.node(id)?;
        let position = if include_position {
            self.focus_position(id)
        } else {
            None
        };
        Some(format_spoken_node(node, position, self.reader.verbosity()))
    }

    fn announce_focus(&mut self, politeness: Politeness) {
        let Some(id) = self.focus else {
            return;
        };
        let Some(text) = self.spoken_text_for(id, true) else {
            return;
        };
        let _ = self.reader.speak(&text, politeness);
    }

    fn set_focus(&mut self, id: Option<NodeId>, speak: bool) -> Vec<SessionEvent> {
        let old_key = self
            .focus
            .and_then(|current| self.tree.node(current))
            .map(|node| node.key.clone());
        let new_key = id
            .and_then(|target| self.tree.node(target))
            .map(|node| node.key.clone());
        if old_key == new_key {
            self.focus = id;
            self.sync_scanner();
            self.follow_magnifier_focus();
            return Vec::new();
        }
        if let Some(key) = old_key.as_deref() {
            self.push_history(key);
        }
        if old_key.is_some() {
            self.ime.clear();
        }
        self.focus = id;
        self.sync_scanner();
        self.follow_magnifier_focus();
        if speak {
            self.announce_focus(Politeness::Polite);
        }
        let mut events = Vec::new();
        if let Some(key) = new_key {
            events.push(SessionEvent::FocusChanged { key });
        }
        events
    }

    pub fn focus_key(&mut self, key: &str) -> Result<Vec<SessionEvent>, AccessError> {
        let id = self
            .tree
            .by_key(key)
            .ok_or(AccessError::FocusNotAvailable)?;
        let order = self.focus_order();
        if !order.contains(&id) {
            return Err(AccessError::FocusNotAvailable);
        }
        Ok(self.set_focus(Some(id), true))
    }

    fn move_focus_step(&mut self, delta: isize) -> Vec<SessionEvent> {
        let order = self.focus_order();
        if order.is_empty() {
            return Vec::new();
        }
        let len = order.len();
        let current = self
            .focus
            .and_then(|id| order.iter().position(|&item| item == id));
        let index = match current {
            Some(index) if delta >= 0 => (index + 1) % len,
            Some(index) => (index + len - 1) % len,
            None if delta >= 0 => 0,
            None => len - 1,
        };
        let target = order.get(index).copied();
        self.set_focus(target, true)
    }

    fn focus_first(&mut self) -> Vec<SessionEvent> {
        let order = self.focus_order();
        let target = order.first().copied();
        self.set_focus(target, true)
    }

    fn focus_last(&mut self) -> Vec<SessionEvent> {
        let order = self.focus_order();
        let target = order.last().copied();
        self.set_focus(target, true)
    }

    pub fn sync_tree(&mut self, tree: AccessibleTree) -> Result<(), AccessError> {
        tree.validate()?;
        let old_modal_key = self
            .tree
            .active_modal()
            .and_then(|id| self.tree.node(id))
            .map(|node| node.key.clone());
        let old_visible_keys: Vec<String> = self
            .tree
            .visible_preorder()
            .into_iter()
            .filter_map(|id| self.tree.node(id).map(|node| node.key.clone()))
            .collect();
        let mut live_messages: Vec<(String, Politeness)> = Vec::new();
        for id in tree.visible_preorder() {
            let Some(new_node) = tree.node(id) else {
                continue;
            };
            if new_node.live == LiveKind::Off {
                continue;
            }
            let old_node = self
                .tree
                .by_key(&new_node.key)
                .and_then(|old_id| self.tree.node(old_id));
            let old_was_visible =
                old_node.is_some() && old_visible_keys.iter().any(|key| key == &new_node.key);
            let changed = match old_node {
                None => true,
                Some(old) => {
                    !old_was_visible
                        || old.live != new_node.live
                        || old.name != new_node.name
                        || old.value != new_node.value
                        || old.description != new_node.description
                        || old.states.checked != new_node.states.checked
                        || old.states.expanded != new_node.states.expanded
                }
            };
            if changed {
                let text = new_node.live_text().to_string();
                if !text.trim().is_empty() {
                    let politeness = match new_node.live {
                        LiveKind::Assertive => Politeness::Assertive,
                        _ => Politeness::Polite,
                    };
                    live_messages.push((text, politeness));
                }
            }
        }
        let old_focus_key = self
            .focus
            .and_then(|id| self.tree.node(id))
            .map(|node| node.key.clone());
        self.tree = tree;
        let new_modal = self.tree.active_modal();
        let new_modal_key = new_modal
            .and_then(|id| self.tree.node(id))
            .map(|node| node.key.clone());
        let resolved_focus: Option<NodeId>;
        let mut newly_presented_modal: Option<NodeId> = None;
        if let Some(modal_id) = new_modal {
            let modal_order = self.tree.focus_order(Some(modal_id));
            let candidate = old_focus_key
                .as_deref()
                .and_then(|key| self.tree.by_key(key));
            let valid_candidate = candidate.filter(|id| modal_order.contains(id));
            resolved_focus = valid_candidate.or_else(|| modal_order.first().copied());
            let prompt = self.tree.node(modal_id).map(format_dialog_prompt);
            if new_modal_key != old_modal_key
                || prompt.as_deref() != self.presented_prompt.as_deref()
            {
                self.presented_modal = None;
                self.presented_prompt = None;
                newly_presented_modal = Some(modal_id);
            }
        } else {
            self.presented_modal = None;
            self.presented_prompt = None;
            let order = self.tree.focus_order(None);
            let candidate = old_focus_key
                .as_deref()
                .and_then(|key| self.tree.by_key(key))
                .filter(|id| order.contains(id));
            resolved_focus = candidate
                .or_else(|| self.history_focus(&order))
                .or_else(|| order.first().copied());
        }
        let new_focus_key = resolved_focus
            .and_then(|id| self.tree.node(id))
            .map(|node| node.key.clone());
        let focus_changed = old_focus_key != new_focus_key
            || (new_modal_key != old_modal_key && new_modal_key.is_some());
        if focus_changed {
            if let Some(key) = old_focus_key.as_deref() {
                self.push_history(key);
            }
            if old_focus_key.is_some() {
                self.ime.clear();
            }
        }
        self.focus = resolved_focus;
        let focus_accepts_text = self
            .focus
            .and_then(|id| self.tree.node(id))
            .is_some_and(|node| {
                node.role == Role::TextInput && !node.states.disabled && !node.states.hidden
            });
        if !focus_accepts_text {
            self.ime.clear();
        }
        self.sync_scanner();
        self.follow_magnifier_focus();
        if let Some(modal_id) = newly_presented_modal {
            self.present_modal(modal_id);
        }
        for (text, politeness) in live_messages {
            let _ = self.reader.speak(&text, politeness);
        }
        if focus_changed {
            self.announce_focus(Politeness::Polite);
        }
        Ok(())
    }

    pub fn handle_input(
        &mut self,
        source: InputSource,
        input: InputEvent,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        match input {
            InputEvent::Key(key) => self.handle_key(source, key),
            InputEvent::SwitchTick => self.handle_switch_tick(),
            InputEvent::SwitchSelect => self.handle_switch_select(source),
            InputEvent::Voice(command) => self.handle_voice(source, &command),
        }
    }

    pub fn handle_key(
        &mut self,
        source: InputSource,
        key: Key,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        let mut events = Vec::new();
        if self.ime.is_composing() {
            match key {
                Key::ArrowUp | Key::ArrowLeft => {
                    self.process_ime_key(ImeKey::CandidatePrevious, &mut events);
                    return Ok(events);
                }
                Key::ArrowDown | Key::ArrowRight => {
                    self.process_ime_key(ImeKey::CandidateNext, &mut events);
                    return Ok(events);
                }
                Key::Enter | Key::Space => {
                    self.process_ime_key(ImeKey::Commit, &mut events);
                    return Ok(events);
                }
                Key::Escape => {
                    let outcome = self.ime.process_key(ImeKey::Cancel);
                    self.handle_ime_outcome(None, outcome, &mut events);
                    return Ok(events);
                }
                Key::Backspace => {
                    self.process_ime_key(ImeKey::Backspace, &mut events);
                    return Ok(events);
                }
                Key::Char(ch) => {
                    self.process_ime_key(ImeKey::Char(ch), &mut events);
                    return Ok(events);
                }
                Key::Tab
                | Key::BackTab
                | Key::F2
                | Key::F3
                | Key::Home
                | Key::End
                | Key::Delete => {
                    self.process_ime_key(ImeKey::Commit, &mut events);
                    if self.ime.is_composing() {
                        return Ok(events);
                    }
                }
            }
        }
        match key {
            Key::Tab => events.extend(self.move_focus_step(1)),
            Key::BackTab => events.extend(self.move_focus_step(-1)),
            Key::ArrowDown => events.extend(self.move_focus_step(1)),
            Key::ArrowUp => events.extend(self.move_focus_step(-1)),
            Key::ArrowRight => {
                let delta = if self.prefs.direction == LayoutDirection::Rtl {
                    -1
                } else {
                    1
                };
                events.extend(self.move_focus_step(delta));
            }
            Key::ArrowLeft => {
                let delta = if self.prefs.direction == LayoutDirection::Rtl {
                    1
                } else {
                    -1
                };
                events.extend(self.move_focus_step(delta));
            }
            Key::Home => events.extend(self.focus_first()),
            Key::End => events.extend(self.focus_last()),
            Key::Enter | Key::Space => events.extend(self.activate_focused(source)?),
            Key::Escape => events.extend(self.request_back()),
            Key::Backspace | Key::Delete => events.extend(self.handle_text_backspace()),
            Key::F2 => {
                let _ = self.read_focused();
            }
            Key::F3 => {
                let _ = self.read_all();
            }
            Key::Char(ch) => self.process_char_input(ch, &mut events),
        }
        Ok(events)
    }

    fn handle_switch_tick(&mut self) -> Result<Vec<SessionEvent>, AccessError> {
        if self.prefs.control_scheme != ControlScheme::SingleSwitch {
            return Err(AccessError::AlternativeControlDisabled);
        }
        let order = self.focus_order();
        if order.is_empty() {
            let _ = self.scanner.tick(0);
            return Ok(Vec::new());
        }
        let Some(index) = self.scanner.tick(order.len()) else {
            return Ok(Vec::new());
        };
        let target = order.get(index).copied();
        if target == self.focus {
            return Ok(Vec::new());
        }
        Ok(self.set_focus(target, true))
    }

    fn handle_switch_select(
        &mut self,
        source: InputSource,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        if self.prefs.control_scheme != ControlScheme::SingleSwitch {
            return Err(AccessError::AlternativeControlDisabled);
        }
        let order = self.focus_order();
        if order.is_empty() {
            return Ok(Vec::new());
        }
        let cursor = self.scanner.cursor().min(order.len() - 1);
        let target = order.get(cursor).copied();
        if let Some(id) = target
            && self
                .tree
                .node(id)
                .is_some_and(|node| node.action == Some(Action::Confirm))
        {
            self.check_protected_activation(source, id)?;
        }
        let mut events = Vec::new();
        if let Some(id) = target
            && self.focus != Some(id)
        {
            events.extend(self.set_focus(Some(id), true));
        }
        let activation = self.activate_focused(source)?;
        self.scanner.note_selection();
        events.extend(activation);
        Ok(events)
    }

    fn handle_voice(
        &mut self,
        source: InputSource,
        command: &str,
    ) -> Result<Vec<SessionEvent>, AccessError> {
        if self.prefs.control_scheme != ControlScheme::Voice {
            return Err(AccessError::AlternativeControlDisabled);
        }
        let intent = parse_voice_command(command).ok_or(AccessError::UnknownVoiceCommand)?;
        match intent {
            VoiceIntent::Next => Ok(self.move_focus_step(1)),
            VoiceIntent::Previous => Ok(self.move_focus_step(-1)),
            VoiceIntent::Activate => self.activate_focused(source),
            VoiceIntent::Confirm => {
                let confirm_focused = self
                    .focus
                    .and_then(|id| self.tree.node(id))
                    .is_some_and(|node| node.action == Some(Action::Confirm));
                if !confirm_focused {
                    return Err(AccessError::VoiceActionUnavailable);
                }
                self.activate_focused(source)
            }
            VoiceIntent::Back => Ok(self.request_back()),
            VoiceIntent::Stop => Ok(vec![SessionEvent::StopRequested]),
            VoiceIntent::ReadCurrent => {
                let _ = self.read_focused();
                Ok(Vec::new())
            }
            VoiceIntent::ReadAll => {
                let _ = self.read_all();
                Ok(Vec::new())
            }
            VoiceIntent::NextHeading => {
                let _ = self.read_next_heading();
                Ok(Vec::new())
            }
            VoiceIntent::NextRegion => {
                let _ = self.read_next_landmark();
                Ok(Vec::new())
            }
            VoiceIntent::MagnifyIn => {
                self.magnify_in()?;
                Ok(Vec::new())
            }
            VoiceIntent::MagnifyOut => {
                self.magnify_out()?;
                Ok(Vec::new())
            }
            VoiceIntent::ToggleMagnifier => {
                self.toggle_magnifier()?;
                Ok(Vec::new())
            }
            VoiceIntent::ContrastNext => {
                self.next_contrast();
                Ok(Vec::new())
            }
            VoiceIntent::ContrastPrevious => {
                self.previous_contrast();
                Ok(Vec::new())
            }
        }
    }

    fn process_char_input(&mut self, ch: char, events: &mut Vec<SessionEvent>) {
        let focused_key = match self.focus.and_then(|id| self.tree.node(id)) {
            Some(node)
                if node.role == Role::TextInput && !node.states.disabled && !node.states.hidden =>
            {
                Some(node.key.clone())
            }
            _ => None,
        };
        let Some(key) = focused_key else {
            return;
        };
        let outcome = self.ime.process_key(ImeKey::Char(ch));
        self.handle_ime_outcome(Some(&key), outcome, events);
    }

    fn process_ime_key(&mut self, key: ImeKey, events: &mut Vec<SessionEvent>) {
        let focused_key = self
            .focus
            .and_then(|id| self.tree.node(id))
            .filter(|node| node.role == Role::TextInput)
            .map(|node| node.key.clone());
        let outcome = self.ime.process_key(key);
        self.handle_ime_outcome(focused_key.as_deref(), outcome, events);
    }

    fn handle_ime_outcome(
        &mut self,
        focused_key: Option<&str>,
        outcome: ImeOutcome,
        events: &mut Vec<SessionEvent>,
    ) {
        match outcome {
            ImeOutcome::Ignored => {}
            ImeOutcome::Updated => {
                if let Some(summary) = self.ime.summary() {
                    let _ = self.reader.speak(&summary, Politeness::Polite);
                }
            }
            ImeOutcome::Committed(text) => {
                if let Some(key) = focused_key {
                    events.push(SessionEvent::TextCommit {
                        key: key.to_string(),
                        text: text.clone(),
                    });
                }
                let _ = self
                    .reader
                    .speak(&format!("Inserted {text}."), Politeness::Polite);
            }
            ImeOutcome::Cancelled => {
                let _ = self
                    .reader
                    .speak("Composition cancelled.", Politeness::Polite);
            }
        }
    }

    fn handle_text_backspace(&mut self) -> Vec<SessionEvent> {
        let key = match self.focus.and_then(|id| self.tree.node(id)) {
            Some(node)
                if node.role == Role::TextInput && !node.states.disabled && !node.states.hidden =>
            {
                node.key.clone()
            }
            _ => return Vec::new(),
        };
        let _ = self
            .reader
            .speak("Deleted last character.", Politeness::Polite);
        vec![SessionEvent::TextBackspace { key }]
    }

    fn request_back(&mut self) -> Vec<SessionEvent> {
        if self.ime.is_composing() {
            let outcome = self.ime.process_key(ImeKey::Cancel);
            if outcome == ImeOutcome::Cancelled {
                let _ = self
                    .reader
                    .speak("Composition cancelled.", Politeness::Polite);
            }
            return Vec::new();
        }
        vec![SessionEvent::BackRequested]
    }

    fn activate_focused(&mut self, source: InputSource) -> Result<Vec<SessionEvent>, AccessError> {
        let Some(id) = self.focus else {
            return Ok(Vec::new());
        };
        let Some(node) = self.tree.node(id) else {
            return Ok(Vec::new());
        };
        let key = node.key.clone();
        let action = node.action;
        let unavailable = node.states.disabled || node.states.hidden || !node.states.focusable;
        if unavailable {
            return Ok(Vec::new());
        }
        let Some(action) = action else {
            return Ok(Vec::new());
        };
        if action == Action::Confirm {
            self.check_protected_activation(source, id)?;
        }
        Ok(vec![SessionEvent::Activated { key, action }])
    }

    fn check_protected_activation(
        &self,
        source: InputSource,
        confirm_id: NodeId,
    ) -> Result<(), AccessError> {
        if source == InputSource::Synthetic {
            return Err(AccessError::SyntheticProtectedInput);
        }
        let Some(modal_id) = self.tree.active_modal() else {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        };
        let Some(modal) = self.tree.node(modal_id) else {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        };
        if modal.role != Role::ProtectedConfirmation
            || !modal.states.protected
            || !modal.states.modal
        {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        }
        let expected_prompt = format_dialog_prompt(modal);
        if self.presented_modal.as_deref() != Some(modal.key.as_str())
            || self.presented_prompt.as_deref() != Some(expected_prompt.as_str())
        {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        }
        if !self.tree.is_within(confirm_id, modal_id) {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        }
        let Some(confirm) = self.tree.node(confirm_id) else {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        };
        if confirm.role != Role::Button
            || confirm.action != Some(Action::Confirm)
            || !confirm.states.protected
        {
            return Err(AccessError::ProtectedConfirmationNotArmed);
        }
        Ok(())
    }

    fn readable_ids(&self) -> Vec<NodeId> {
        let modal = self.tree.active_modal();
        self.tree
            .visible_preorder()
            .into_iter()
            .filter(|id| match modal {
                Some(scope) => self.tree.is_within(*id, scope),
                None => true,
            })
            .collect()
    }

    pub fn read_focused(&mut self) -> Option<String> {
        let id = self.focus?;
        let text = self.spoken_text_for(id, true)?;
        let _ = self.reader.speak(&text, Politeness::Polite);
        Some(text)
    }

    pub fn read_all(&mut self) -> usize {
        let ids = self.readable_ids();
        let mut count = 0usize;
        for id in ids {
            let Some(node) = self.tree.node(id) else {
                continue;
            };
            if node.role == Role::Application {
                continue;
            }
            let text = format_spoken_node(node, None, self.reader.verbosity());
            let _ = self.reader.speak(&text, Politeness::Polite);
            count = count.saturating_add(1);
        }
        count
    }

    pub fn read_next_heading(&mut self) -> Option<String> {
        self.read_next_matching(|role| role == Role::Heading)
    }

    pub fn read_next_landmark(&mut self) -> Option<String> {
        self.read_next_matching(|role| role.is_landmark())
    }

    fn read_next_matching<F: Fn(Role) -> bool>(&mut self, matches: F) -> Option<String> {
        let ids = self.readable_ids();
        let len = ids.len();
        if len == 0 {
            return None;
        }
        let start = self
            .focus
            .and_then(|focus| ids.iter().position(|&id| id == focus))
            .unwrap_or(len - 1);
        for offset in 1..=len {
            let index = (start + offset) % len;
            let Some(id) = ids.get(index).copied() else {
                continue;
            };
            let text = match self.tree.node(id) {
                Some(node) if matches(node.role) => {
                    Some(format_spoken_node(node, None, self.reader.verbosity()))
                }
                _ => None,
            };
            if let Some(text) = text {
                let _ = self.reader.speak(&text, Politeness::Polite);
                return Some(text);
            }
        }
        None
    }

    pub fn set_scale(&mut self, percent: u32) -> Result<(), AccessError> {
        if !is_valid_scale(percent) {
            return Err(AccessError::InvalidScale);
        }
        if percent == self.prefs.scale_percent {
            return Ok(());
        }
        self.prefs.scale_percent = percent;
        let surface = physical_surface_rect(percent);
        let reduced = self.prefs.reduced_motion;
        self.magnifier.set_surface(surface, reduced);
        self.follow_magnifier_focus();
        let _ = self
            .reader
            .speak(&format!("Scale {percent} percent."), Politeness::Polite);
        Ok(())
    }

    pub fn set_direction(&mut self, direction: LayoutDirection) {
        if direction == self.prefs.direction {
            return;
        }
        self.prefs.direction = direction;
        self.follow_magnifier_focus();
        let message = match direction {
            LayoutDirection::Ltr => "Layout left to right.",
            LayoutDirection::Rtl => "Layout right to left.",
        };
        let _ = self.reader.speak(message, Politeness::Polite);
    }

    pub fn set_reduced_motion(&mut self, enabled: bool) {
        if enabled == self.prefs.reduced_motion {
            return;
        }
        self.prefs.reduced_motion = enabled;
        if enabled {
            self.magnifier.complete_motion();
        }
        let message = if enabled {
            "Reduced motion enabled."
        } else {
            "Reduced motion disabled."
        };
        let _ = self.reader.speak(message, Politeness::Polite);
    }

    pub fn set_contrast_mode(&mut self, mode: ContrastMode) {
        if mode == self.contrast_mode {
            return;
        }
        self.contrast_mode = mode;
        self.prefs.contrast_mode = mode;
        let _ = self
            .reader
            .speak(&format!("Contrast {}.", mode.label()), Politeness::Polite);
    }

    pub fn next_contrast(&mut self) {
        let next = self.contrast_mode.next();
        self.set_contrast_mode(next);
    }

    pub fn previous_contrast(&mut self) {
        let previous = self.contrast_mode.previous();
        self.set_contrast_mode(previous);
    }

    pub fn set_screen_reader_enabled(&mut self, enabled: bool) {
        if enabled == self.reader.enabled() {
            return;
        }
        self.reader.set_enabled(enabled);
        self.prefs.screen_reader_enabled = enabled;
        if enabled {
            let _ = self
                .reader
                .speak("Screen reader enabled.", Politeness::Polite);
        }
    }

    pub fn set_speech_verbosity(&mut self, verbosity: SpeechVerbosity) {
        if verbosity == self.reader.verbosity() {
            return;
        }
        self.reader.set_verbosity(verbosity);
        self.prefs.speech_verbosity = verbosity;
        let _ = self.reader.speak(
            &format!("Speech verbosity {}.", verbosity.label()),
            Politeness::Polite,
        );
    }

    pub fn set_input_language(&mut self, language: InputLanguage) {
        if language == self.ime.language() {
            return;
        }
        self.ime.set_language(language);
        self.prefs.input_language = language;
        let _ = self.reader.speak(
            &format!("Input method {}.", language.label()),
            Politeness::Polite,
        );
    }

    pub fn set_control_scheme(&mut self, scheme: ControlScheme) {
        if scheme == self.prefs.control_scheme {
            return;
        }
        self.prefs.control_scheme = scheme;
        self.sync_scanner();
        let _ = self.reader.speak(
            &format!("Control scheme {}.", scheme.label()),
            Politeness::Polite,
        );
    }

    pub fn set_magnifier_enabled(&mut self, enabled: bool) -> Result<(), AccessError> {
        if enabled == self.magnifier.enabled() {
            return Ok(());
        }
        let focus_rect = self.focused_physical_rect();
        let reduced = self.prefs.reduced_motion;
        self.magnifier.set_enabled(enabled, focus_rect, reduced);
        self.prefs.magnifier_enabled = enabled;
        let message = if enabled {
            format!("Magnifier on at {} percent.", self.magnifier.zoom_percent())
        } else {
            "Magnifier off.".to_string()
        };
        let _ = self.reader.speak(&message, Politeness::Polite);
        Ok(())
    }

    pub fn toggle_magnifier(&mut self) -> Result<(), AccessError> {
        let next = !self.magnifier.enabled();
        self.set_magnifier_enabled(next)
    }

    pub fn set_magnifier_zoom(&mut self, zoom_percent: u32) -> Result<(), AccessError> {
        if !is_valid_zoom(zoom_percent) {
            return Err(AccessError::InvalidZoom);
        }
        if zoom_percent == self.magnifier.zoom_percent() {
            return Ok(());
        }
        let focus_rect = self.focused_physical_rect();
        let reduced = self.prefs.reduced_motion;
        self.magnifier
            .set_zoom_percent(zoom_percent, focus_rect, reduced)?;
        self.prefs.magnifier_zoom_percent = zoom_percent;
        let _ = self.reader.speak(
            &format!("Magnifier zoom {zoom_percent} percent."),
            Politeness::Polite,
        );
        Ok(())
    }

    pub fn magnify_in(&mut self) -> Result<(), AccessError> {
        if !self.magnifier.enabled() {
            self.set_magnifier_enabled(true)?;
        }
        let next = next_zoom_in(self.magnifier.zoom_percent());
        self.set_magnifier_zoom(next)
    }

    pub fn magnify_out(&mut self) -> Result<(), AccessError> {
        let next = next_zoom_out(self.magnifier.zoom_percent());
        self.set_magnifier_zoom(next)
    }

    pub fn pan_magnifier(&mut self, dx: i32, dy: i32) {
        let reduced = self.prefs.reduced_motion;
        self.magnifier.pan_by(dx, dy, reduced);
    }

    pub fn advance_motion(&mut self, elapsed_ms: u32) {
        let reduced = self.prefs.reduced_motion;
        self.magnifier.advance_motion(elapsed_ms, reduced);
    }

    pub fn node_physical_rect(&self, id: NodeId) -> Option<Rect> {
        let node = self.tree.node(id)?;
        Some(transform_rect(
            node.bounds,
            self.prefs.scale_percent,
            self.prefs.direction,
        ))
    }

    pub fn node_physical_rect_by_key(&self, key: &str) -> Option<Rect> {
        let id = self.tree.by_key(key)?;
        self.node_physical_rect(id)
    }

    pub fn focused_physical_rect(&self) -> Option<Rect> {
        let id = self.focus?;
        self.node_physical_rect(id)
    }

    pub fn screen_reader_projection(&self) -> String {
        let mut out = String::new();
        write_screen_reader_projection(&self.tree, self.focus, &mut out);
        out
    }

    pub fn speech_projection(&self) -> String {
        let mut out = String::new();
        write_speech_projection(&self.reader, &mut out);
        out
    }

    pub fn write_state_projection(&self, out: &mut String) {
        let focus_key = self.focused_key().unwrap_or("none");
        let modal_key = self.presented_modal.as_deref().unwrap_or("none");
        out.push_str(&format!(
            "scale={} direction={} reduced_motion={} contrast={} screen_reader={} verbosity={} control={} magnifier={} magnifier_zoom={} focus={} modal={}\n",
            self.prefs.scale_percent,
            self.prefs.direction.label(),
            self.prefs.reduced_motion,
            self.contrast_mode.label(),
            self.reader.enabled(),
            self.reader.verbosity().label(),
            self.prefs.control_scheme.label(),
            self.magnifier.enabled(),
            self.magnifier.zoom_percent(),
            focus_key,
            modal_key,
        ));
        for id in self.tree.preorder() {
            let Some(node) = self.tree.node(id) else {
                continue;
            };
            let logical = node.bounds;
            let physical = transform_rect(logical, self.prefs.scale_percent, self.prefs.direction);
            let depth = self.tree.depth(id);
            let mut indent = String::new();
            for _ in 0..depth {
                indent.push_str("  ");
            }
            let focus_marker = if self.focus == Some(id) {
                " focused"
            } else {
                ""
            };
            out.push_str(&format!(
                "{indent}{}|logical={},{},{},{}|physical={},{},{},{}{}\n",
                node.key,
                logical.x,
                logical.y,
                logical.width,
                logical.height,
                physical.x,
                physical.y,
                physical.width,
                physical.height,
                focus_marker,
            ));
        }
        if self.magnifier.enabled() {
            let source = self.magnifier.source_rect();
            let target = self.magnifier.target_source_rect();
            out.push_str(&format!(
                "magnifier_source={},{},{},{}|magnifier_target={},{},{},{}|animating={}\n",
                source.x,
                source.y,
                source.width,
                source.height,
                target.x,
                target.y,
                target.width,
                target.height,
                self.magnifier.is_animating(),
            ));
        }
    }
}

fn physical_surface_rect(scale_percent: u32) -> Rect {
    let (width, height) = scaled_viewport(scale_percent);
    Rect::new(0, 0, width, height)
}

fn initial_focus_id(tree: &AccessibleTree, modal: Option<NodeId>) -> Option<NodeId> {
    tree.focus_order(modal).into_iter().next()
}
