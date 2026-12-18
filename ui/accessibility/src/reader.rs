//! Native screen reader speech model, live announcement queue and deterministic speech projection.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::tree::{AccessibleNode, Role};

pub const MAX_TRANSCRIPT_UTTERANCES: usize = 256;
pub const MAX_PENDING_UTTERANCES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Politeness {
    Polite,
    Assertive,
}

impl Politeness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Polite => "polite",
            Self::Assertive => "assertive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpeechVerbosity {
    Terse,
    #[default]
    Standard,
    Verbose,
}

impl SpeechVerbosity {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Terse => "terse",
            Self::Standard => "standard",
            Self::Verbose => "verbose",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Terse => Self::Standard,
            Self::Standard => Self::Verbose,
            Self::Verbose => Self::Terse,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utterance {
    pub sequence: u64,
    pub politeness: Politeness,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenReader {
    enabled: bool,
    verbosity: SpeechVerbosity,
    next_sequence: u64,
    transcript: Vec<Utterance>,
    pending: VecDeque<Utterance>,
}

impl Default for ScreenReader {
    fn default() -> Self {
        Self::new(true, SpeechVerbosity::Standard)
    }
}

impl ScreenReader {
    pub fn new(enabled: bool, verbosity: SpeechVerbosity) -> Self {
        Self {
            enabled,
            verbosity,
            next_sequence: 1,
            transcript: Vec::new(),
            pending: VecDeque::new(),
        }
    }

    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.pending.clear();
        }
    }

    pub const fn verbosity(&self) -> SpeechVerbosity {
        self.verbosity
    }

    pub fn set_verbosity(&mut self, verbosity: SpeechVerbosity) {
        self.verbosity = verbosity;
    }

    pub fn transcript(&self) -> &[Utterance] {
        &self.transcript
    }

    pub fn last_utterance(&self) -> Option<&Utterance> {
        self.transcript.last()
    }

    pub fn clear_transcript(&mut self) {
        self.transcript.clear();
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn next_pending(&mut self) -> Option<Utterance> {
        self.pending.pop_front()
    }

    /// Enqueues speech if the reader is enabled. Assertive speech clears pending polite
    /// utterances first; both are recorded in the bounded transcript.
    pub fn speak(&mut self, text: &str, politeness: Politeness) -> Option<u64> {
        let cleaned = text.trim();
        if !self.enabled || cleaned.is_empty() {
            return None;
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let utterance = Utterance {
            sequence,
            politeness,
            text: cleaned.to_string(),
        };
        if politeness == Politeness::Assertive {
            self.pending
                .retain(|item| item.politeness == Politeness::Assertive);
        }
        while self.pending.len() >= MAX_PENDING_UTTERANCES {
            let _ = self.pending.pop_front();
        }
        self.pending.push_back(utterance.clone());
        while self.transcript.len() >= MAX_TRANSCRIPT_UTTERANCES {
            let _ = self.transcript.remove(0);
        }
        self.transcript.push(utterance);
        Some(sequence)
    }
}

/// Formats one node as deterministic spoken output.
pub fn format_spoken_node(
    node: &AccessibleNode,
    position: Option<(usize, usize)>,
    verbosity: SpeechVerbosity,
) -> String {
    let mut text = format!("{}, {}", node.name, node.role.spoken());
    if verbosity != SpeechVerbosity::Terse
        && let Some((index, total)) = position
        && node.states.focusable
    {
        text.push_str(&format!(", {index} of {total}"));
    }
    if node.states.disabled {
        text.push_str(", disabled");
    }
    if node.states.required {
        text.push_str(", required");
    }
    if node.states.protected {
        text.push_str(", protected");
    }
    if node.states.modal {
        text.push_str(", modal");
    }
    if let Some(checked) = node.states.checked {
        text.push_str(if checked {
            ", checked"
        } else {
            ", not checked"
        });
    }
    if let Some(expanded) = node.states.expanded {
        text.push_str(if expanded {
            ", expanded"
        } else {
            ", collapsed"
        });
    }
    if !node.value.is_empty() {
        text.push_str(&format!(", value: {}", node.value));
    }
    if verbosity == SpeechVerbosity::Verbose && !node.description.is_empty() {
        text.push_str(". ");
        text.push_str(&node.description);
    }
    text
}

/// Formats the dialog-level announcement spoken when a modal opens.
pub fn format_dialog_prompt(node: &AccessibleNode) -> String {
    let mut text = format!("{}, {}", node.name, node.role.spoken());
    if !node.description.is_empty() {
        text.push_str(". ");
        text.push_str(&node.description);
    } else {
        text.push('.');
    }
    if node.role == Role::ProtectedConfirmation {
        text.push_str(" Protected confirmation requires an explicit confirmation action.");
    }
    text
}

/// Writes a deterministic projection of every recorded utterance.
pub fn write_speech_projection(reader: &ScreenReader, out: &mut String) {
    for utterance in reader.transcript() {
        let escaped = utterance
            .text
            .replace('\r', "\\r")
            .replace('\n', "\\n")
            .replace('|', "\\|");
        out.push_str(&format!(
            "{}|{}|{}\n",
            utterance.sequence,
            utterance.politeness.label(),
            escaped
        ));
    }
}
