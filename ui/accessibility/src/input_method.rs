//! Deterministic input method state machine: direct Latin, pinyin composition and dead keys.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_PREEDIT_CHARS: usize = 32;
pub const MAX_CANDIDATES: usize = 5;

const PINYIN_TABLE: [(&str, &[&str]); 8] = [
    ("ni", &["你", "呢", "泥"]),
    ("hao", &["好", "号", "耗"]),
    ("nihao", &["你好"]),
    ("shi", &["是", "时", "事"]),
    ("wo", &["我"]),
    ("men", &["们", "门"]),
    ("zhong", &["中", "种"]),
    ("wen", &["文", "问"]),
];

const DEAD_KEYS: [char; 5] = ['\'', '`', '^', '~', '"'];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InputLanguage {
    #[default]
    Latin,
    Pinyin,
    DeadKeys,
}

impl InputLanguage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::Pinyin => "Pinyin",
            Self::DeadKeys => "Dead keys",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Latin => Self::Pinyin,
            Self::Pinyin => Self::DeadKeys,
            Self::DeadKeys => Self::Latin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImeKey {
    Char(char),
    Backspace,
    CandidateNext,
    CandidatePrevious,
    Commit,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImeOutcome {
    Ignored,
    Updated,
    Committed(String),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputMethod {
    language: InputLanguage,
    preedit: String,
    candidates: Vec<String>,
    selected: usize,
    dead_key: Option<char>,
}

impl Default for InputMethod {
    fn default() -> Self {
        Self::new(InputLanguage::Latin)
    }
}

impl InputMethod {
    pub fn new(language: InputLanguage) -> Self {
        Self {
            language,
            preedit: String::new(),
            candidates: Vec::new(),
            selected: 0,
            dead_key: None,
        }
    }

    pub const fn language(&self) -> InputLanguage {
        self.language
    }

    pub fn set_language(&mut self, language: InputLanguage) {
        if self.language != language {
            self.language = language;
            self.clear();
        }
    }

    pub fn clear(&mut self) {
        self.preedit.clear();
        self.candidates.clear();
        self.selected = 0;
        self.dead_key = None;
    }

    pub fn is_composing(&self) -> bool {
        !self.preedit.is_empty() || self.dead_key.is_some()
    }

    pub fn preedit(&self) -> &str {
        &self.preedit
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    pub const fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn selected_candidate(&self) -> Option<&str> {
        self.candidates.get(self.selected).map(String::as_str)
    }

    pub const fn dead_key(&self) -> Option<char> {
        self.dead_key
    }

    /// Spoken description of the active composition, if any.
    pub fn summary(&self) -> Option<String> {
        if let Some(prefix) = self.dead_key {
            return Some(format!("Composing dead key {prefix}."));
        }
        if self.preedit.is_empty() {
            return None;
        }
        let Some(candidate) = self.selected_candidate() else {
            return Some(format!("Composing {}.", self.preedit));
        };
        Some(format!(
            "Composing {}. Candidate {} of {}: {}.",
            self.preedit,
            self.selected.saturating_add(1),
            self.candidates.len(),
            candidate
        ))
    }

    pub fn process_key(&mut self, key: ImeKey) -> ImeOutcome {
        match self.language {
            InputLanguage::Latin => self.process_latin(key),
            InputLanguage::Pinyin => self.process_pinyin(key),
            InputLanguage::DeadKeys => self.process_dead_key(key),
        }
    }

    fn process_latin(&mut self, key: ImeKey) -> ImeOutcome {
        match key {
            ImeKey::Char(ch) if !ch.is_control() => ImeOutcome::Committed(ch.to_string()),
            _ => ImeOutcome::Ignored,
        }
    }

    fn process_pinyin(&mut self, key: ImeKey) -> ImeOutcome {
        match key {
            ImeKey::Char(ch) => {
                if ch.is_ascii_alphabetic() {
                    if self.preedit.chars().count() >= MAX_PREEDIT_CHARS {
                        return ImeOutcome::Ignored;
                    }
                    self.preedit.push(ch.to_ascii_lowercase());
                    self.refresh_candidates();
                    return ImeOutcome::Updated;
                }
                if self.preedit.is_empty() {
                    if ch.is_control() {
                        return ImeOutcome::Ignored;
                    }
                    return ImeOutcome::Committed(ch.to_string());
                }
                if let Some(digit) = ch.to_digit(10) {
                    let index = usize::try_from(digit).unwrap_or(usize::MAX);
                    if (1..=self.candidates.len()).contains(&index) {
                        let chosen = self.candidates.get(index - 1).cloned();
                        self.clear();
                        return match chosen {
                            Some(text) => ImeOutcome::Committed(text),
                            None => ImeOutcome::Ignored,
                        };
                    }
                    return ImeOutcome::Ignored;
                }
                if ch == ' ' {
                    return self.commit_selected();
                }
                let mut committed = self
                    .selected_candidate()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                committed.push(ch);
                self.clear();
                ImeOutcome::Committed(committed)
            }
            ImeKey::Backspace => {
                if self.preedit.is_empty() {
                    return ImeOutcome::Ignored;
                }
                let _ = self.preedit.pop();
                if self.preedit.is_empty() {
                    self.clear();
                    ImeOutcome::Cancelled
                } else {
                    self.refresh_candidates();
                    ImeOutcome::Updated
                }
            }
            ImeKey::CandidateNext => {
                if self.candidates.is_empty() {
                    return ImeOutcome::Ignored;
                }
                self.selected = (self.selected + 1) % self.candidates.len();
                ImeOutcome::Updated
            }
            ImeKey::CandidatePrevious => {
                if self.candidates.is_empty() {
                    return ImeOutcome::Ignored;
                }
                let len = self.candidates.len();
                self.selected = (self.selected + len - 1) % len;
                ImeOutcome::Updated
            }
            ImeKey::Commit => {
                if self.preedit.is_empty() {
                    ImeOutcome::Ignored
                } else {
                    self.commit_selected()
                }
            }
            ImeKey::Cancel => {
                if self.preedit.is_empty() {
                    ImeOutcome::Ignored
                } else {
                    self.clear();
                    ImeOutcome::Cancelled
                }
            }
        }
    }

    fn process_dead_key(&mut self, key: ImeKey) -> ImeOutcome {
        match key {
            ImeKey::Char(ch) => {
                if let Some(prefix) = self.dead_key {
                    self.clear();
                    if let Some(accented) = resolve_dead_key(prefix, ch) {
                        return ImeOutcome::Committed(accented.to_string());
                    }
                    let mut combined = String::new();
                    combined.push(prefix);
                    combined.push(ch);
                    return ImeOutcome::Committed(combined);
                }
                if DEAD_KEYS.contains(&ch) {
                    self.dead_key = Some(ch);
                    self.preedit.clear();
                    self.preedit.push(ch);
                    self.candidates.clear();
                    self.selected = 0;
                    return ImeOutcome::Updated;
                }
                if ch.is_control() {
                    return ImeOutcome::Ignored;
                }
                ImeOutcome::Committed(ch.to_string())
            }
            ImeKey::Backspace | ImeKey::Cancel => {
                if self.is_composing() {
                    self.clear();
                    ImeOutcome::Cancelled
                } else {
                    ImeOutcome::Ignored
                }
            }
            ImeKey::Commit => {
                if let Some(prefix) = self.dead_key {
                    self.clear();
                    ImeOutcome::Committed(prefix.to_string())
                } else {
                    ImeOutcome::Ignored
                }
            }
            ImeKey::CandidateNext | ImeKey::CandidatePrevious => ImeOutcome::Ignored,
        }
    }

    fn refresh_candidates(&mut self) {
        self.candidates.clear();
        self.selected = 0;
        for (spelling, entries) in PINYIN_TABLE {
            if spelling == self.preedit {
                for entry in entries.iter().take(MAX_CANDIDATES) {
                    self.candidates.push((*entry).to_string());
                }
                break;
            }
        }
        if self.candidates.is_empty() && !self.preedit.is_empty() {
            self.candidates.push(self.preedit.clone());
        }
    }

    fn commit_selected(&mut self) -> ImeOutcome {
        let text = self
            .selected_candidate()
            .map(ToString::to_string)
            .unwrap_or_else(|| self.preedit.clone());
        self.clear();
        ImeOutcome::Committed(text)
    }
}

fn resolve_dead_key(prefix: char, ch: char) -> Option<char> {
    let base = ch.to_ascii_lowercase();
    let accented = match (prefix, base) {
        ('\'', 'a') => 'á',
        ('\'', 'e') => 'é',
        ('\'', 'i') => 'í',
        ('\'', 'o') => 'ó',
        ('\'', 'u') => 'ú',
        ('`', 'a') => 'à',
        ('`', 'e') => 'è',
        ('`', 'i') => 'ì',
        ('`', 'o') => 'ò',
        ('`', 'u') => 'ù',
        ('^', 'a') => 'â',
        ('^', 'e') => 'ê',
        ('^', 'i') => 'î',
        ('^', 'o') => 'ô',
        ('^', 'u') => 'û',
        ('"', 'a') => 'ä',
        ('"', 'o') => 'ö',
        ('"', 'u') => 'ü',
        ('~', 'a') => 'ã',
        ('~', 'n') => 'ñ',
        ('~', 'o') => 'õ',
        _ => return None,
    };
    if ch.is_ascii_uppercase() {
        // Uppercase accented letters are outside the compact table; fall back to raw pair.
        return None;
    }
    Some(accented)
}

/// Direct composition helper for deterministic table lookups in tests and callers.
pub fn pinyin_candidates(spelling: &str, out: &mut Vec<String>) {
    out.clear();
    for (key, entries) in PINYIN_TABLE {
        if key == spelling {
            for entry in entries.iter().take(MAX_CANDIDATES) {
                out.push((*entry).to_string());
            }
            return;
        }
    }
    if !spelling.is_empty() {
        out.push(spelling.to_string());
    }
}
