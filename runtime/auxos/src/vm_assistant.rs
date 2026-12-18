//! Offline deterministic workspace/assistant helper for the VM preview.
//!
//! This is an explicitly offline, deterministic preview helper: it runs no model and makes no
//! network calls. It collects selected notes into a bounded Markdown-style draft and keeps a
//! bounded audit ring of actions. No unsafe code, no panics, no unwrap/expect.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum number of retained audit entries.
pub(crate) const MAX_AUDIT: usize = 32;
/// Maximum draft size in bytes.
pub(crate) const MAX_DRAFT_BYTES: usize = 8 * 1024;
/// Maximum number of stored workspace notes.
pub(crate) const MAX_NOTES: usize = 32;
/// Maximum stored note name size in bytes.
pub(crate) const MAX_NOTE_NAME_BYTES: usize = 128;
/// Maximum stored note body size in bytes.
pub(crate) const MAX_NOTE_BODY_BYTES: usize = 4 * 1024;
/// Maximum rendered audit detail length in bytes.
const MAX_AUDIT_DETAIL_BYTES: usize = 120;

/// One recorded workspace action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditEntry {
    pub seq: u64,
    pub ticks: u64,
    pub action: &'static str,
    pub detail: String,
}

/// Bounded offline workspace state: notes, a generated draft, and an audit ring.
#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceAssistant {
    notes: Vec<(String, String)>,
    draft: Option<String>,
    audit: Vec<AuditEntry>,
    next_seq: u64,
}

impl WorkspaceAssistant {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Append an audit entry, dropping the oldest once `MAX_AUDIT` entries are retained.
    pub(crate) fn record(&mut self, action: &'static str, detail: &str, ticks: u64) {
        if self.audit.len() >= MAX_AUDIT {
            self.audit.remove(0);
        }
        let detail = truncate_owned(detail, MAX_AUDIT_DETAIL_BYTES);
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        self.audit.push(AuditEntry {
            seq,
            ticks,
            action,
            detail,
        });
    }

    /// Deterministically assemble selected notes into a bounded Markdown-style draft.
    ///
    /// `note_names` and `contents` are parallel slices. Whitespace is collapsed, duplicate
    /// blank lines are dropped, and the result is capped at `MAX_DRAFT_BYTES` on a UTF-8
    /// character boundary.
    pub(crate) fn create_draft(
        &mut self,
        note_names: &[String],
        contents: &[String],
        ticks: u64,
    ) -> Result<&str, &'static str> {
        let (draft, included) = build_draft(note_names, contents)?;
        self.store_notes(note_names, contents);
        let detail = format!("notes={included} bytes={}", draft.len());
        self.draft = Some(draft);
        self.record("draft_created", &detail, ticks);

        match self.draft.as_deref() {
            Some(draft) => Ok(draft),
            None => Err("draft unavailable"),
        }
    }

    /// Build candidate draft text without changing committed draft state or audit history.
    ///
    /// The preview desktop stores this as an approval-gated effect proposal; only an
    /// approved proposal is committed with [`Self::commit_draft`].
    pub(crate) fn preview_draft(
        note_names: &[String],
        contents: &[String],
    ) -> Result<String, &'static str> {
        let (draft, _) = build_draft(note_names, contents)?;
        Ok(draft)
    }

    /// Replace the committed draft after an approved effect has been applied.
    pub(crate) fn commit_draft(&mut self, draft: String) {
        self.draft = Some(draft);
    }

    pub(crate) fn draft(&self) -> Option<&str> {
        self.draft.as_deref()
    }

    pub(crate) fn clear_draft(&mut self, ticks: u64) {
        let cleared = self.draft.is_some();
        self.draft = None;
        let detail = if cleared {
            "cleared existing draft"
        } else {
            "no draft present"
        };
        self.record("draft_cleared", detail, ticks);
    }

    /// Stored workspace notes, bounded and in insertion order.
    pub(crate) fn notes(&self) -> &[(String, String)] {
        &self.notes
    }

    pub(crate) fn audit_entries(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Bounded human-readable rendering of the audit ring, oldest entry first.
    pub(crate) fn audit_lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.audit.len());
        for entry in &self.audit {
            let detail = collapse_whitespace(&entry.detail);
            lines.push(format!(
                "#{:04} t={} {}: {}",
                entry.seq, entry.ticks, entry.action, detail
            ));
        }
        lines
    }

    fn store_notes(&mut self, note_names: &[String], contents: &[String]) {
        self.notes.clear();
        for (name, content) in note_names.iter().zip(contents.iter()) {
            if self.notes.len() >= MAX_NOTES {
                break;
            }
            let name = truncate_owned(&collapse_whitespace(name), MAX_NOTE_NAME_BYTES);
            let content = truncate_owned(content, MAX_NOTE_BODY_BYTES);
            self.notes.push((name, content));
        }
    }
}

/// Assemble selected notes into bounded Markdown draft text plus the included note count.
fn build_draft(
    note_names: &[String],
    contents: &[String],
) -> Result<(String, usize), &'static str> {
    if note_names.is_empty() || contents.is_empty() {
        return Err("no notes selected");
    }
    if note_names.len() != contents.len() {
        return Err("note name/content length mismatch");
    }

    let mut draft = String::new();
    let mut full = !push_bounded(&mut draft, "# Draft\n\n", MAX_DRAFT_BYTES);
    let mut included = 0usize;

    for (name, content) in note_names.iter().zip(contents.iter()) {
        if full {
            break;
        }
        let heading = sanitize_heading(name);
        if !heading.is_empty() {
            full |= !push_bounded(&mut draft, "## ", MAX_DRAFT_BYTES);
            full |= !push_bounded(&mut draft, &heading, MAX_DRAFT_BYTES);
            full |= !push_bounded(&mut draft, "\n", MAX_DRAFT_BYTES);
        }

        let mut wrote_bullet = false;
        for line in content.split('\n') {
            if full {
                break;
            }
            let collapsed = collapse_whitespace(line);
            let normalized = if let Some(rest) = collapsed.strip_prefix("- ") {
                rest
            } else if let Some(rest) = collapsed.strip_prefix("* ") {
                rest
            } else {
                &collapsed
            };
            if normalized.is_empty() {
                continue;
            }
            full |= !push_bounded(&mut draft, "- ", MAX_DRAFT_BYTES);
            full |= !push_bounded(&mut draft, normalized, MAX_DRAFT_BYTES);
            full |= !push_bounded(&mut draft, "\n", MAX_DRAFT_BYTES);
            wrote_bullet = true;
        }
        if !wrote_bullet && !full {
            full |= !push_bounded(&mut draft, "- (empty)\n", MAX_DRAFT_BYTES);
        }
        if !full {
            full |= !push_bounded(&mut draft, "\n", MAX_DRAFT_BYTES);
        }
        included += 1;
    }

    Ok((draft, included))
}

/// Collapse runs of whitespace into single spaces and trim the ends.
fn collapse_whitespace(input: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

fn sanitize_heading(name: &str) -> String {
    let collapsed = collapse_whitespace(name);
    collapsed.trim_start_matches('#').trim().into()
}

/// Append `text` to `dst` while staying within `limit` bytes on a UTF-8 boundary.
/// Returns `true` when the whole of `text` fit.
fn push_bounded(dst: &mut String, text: &str, limit: usize) -> bool {
    let remaining = limit.saturating_sub(dst.len());
    if text.len() <= remaining {
        dst.push_str(text);
        return true;
    }
    let cut = floor_char_boundary(text, remaining);
    dst.push_str(&text[..cut]);
    false
}

fn truncate_owned(text: &str, limit: usize) -> String {
    let end = floor_char_boundary(text, limit);
    String::from(&text[..end])
}

fn floor_char_boundary(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    let mut end = index;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}
