//! Fixed host semantic fixture keyboard script definition and canonical step projection.

use alloc::string::String;
use core::fmt::{self, Write};

use crate::input::{InputEventKind, InputProvenance, Key};
use crate::inspector::ActionOutcome;

pub const FIXTURE_STEP_MS: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostScriptEntry {
    pub kind: InputEventKind,
    pub provenance: InputProvenance,
    pub checkpoint: Option<&'static str>,
}

pub const HOST_SCRIPT: [HostScriptEntry; 9] = [
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Tab),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: None,
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Enter),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: Some("post_read_granted"),
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Tab),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: None,
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Enter),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: Some("post_increment"),
    },
    HostScriptEntry {
        kind: InputEventKind::SupervisorRevokeDocumentGrant,
        provenance: InputProvenance::HardwareTrusted,
        checkpoint: None,
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Tab),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: None,
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Enter),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: Some("post_revoke_denied"),
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Tab),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: None,
    },
    HostScriptEntry {
        kind: InputEventKind::Key(Key::Enter),
        provenance: InputProvenance::SyntheticScripted,
        checkpoint: Some("post_revoke_counter_responsive"),
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptStepRecord {
    pub step: usize,
    pub time_ms: u64,
    pub event: &'static str,
    pub provenance: &'static str,
    pub focused_before: Option<&'static str>,
    pub focused_after: Option<&'static str>,
    pub grant_status: &'static str,
    pub outcome: &'static str,
    pub counter: u64,
    pub checkpoint: Option<&'static str>,
}

const FIELD_SEP: char = '\u{1f}';

fn write_opt(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => out.push_str(text),
        None => out.push('-'),
    }
}

/// Canonical projection of one keyboard-script step (backend paint count excluded).
pub fn write_step_projection(record: &ScriptStepRecord, out: &mut String) {
    out.clear();
    out.push_str("step");
    out.push(FIELD_SEP);
    let _ = write!(out, "{}", record.step);
    out.push(FIELD_SEP);
    let _ = write!(out, "{}", record.time_ms);
    out.push(FIELD_SEP);
    out.push_str(record.event);
    out.push(FIELD_SEP);
    out.push_str(record.provenance);
    out.push(FIELD_SEP);
    write_opt(out, record.focused_before);
    out.push(FIELD_SEP);
    write_opt(out, record.focused_after);
    out.push(FIELD_SEP);
    out.push_str(record.grant_status);
    out.push(FIELD_SEP);
    out.push_str(record.outcome);
    out.push(FIELD_SEP);
    let _ = write!(out, "{}", record.counter);
    out.push('\n');
}

impl fmt::Display for ScriptStepRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "step={} event={} provenance={} focus={} grant={} outcome={} counter={}",
            self.step,
            self.event,
            self.provenance,
            self.focused_after.unwrap_or("-"),
            self.grant_status,
            self.outcome,
            self.counter
        )
    }
}

pub fn action_outcome_name(outcome: ActionOutcome) -> &'static str {
    outcome.as_str()
}
