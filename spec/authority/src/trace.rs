use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::invariants::check_invariants;
use crate::state::AuthorityModel;
use crate::types::{
    BootstrapGrant, Bounds, Epoch, Generation, GrantId, Handle, InvariantId, MessageId, ModelError,
    ObjectId, ObjectKind, Operation, Outcome, RevocationId, Rights, SlotIndex, TaskId,
    TransferMode, Violation,
};

pub const TRACE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    pub index: usize,
    pub op: Operation,
    pub result: Result<Outcome, ModelError>,
    pub epoch_after: Epoch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub schema_version: u32,
    pub seed: Option<u64>,
    pub bounds: Bounds,
    pub root_budget: u64,
    pub steps: Vec<TraceStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeFixture {
    pub schema_version: u32,
    pub fault_kind: String,
    pub expected_invariant: InvariantId,
    pub bounds: Bounds,
    pub root_budget: u64,
    pub steps: Vec<Operation>,
    /// `Some(err)` when the honest model must reject the final step; `None` when the final
    /// step is a valid operation whose post-state the injected fault corrupts.
    pub expected_honest_error: Option<ModelError>,
    pub fault_violation_detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    ModelInit(ModelError),
    OutcomeMismatch {
        step: usize,
        expected: Result<Outcome, ModelError>,
        actual: Result<Outcome, ModelError>,
    },
    EpochMismatch {
        step: usize,
        expected: Epoch,
        actual: Epoch,
    },
    InvariantViolation {
        step: usize,
        violation: Violation,
    },
}

/// Replay a recorded `Trace` against a fresh `AuthorityModel`, checking every outcome,
/// epoch, and all invariants I1–I8 after each step.
pub fn replay_trace(trace: &Trace) -> Result<AuthorityModel, ReplayError> {
    let mut model =
        AuthorityModel::new(trace.bounds, trace.root_budget).map_err(ReplayError::ModelInit)?;
    for step in &trace.steps {
        let before = model.clone();
        let actual = model.step(step.op);
        if let Err(violation) = check_invariants(&before, step.op, &actual, &model) {
            return Err(ReplayError::InvariantViolation {
                step: step.index,
                violation,
            });
        }
        if actual != step.result {
            return Err(ReplayError::OutcomeMismatch {
                step: step.index,
                expected: step.result,
                actual,
            });
        }
        if model.epoch != step.epoch_after {
            return Err(ReplayError::EpochMismatch {
                step: step.index,
                expected: step.epoch_after,
                actual: model.epoch,
            });
        }
    }
    Ok(model)
}

/// Replay a `NegativeFixture` against the honest `AuthorityModel`, asserting all prefix
/// steps pass invariants and the final step is cleanly rejected with `expected_honest_error`.
pub fn replay_negative_honest(fixture: &NegativeFixture) -> Result<(), String> {
    if fixture.steps.is_empty() {
        return Err("negative fixture has zero steps".to_string());
    }
    let mut model = AuthorityModel::new(fixture.bounds, fixture.root_budget)
        .map_err(|e| format!("init failed: {e}"))?;
    let last_idx = fixture.steps.len() - 1;
    for (idx, &op) in fixture.steps.iter().enumerate() {
        let before = model.clone();
        let res = model.step(op);
        if let Err(v) = check_invariants(&before, op, &res, &model) {
            return Err(format!(
                "honest model violated {} at step {}: {}",
                v.invariant.code(),
                idx,
                v.detail
            ));
        }
        if idx == last_idx {
            match (fixture.expected_honest_error, res) {
                (Some(expected), Err(actual)) if actual == expected => {}
                (Some(expected), other) => {
                    return Err(format!(
                        "final step expected honest Err({expected}), got {other:?}"
                    ));
                }
                (None, Ok(_)) => {}
                (None, Err(err)) => {
                    return Err(format!("final step expected honest Ok(_), got Err({err})"));
                }
            }
        }
    }
    Ok(())
}

/// Deterministic FNV-1a 64-bit digest helper for cross-implementation corpus comparison.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    pub const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    pub fn update_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub fn update_u64(&mut self, v: u64) {
        self.update_bytes(&v.to_le_bytes());
    }

    pub fn update_step(
        &mut self,
        op: Operation,
        result: &Result<Outcome, ModelError>,
        epoch: Epoch,
    ) {
        self.update_bytes(operation_to_json(op).as_bytes());
        self.update_bytes(result_to_json(result).as_bytes());
        self.update_u64(epoch.0);
    }

    pub const fn finish(self) -> u64 {
        self.0
    }

    pub fn finish_hex(self) -> String {
        format!("{:016x}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Deterministic Canonical JSON Serialization (zero dependencies)
// ---------------------------------------------------------------------------

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn bounds_to_json(b: &Bounds) -> String {
    format!(
        "{{\"max_tasks\":{},\"max_slots_per_task\":{},\"max_objects\":{},\"max_grants\":{},\"max_delegation_depth\":{},\"max_endpoint_queue\":{},\"max_generation\":{}}}",
        b.max_tasks,
        b.max_slots_per_task,
        b.max_objects,
        b.max_grants,
        b.max_delegation_depth,
        b.max_endpoint_queue,
        b.max_generation
    )
}

fn handle_to_json(h: Handle) -> String {
    format!(
        "{{\"slot\":{},\"generation\":{}}}",
        h.slot.0, h.generation.0
    )
}

pub fn operation_to_json(op: Operation) -> String {
    match op {
        Operation::CreateTask {
            parent,
            budget_limit,
            bootstrap,
        } => {
            let boot = match bootstrap {
                None => "null".to_string(),
                Some(b) => format!(
                    "{{\"source\":{},\"rights\":{}}}",
                    handle_to_json(b.source),
                    b.rights.bits()
                ),
            };
            format!(
                "{{\"op\":\"CreateTask\",\"parent\":{},\"budget_limit\":{},\"bootstrap\":{}}}",
                parent.0, budget_limit, boot
            )
        }
        Operation::KillTask { task } => {
            format!("{{\"op\":\"KillTask\",\"task\":{}}}", task.0)
        }
        Operation::ReclaimTask { task } => {
            format!("{{\"op\":\"ReclaimTask\",\"task\":{}}}", task.0)
        }
        Operation::IssueRoot {
            target_task,
            kind,
            rights,
        } => format!(
            "{{\"op\":\"IssueRoot\",\"target_task\":{},\"kind\":{},\"rights\":{}}}",
            target_task.0,
            escape_json_str(kind.as_str()),
            rights.bits()
        ),
        Operation::Derive {
            task,
            source,
            new_rights,
        } => format!(
            "{{\"op\":\"Derive\",\"task\":{},\"source\":{},\"new_rights\":{}}}",
            task.0,
            handle_to_json(source),
            new_rights.bits()
        ),
        Operation::Copy { task, source } => format!(
            "{{\"op\":\"Copy\",\"task\":{},\"source\":{}}}",
            task.0,
            handle_to_json(source)
        ),
        Operation::Move { task, source } => format!(
            "{{\"op\":\"Move\",\"task\":{},\"source\":{}}}",
            task.0,
            handle_to_json(source)
        ),
        Operation::CloseHandle { task, handle } => format!(
            "{{\"op\":\"CloseHandle\",\"task\":{},\"handle\":{}}}",
            task.0,
            handle_to_json(handle)
        ),
        Operation::Send {
            sender,
            endpoint,
            payload,
            mode,
        } => format!(
            "{{\"op\":\"Send\",\"sender\":{},\"endpoint\":{},\"payload\":{},\"mode\":{}}}",
            sender.0,
            handle_to_json(endpoint),
            handle_to_json(payload),
            escape_json_str(mode.as_str())
        ),
        Operation::Receive { receiver, endpoint } => format!(
            "{{\"op\":\"Receive\",\"receiver\":{},\"endpoint\":{}}}",
            receiver.0,
            handle_to_json(endpoint)
        ),
        Operation::CancelSend { sender, message_id } => format!(
            "{{\"op\":\"CancelSend\",\"sender\":{},\"message_id\":{}}}",
            sender.0, message_id.0
        ),
        Operation::Admit {
            task,
            handle,
            required,
            cost,
        } => format!(
            "{{\"op\":\"Admit\",\"task\":{},\"handle\":{},\"required\":{},\"cost\":{}}}",
            task.0,
            handle_to_json(handle),
            required.bits(),
            cost
        ),
        Operation::Revoke { task, handle } => format!(
            "{{\"op\":\"Revoke\",\"task\":{},\"handle\":{}}}",
            task.0,
            handle_to_json(handle)
        ),
        Operation::ReclaimRevoked => "{\"op\":\"ReclaimRevoked\"}".to_string(),
        Operation::ReserveBudget { task, amount } => format!(
            "{{\"op\":\"ReserveBudget\",\"task\":{},\"amount\":{}}}",
            task.0, amount
        ),
        Operation::SpendBudget { task, amount } => format!(
            "{{\"op\":\"SpendBudget\",\"task\":{},\"amount\":{}}}",
            task.0, amount
        ),
        Operation::ReleaseBudget { task, amount } => format!(
            "{{\"op\":\"ReleaseBudget\",\"task\":{},\"amount\":{}}}",
            task.0, amount
        ),
    }
}

pub fn outcome_to_json(outcome: Outcome) -> String {
    match outcome {
        Outcome::TaskCreated {
            task,
            bootstrap_handle,
            bootstrap_grant,
        } => {
            let bh = bootstrap_handle
                .map(handle_to_json)
                .unwrap_or_else(|| "null".to_string());
            let bg = bootstrap_grant
                .map(|g| g.0.to_string())
                .unwrap_or_else(|| "null".to_string());
            format!(
                "{{\"kind\":\"TaskCreated\",\"task\":{},\"bootstrap_handle\":{},\"bootstrap_grant\":{}}}",
                task.0, bh, bg
            )
        }
        Outcome::TaskKilled {
            task,
            rolled_back_messages,
        } => format!(
            "{{\"kind\":\"TaskKilled\",\"task\":{},\"rolled_back_messages\":{}}}",
            task.0, rolled_back_messages
        ),
        Outcome::TaskReclaimed {
            task,
            reclaimed_slots,
            released_budget,
        } => format!(
            "{{\"kind\":\"TaskReclaimed\",\"task\":{},\"reclaimed_slots\":{},\"released_budget\":{}}}",
            task.0, reclaimed_slots, released_budget
        ),
        Outcome::RootIssued {
            object,
            grant,
            handle,
        } => format!(
            "{{\"kind\":\"RootIssued\",\"object\":{},\"grant\":{},\"handle\":{}}}",
            object.0,
            grant.0,
            handle_to_json(handle)
        ),
        Outcome::Derived { grant, handle } => format!(
            "{{\"kind\":\"Derived\",\"grant\":{},\"handle\":{}}}",
            grant.0,
            handle_to_json(handle)
        ),
        Outcome::Copied { grant, handle } => format!(
            "{{\"kind\":\"Copied\",\"grant\":{},\"handle\":{}}}",
            grant.0,
            handle_to_json(handle)
        ),
        Outcome::Moved { grant, new_handle } => format!(
            "{{\"kind\":\"Moved\",\"grant\":{},\"new_handle\":{}}}",
            grant.0,
            handle_to_json(new_handle)
        ),
        Outcome::HandleClosed { retired } => {
            format!("{{\"kind\":\"HandleClosed\",\"retired\":{}}}", retired)
        }
        Outcome::TransferQueued {
            message_id,
            reserved_slot,
        } => format!(
            "{{\"kind\":\"TransferQueued\",\"message_id\":{},\"reserved_slot\":{}}}",
            message_id.0, reserved_slot.0
        ),
        Outcome::TransferReceived {
            message_id,
            grant,
            handle,
        } => format!(
            "{{\"kind\":\"TransferReceived\",\"message_id\":{},\"grant\":{},\"handle\":{}}}",
            message_id.0,
            grant.0,
            handle_to_json(handle)
        ),
        Outcome::TransferRejectedRevoked { message_id, grant } => format!(
            "{{\"kind\":\"TransferRejectedRevoked\",\"message_id\":{},\"grant\":{}}}",
            message_id.0, grant.0
        ),
        Outcome::TransferCancelled { message_id } => format!(
            "{{\"kind\":\"TransferCancelled\",\"message_id\":{}}}",
            message_id.0
        ),
        Outcome::Admitted {
            object,
            grant,
            spent,
        } => format!(
            "{{\"kind\":\"Admitted\",\"object\":{},\"grant\":{},\"spent\":{}}}",
            object.0, grant.0, spent
        ),
        Outcome::Revoked {
            receipt_id,
            root_grant,
            epoch,
        } => format!(
            "{{\"kind\":\"Revoked\",\"receipt_id\":{},\"root_grant\":{},\"epoch\":{}}}",
            receipt_id.0, root_grant.0, epoch.0
        ),
        Outcome::RevocationsReclaimed {
            completed_receipts,
            reclaimed_slots,
            purged_messages,
        } => format!(
            "{{\"kind\":\"RevocationsReclaimed\",\"completed_receipts\":{},\"reclaimed_slots\":{},\"purged_messages\":{}}}",
            completed_receipts, reclaimed_slots, purged_messages
        ),
        Outcome::BudgetReserved {
            task,
            reserved_self,
        } => format!(
            "{{\"kind\":\"BudgetReserved\",\"task\":{},\"reserved_self\":{}}}",
            task.0, reserved_self
        ),
        Outcome::BudgetSpent { task, spent_self } => format!(
            "{{\"kind\":\"BudgetSpent\",\"task\":{},\"spent_self\":{}}}",
            task.0, spent_self
        ),
        Outcome::BudgetReleased {
            task,
            reserved_self,
        } => format!(
            "{{\"kind\":\"BudgetReleased\",\"task\":{},\"reserved_self\":{}}}",
            task.0, reserved_self
        ),
    }
}

pub fn result_to_json(result: &Result<Outcome, ModelError>) -> String {
    match result {
        Ok(outcome) => format!(
            "{{\"status\":\"ok\",\"outcome\":{}}}",
            outcome_to_json(*outcome)
        ),
        Err(err) => format!(
            "{{\"status\":\"err\",\"error\":{}}}",
            escape_json_str(err.as_str())
        ),
    }
}

pub fn trace_to_json(trace: &Trace) -> String {
    let mut out = String::new();
    let seed_json = trace
        .seed
        .map(|s| s.to_string())
        .unwrap_or_else(|| "null".to_string());
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {},", trace.schema_version);
    let _ = writeln!(out, "  \"seed\": {},", seed_json);
    let _ = writeln!(out, "  \"bounds\": {},", bounds_to_json(&trace.bounds));
    let _ = writeln!(out, "  \"root_budget\": {},", trace.root_budget);
    let _ = writeln!(out, "  \"steps\": [");
    for (i, step) in trace.steps.iter().enumerate() {
        let comma = if i + 1 < trace.steps.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"index\":{},\"op\":{},\"result\":{},\"epoch_after\":{}}}{}",
            step.index,
            operation_to_json(step.op),
            result_to_json(&step.result),
            step.epoch_after.0,
            comma
        );
    }
    let _ = writeln!(out, "  ]");
    out.push_str("}\n");
    out
}

pub fn negative_fixture_to_json(fixture: &NegativeFixture) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {},", fixture.schema_version);
    let _ = writeln!(
        out,
        "  \"fault_kind\": {},",
        escape_json_str(&fixture.fault_kind)
    );
    let _ = writeln!(
        out,
        "  \"expected_invariant\": {},",
        escape_json_str(fixture.expected_invariant.code())
    );
    let _ = writeln!(
        out,
        "  \"expected_invariant_name\": {},",
        escape_json_str(fixture.expected_invariant.name())
    );
    let _ = writeln!(out, "  \"bounds\": {},", bounds_to_json(&fixture.bounds));
    let _ = writeln!(out, "  \"root_budget\": {},", fixture.root_budget);
    let honest_err_json = match fixture.expected_honest_error {
        Some(err) => escape_json_str(err.as_str()),
        None => "null".to_string(),
    };
    let _ = writeln!(out, "  \"expected_honest_error\": {},", honest_err_json);
    let _ = writeln!(
        out,
        "  \"fault_violation_detail\": {},",
        escape_json_str(&fixture.fault_violation_detail)
    );
    let _ = writeln!(out, "  \"steps\": [");
    for (i, &op) in fixture.steps.iter().enumerate() {
        let comma = if i + 1 < fixture.steps.len() { "," } else { "" };
        let _ = writeln!(out, "    {}{}", operation_to_json(op), comma);
    }
    let _ = writeln!(out, "  ]");
    out.push_str("}\n");
    out
}

// ---------------------------------------------------------------------------
// Minimal Recursive-Descent JSON Parser for Round-Trip Verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_obj(&self) -> Result<&[(String, JsonVal)], String> {
        match self {
            JsonVal::Obj(entries) => Ok(entries),
            _ => Err("expected JSON object".to_string()),
        }
    }

    fn as_arr(&self) -> Result<&[JsonVal], String> {
        match self {
            JsonVal::Arr(items) => Ok(items),
            _ => Err("expected JSON array".to_string()),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            JsonVal::Str(s) => Ok(s),
            _ => Err("expected JSON string".to_string()),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            JsonVal::Uint(n) => Ok(*n),
            _ => Err("expected unsigned integer".to_string()),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            JsonVal::Bool(b) => Ok(*b),
            _ => Err("expected boolean".to_string()),
        }
    }

    fn field(&self, name: &str) -> Result<&JsonVal, String> {
        self.as_obj()?
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or_else(|| format!("missing JSON field '{name}'"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, b: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&got) if got == b => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(format!("expected '{}' at byte {}", b as char, self.pos)),
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.parse_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonVal::Null),
            Some(c) if c.is_ascii_digit() => self.parse_uint().map(JsonVal::Uint),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in number".to_string())?;
        s.parse::<u64>()
            .map_err(|_| format!("invalid uint '{s}' at byte {start}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err(format!("unsupported escape '\\{}'", esc as char)),
                    }
                }
                _ => {
                    // Preserve UTF-8 multi-byte characters cleanly.
                    let start = self.pos - 1;
                    if b < 0x80 {
                        out.push(b as char);
                    } else {
                        let s = core::str::from_utf8(&self.bytes[start..])
                            .map_err(|_| "invalid utf8 in string".to_string())?;
                        let ch = s.chars().next().ok_or_else(|| "empty utf8".to_string())?;
                        out.push(ch);
                        self.pos = start + ch.len_utf8();
                    }
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.expect_byte(b'{')?;
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            entries.push((key, val));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at {}", parser.pos));
    }
    Ok(val)
}

fn parse_u8(v: &JsonVal) -> Result<u8, String> {
    u8::try_from(v.as_u64()?).map_err(|_| "u8 out of range".to_string())
}

fn parse_u16(v: &JsonVal) -> Result<u16, String> {
    u16::try_from(v.as_u64()?).map_err(|_| "u16 out of range".to_string())
}

fn parse_u32(v: &JsonVal) -> Result<u32, String> {
    u32::try_from(v.as_u64()?).map_err(|_| "u32 out of range".to_string())
}

fn parse_bounds(v: &JsonVal) -> Result<Bounds, String> {
    Ok(Bounds {
        max_tasks: parse_u16(v.field("max_tasks")?)?,
        max_slots_per_task: parse_u16(v.field("max_slots_per_task")?)?,
        max_objects: parse_u16(v.field("max_objects")?)?,
        max_grants: parse_u32(v.field("max_grants")?)?,
        max_delegation_depth: parse_u8(v.field("max_delegation_depth")?)?,
        max_endpoint_queue: parse_u16(v.field("max_endpoint_queue")?)?,
        max_generation: parse_u16(v.field("max_generation")?)?,
    })
}

fn parse_handle(v: &JsonVal) -> Result<Handle, String> {
    Ok(Handle {
        slot: SlotIndex(parse_u16(v.field("slot")?)?),
        generation: Generation(parse_u16(v.field("generation")?)?),
    })
}

fn parse_operation(v: &JsonVal) -> Result<Operation, String> {
    match v.field("op")?.as_str()? {
        "CreateTask" => {
            let boot_val = v.field("bootstrap")?;
            let bootstrap = match boot_val {
                JsonVal::Null => None,
                _ => Some(BootstrapGrant {
                    source: parse_handle(boot_val.field("source")?)?,
                    rights: Rights::from_bits(parse_u8(boot_val.field("rights")?)?),
                }),
            };
            Ok(Operation::CreateTask {
                parent: TaskId(parse_u16(v.field("parent")?)?),
                budget_limit: v.field("budget_limit")?.as_u64()?,
                bootstrap,
            })
        }
        "KillTask" => Ok(Operation::KillTask {
            task: TaskId(parse_u16(v.field("task")?)?),
        }),
        "ReclaimTask" => Ok(Operation::ReclaimTask {
            task: TaskId(parse_u16(v.field("task")?)?),
        }),
        "IssueRoot" => {
            let kind_str = v.field("kind")?.as_str()?;
            let kind = ObjectKind::parse(kind_str)
                .ok_or_else(|| format!("unknown ObjectKind '{kind_str}'"))?;
            Ok(Operation::IssueRoot {
                target_task: TaskId(parse_u16(v.field("target_task")?)?),
                kind,
                rights: Rights::from_bits(parse_u8(v.field("rights")?)?),
            })
        }
        "Derive" => Ok(Operation::Derive {
            task: TaskId(parse_u16(v.field("task")?)?),
            source: parse_handle(v.field("source")?)?,
            new_rights: Rights::from_bits(parse_u8(v.field("new_rights")?)?),
        }),
        "Copy" => Ok(Operation::Copy {
            task: TaskId(parse_u16(v.field("task")?)?),
            source: parse_handle(v.field("source")?)?,
        }),
        "Move" => Ok(Operation::Move {
            task: TaskId(parse_u16(v.field("task")?)?),
            source: parse_handle(v.field("source")?)?,
        }),
        "CloseHandle" => Ok(Operation::CloseHandle {
            task: TaskId(parse_u16(v.field("task")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "Send" => {
            let mode_str = v.field("mode")?.as_str()?;
            let mode = TransferMode::parse(mode_str)
                .ok_or_else(|| format!("unknown TransferMode '{mode_str}'"))?;
            Ok(Operation::Send {
                sender: TaskId(parse_u16(v.field("sender")?)?),
                endpoint: parse_handle(v.field("endpoint")?)?,
                payload: parse_handle(v.field("payload")?)?,
                mode,
            })
        }
        "Receive" => Ok(Operation::Receive {
            receiver: TaskId(parse_u16(v.field("receiver")?)?),
            endpoint: parse_handle(v.field("endpoint")?)?,
        }),
        "CancelSend" => Ok(Operation::CancelSend {
            sender: TaskId(parse_u16(v.field("sender")?)?),
            message_id: MessageId(v.field("message_id")?.as_u64()?),
        }),
        "Admit" => Ok(Operation::Admit {
            task: TaskId(parse_u16(v.field("task")?)?),
            handle: parse_handle(v.field("handle")?)?,
            required: Rights::from_bits(parse_u8(v.field("required")?)?),
            cost: v.field("cost")?.as_u64()?,
        }),
        "Revoke" => Ok(Operation::Revoke {
            task: TaskId(parse_u16(v.field("task")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "ReclaimRevoked" => Ok(Operation::ReclaimRevoked),
        "ReserveBudget" => Ok(Operation::ReserveBudget {
            task: TaskId(parse_u16(v.field("task")?)?),
            amount: v.field("amount")?.as_u64()?,
        }),
        "SpendBudget" => Ok(Operation::SpendBudget {
            task: TaskId(parse_u16(v.field("task")?)?),
            amount: v.field("amount")?.as_u64()?,
        }),
        "ReleaseBudget" => Ok(Operation::ReleaseBudget {
            task: TaskId(parse_u16(v.field("task")?)?),
            amount: v.field("amount")?.as_u64()?,
        }),
        other => Err(format!("unknown Operation '{other}'")),
    }
}

fn parse_outcome(v: &JsonVal) -> Result<Outcome, String> {
    match v.field("kind")?.as_str()? {
        "TaskCreated" => {
            let bh = match v.field("bootstrap_handle")? {
                JsonVal::Null => None,
                other => Some(parse_handle(other)?),
            };
            let bg = match v.field("bootstrap_grant")? {
                JsonVal::Null => None,
                other => Some(GrantId(parse_u32(other)?)),
            };
            Ok(Outcome::TaskCreated {
                task: TaskId(parse_u16(v.field("task")?)?),
                bootstrap_handle: bh,
                bootstrap_grant: bg,
            })
        }
        "TaskKilled" => Ok(Outcome::TaskKilled {
            task: TaskId(parse_u16(v.field("task")?)?),
            rolled_back_messages: parse_u32(v.field("rolled_back_messages")?)?,
        }),
        "TaskReclaimed" => Ok(Outcome::TaskReclaimed {
            task: TaskId(parse_u16(v.field("task")?)?),
            reclaimed_slots: parse_u32(v.field("reclaimed_slots")?)?,
            released_budget: v.field("released_budget")?.as_u64()?,
        }),
        "RootIssued" => Ok(Outcome::RootIssued {
            object: ObjectId(parse_u16(v.field("object")?)?),
            grant: GrantId(parse_u32(v.field("grant")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "Derived" => Ok(Outcome::Derived {
            grant: GrantId(parse_u32(v.field("grant")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "Copied" => Ok(Outcome::Copied {
            grant: GrantId(parse_u32(v.field("grant")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "Moved" => Ok(Outcome::Moved {
            grant: GrantId(parse_u32(v.field("grant")?)?),
            new_handle: parse_handle(v.field("new_handle")?)?,
        }),
        "HandleClosed" => Ok(Outcome::HandleClosed {
            retired: v.field("retired")?.as_bool()?,
        }),
        "TransferQueued" => Ok(Outcome::TransferQueued {
            message_id: MessageId(v.field("message_id")?.as_u64()?),
            reserved_slot: SlotIndex(parse_u16(v.field("reserved_slot")?)?),
        }),
        "TransferReceived" => Ok(Outcome::TransferReceived {
            message_id: MessageId(v.field("message_id")?.as_u64()?),
            grant: GrantId(parse_u32(v.field("grant")?)?),
            handle: parse_handle(v.field("handle")?)?,
        }),
        "TransferRejectedRevoked" => Ok(Outcome::TransferRejectedRevoked {
            message_id: MessageId(v.field("message_id")?.as_u64()?),
            grant: GrantId(parse_u32(v.field("grant")?)?),
        }),
        "TransferCancelled" => Ok(Outcome::TransferCancelled {
            message_id: MessageId(v.field("message_id")?.as_u64()?),
        }),
        "Admitted" => Ok(Outcome::Admitted {
            object: ObjectId(parse_u16(v.field("object")?)?),
            grant: GrantId(parse_u32(v.field("grant")?)?),
            spent: v.field("spent")?.as_u64()?,
        }),
        "Revoked" => Ok(Outcome::Revoked {
            receipt_id: RevocationId(parse_u32(v.field("receipt_id")?)?),
            root_grant: GrantId(parse_u32(v.field("root_grant")?)?),
            epoch: Epoch(v.field("epoch")?.as_u64()?),
        }),
        "RevocationsReclaimed" => Ok(Outcome::RevocationsReclaimed {
            completed_receipts: parse_u32(v.field("completed_receipts")?)?,
            reclaimed_slots: parse_u32(v.field("reclaimed_slots")?)?,
            purged_messages: parse_u32(v.field("purged_messages")?)?,
        }),
        "BudgetReserved" => Ok(Outcome::BudgetReserved {
            task: TaskId(parse_u16(v.field("task")?)?),
            reserved_self: v.field("reserved_self")?.as_u64()?,
        }),
        "BudgetSpent" => Ok(Outcome::BudgetSpent {
            task: TaskId(parse_u16(v.field("task")?)?),
            spent_self: v.field("spent_self")?.as_u64()?,
        }),
        "BudgetReleased" => Ok(Outcome::BudgetReleased {
            task: TaskId(parse_u16(v.field("task")?)?),
            reserved_self: v.field("reserved_self")?.as_u64()?,
        }),
        other => Err(format!("unknown Outcome '{other}'")),
    }
}

pub fn trace_from_json(input: &str) -> Result<Trace, String> {
    let root = parse_json(input)?;
    let schema_version = parse_u32(root.field("schema_version")?)?;
    if schema_version != TRACE_SCHEMA_VERSION {
        return Err(format!("unsupported schema_version {schema_version}"));
    }
    let seed = match root.field("seed")? {
        JsonVal::Null => None,
        other => Some(other.as_u64()?),
    };
    let bounds = parse_bounds(root.field("bounds")?)?;
    let root_budget = root.field("root_budget")?.as_u64()?;
    let mut steps = Vec::new();
    for item in root.field("steps")?.as_arr()? {
        let index = item.field("index")?.as_u64()? as usize;
        let op = parse_operation(item.field("op")?)?;
        let res_obj = item.field("result")?;
        let result = match res_obj.field("status")?.as_str()? {
            "ok" => Ok(parse_outcome(res_obj.field("outcome")?)?),
            "err" => {
                let err_str = res_obj.field("error")?.as_str()?;
                Err(ModelError::parse(err_str)
                    .ok_or_else(|| format!("unknown ModelError '{err_str}'"))?)
            }
            other => return Err(format!("unknown result status '{other}'")),
        };
        let epoch_after = Epoch(item.field("epoch_after")?.as_u64()?);
        steps.push(TraceStep {
            index,
            op,
            result,
            epoch_after,
        });
    }
    Ok(Trace {
        schema_version,
        seed,
        bounds,
        root_budget,
        steps,
    })
}

pub fn negative_fixture_from_json(input: &str) -> Result<NegativeFixture, String> {
    let root = parse_json(input)?;
    let schema_version = parse_u32(root.field("schema_version")?)?;
    if schema_version != TRACE_SCHEMA_VERSION {
        return Err(format!("unsupported schema_version {schema_version}"));
    }
    let fault_kind = root.field("fault_kind")?.as_str()?.to_string();
    let inv_code = root.field("expected_invariant")?.as_str()?;
    let expected_invariant = InvariantId::parse_code(inv_code)
        .ok_or_else(|| format!("unknown invariant '{inv_code}'"))?;
    let bounds = parse_bounds(root.field("bounds")?)?;
    let root_budget = root.field("root_budget")?.as_u64()?;
    let expected_honest_error = match root.field("expected_honest_error")? {
        JsonVal::Null => None,
        other => {
            let err_str = other.as_str()?;
            Some(
                ModelError::parse(err_str)
                    .ok_or_else(|| format!("unknown ModelError '{err_str}'"))?,
            )
        }
    };
    let fault_violation_detail = root.field("fault_violation_detail")?.as_str()?.to_string();
    let mut steps = Vec::new();
    for item in root.field("steps")?.as_arr()? {
        steps.push(parse_operation(item)?);
    }
    Ok(NegativeFixture {
        schema_version,
        fault_kind,
        expected_invariant,
        bounds,
        root_budget,
        steps,
        expected_honest_error,
        fault_violation_detail,
    })
}
