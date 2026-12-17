//! Strict validation for `auxos.task.v1` documents and approval bindings.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json::{parse_strict_json, JsonValue};
use crate::model::*;

pub fn parse_and_validate(bytes: &[u8]) -> Result<Document, TaskError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| TaskError::new(ErrorCode::InvalidSchema, None, "input is not valid UTF-8"))?;
    let root = parse_strict_json(text)
        .map_err(|msg| TaskError::new(ErrorCode::InvalidSchema, None, msg))?;
    validate_document_value(&root)
}

pub fn validate_document_value(root: &JsonValue) -> Result<Document, TaskError> {
    let map = root.as_object().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            None,
            "document root must be a JSON object",
        )
    })?;
    validate_envelope_version(map, None)?;
    let kind_str = require_str(map, "kind", "kind")?;
    let kind = DocumentKind::parse(kind_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some("kind".to_string()),
            format!("unsupported document kind '{kind_str}'"),
        )
    })?;
    check_must_understand(map, None)?;

    match kind {
        DocumentKind::TaskContract => parse_task_contract(map).map(Document::TaskContract),
        DocumentKind::ActionNode => parse_standalone_action_node(map).map(Document::ActionNode),
        DocumentKind::Budget => parse_standalone_budget(map).map(Document::Budget),
        DocumentKind::ErrorRecord => parse_error_record(map).map(Document::ErrorRecord),
        DocumentKind::CancellationPolicy => {
            parse_standalone_cancellation(map).map(Document::CancellationPolicy)
        }
        DocumentKind::EvidenceRecord => parse_evidence_record(map).map(Document::EvidenceRecord),
        DocumentKind::ApprovalBinding => {
            parse_approval_binding(map, None).map(Document::ApprovalBinding)
        }
    }
}

pub fn verify_approval_binding(
    binding: &ApprovalBinding,
    context: &ApprovalDispatchContext,
) -> Result<(), TaskError> {
    if binding.approval_id != binding.derive_approval_id() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("approval_id".to_string()),
            "approval_id does not match derived canonical digest",
        ));
    }
    if binding.canonical_plan_digest != context.canonical_plan_digest {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("canonical_plan_digest".to_string()),
            "canonical_plan_digest does not match approved plan",
        ));
    }
    if binding.payload_digest != context.payload_digest {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("payload_digest".to_string()),
            "payload_digest does not match approved payload",
        ));
    }
    if binding.destination_identity != context.destination_identity {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("destination_identity".to_string()),
            "destination_identity does not match approved destination",
        ));
    }
    let expected_inputs: BTreeMap<&str, &str> = binding
        .pinned_input_versions
        .iter()
        .map(|v| (v.object_id.as_str(), v.content_digest.as_str()))
        .collect();
    let actual_inputs: BTreeMap<&str, &str> = context
        .pinned_input_versions
        .iter()
        .map(|v| (v.object_id.as_str(), v.content_digest.as_str()))
        .collect();
    if expected_inputs != actual_inputs {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("pinned_input_versions".to_string()),
            "pinned_input_versions drifted from approved snapshot",
        ));
    }
    if context.current_epoch_ms >= binding.expiry_epoch_ms {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("expiry_epoch_ms".to_string()),
            "approval expired at or before dispatch time",
        ));
    }
    if binding.policy_version != context.policy_version {
        return Err(TaskError::new(
            ErrorCode::StaleApproval,
            Some("policy_version".to_string()),
            "policy_version does not match approved policy",
        ));
    }
    Ok(())
}

pub fn parse_and_verify_approval_bundle(bytes: &[u8]) -> Result<(), TaskError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| TaskError::new(ErrorCode::InvalidSchema, None, "input is not valid UTF-8"))?;
    let root = parse_strict_json(text)
        .map_err(|msg| TaskError::new(ErrorCode::InvalidSchema, None, msg))?;
    let map = root.as_object().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            None,
            "approval verification bundle root must be a JSON object",
        )
    })?;
    validate_envelope_version(map, None)?;
    check_must_understand(map, None)?;
    reject_unknown_fields(
        map,
        &["schema_version", "must_understand", "binding", "context"],
        None,
    )?;

    let binding_map = require_object(map, "binding", "binding")?;
    validate_envelope_version(binding_map, Some("binding"))?;
    let binding_kind = require_str(binding_map, "kind", "binding.kind")?;
    if binding_kind != DocumentKind::ApprovalBinding.as_str() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("binding.kind".to_string()),
            "binding.kind must be 'approval_binding'",
        ));
    }
    check_must_understand(binding_map, Some("binding"))?;
    let binding = parse_approval_binding(binding_map, Some("binding"))?;

    let context_map = require_object(map, "context", "context")?;
    let context = parse_approval_context_map(context_map, Some("context"))?;

    verify_approval_binding(&binding, &context)
}

pub fn parse_approval_context(bytes: &[u8]) -> Result<ApprovalDispatchContext, TaskError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| TaskError::new(ErrorCode::InvalidSchema, None, "input is not valid UTF-8"))?;
    let root = parse_strict_json(text)
        .map_err(|msg| TaskError::new(ErrorCode::InvalidSchema, None, msg))?;
    let map = root.as_object().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            None,
            "approval context root must be a JSON object",
        )
    })?;
    parse_approval_context_map(map, None)
}

impl ApprovalDispatchContext {
    pub fn from_contract(
        contract: &TaskContract,
        action_node_id: &str,
        payload_digest: &str,
        current_epoch_ms: u64,
        policy_version: &str,
    ) -> Result<Self, TaskError> {
        validate_sha256_hex(payload_digest, "payload_digest")?;
        validate_non_empty_str(policy_version, "policy_version")?;

        let node = contract
            .plan
            .nodes
            .iter()
            .chain(
                contract
                    .plan
                    .supervised_loops
                    .iter()
                    .flat_map(|lp| lp.body_nodes.iter()),
            )
            .find(|n| n.node_id == action_node_id)
            .ok_or_else(|| {
                TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some("action_node_id".to_string()),
                    format!("action node '{action_node_id}' not found in task contract"),
                )
            })?;

        let destinations: Vec<&str> = node
            .side_effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::ExternalDispatch {
                    destination_identity,
                    ..
                } => Some(destination_identity.as_str()),
                _ => None,
            })
            .collect();
        if destinations.len() != 1 {
            return Err(TaskError::new(
                ErrorCode::AmbiguousTarget,
                Some("side_effects".to_string()),
                format!(
                    "action node '{action_node_id}' must declare exactly one external_dispatch destination"
                ),
            ));
        }

        let mut seen_objects = BTreeSet::new();
        let mut pinned_input_versions = Vec::new();
        for inp in &contract.pinned_inputs {
            if seen_objects.insert(inp.object_id.as_str()) {
                pinned_input_versions.push(PinnedInputVersion {
                    object_id: inp.object_id.clone(),
                    content_digest: inp.content_digest.clone(),
                });
            }
        }

        Ok(Self {
            canonical_plan_digest: contract.plan.canonical_digest(),
            payload_digest: payload_digest.to_string(),
            destination_identity: destinations[0].to_string(),
            pinned_input_versions,
            current_epoch_ms,
            policy_version: policy_version.to_string(),
        })
    }
}

// --- Envelope & primitive helpers ---

fn join_path(prefix: Option<&str>, field: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}.{field}"),
        _ => field.to_string(),
    }
}

fn validate_envelope_version(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<(), TaskError> {
    let path = join_path(prefix, "schema_version");
    let version = require_str(map, "schema_version", &path)?;
    if version != SCHEMA_VERSION {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path),
            format!("unsupported schema_version '{version}'; expected '{SCHEMA_VERSION}'"),
        ));
    }
    Ok(())
}

fn check_must_understand(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<(), TaskError> {
    let Some(val) = map.get("must_understand") else {
        return Ok(());
    };
    let path = join_path(prefix, "must_understand");
    let items = val.as_array().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.clone()),
            "must_understand must be an array of strings",
        )
    })?;
    if let Some(item) = items.first() {
        let ext = item.as_str().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{path}[0]")),
                "must_understand entries must be strings",
            )
        })?;
        return Err(TaskError::new(
            ErrorCode::UnknownRequiredField,
            Some(format!("{path}[0]")),
            format!("unrecognized must_understand extension '{ext}'"),
        ));
    }
    Ok(())
}

fn reject_unknown_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    prefix: Option<&str>,
) -> Result<(), TaskError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(TaskError::new(
                ErrorCode::UnknownRequiredField,
                Some(join_path(prefix, key)),
                format!("unknown field '{key}' is forbidden in strict schema"),
            ));
        }
    }
    Ok(())
}

fn require_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a JsonValue, TaskError> {
    map.get(key).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("missing required field '{key}'"),
        )
    })
}

fn require_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a str, TaskError> {
    require_field(map, key, path)?.as_str().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be a string"),
        )
    })
}

fn require_non_empty_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a str, TaskError> {
    let s = require_str(map, key, path)?;
    validate_non_empty_str(s, path)?;
    Ok(s)
}

/// Explicit whitespace set shared verbatim between Rust and Python (Unicode `White_Space`
/// plus ASCII separators `U+001C..=U+001F`).
fn is_whitespace_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0009..=0x000D
            | 0x001C..=0x0020
            | 0x0085
            | 0x00A0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
    )
}

fn is_control_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20 || (0x7F..=0x9F).contains(&cp)
}

fn is_blank_str(value: &str) -> bool {
    value.is_empty() || value.chars().all(is_whitespace_char)
}

fn validate_non_empty_str(value: &str, path: &str) -> Result<(), TaskError> {
    if is_blank_str(value) {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            "string value must not be empty",
        ));
    }
    Ok(())
}

fn require_opt_str(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<String>, TaskError> {
    match require_field(map, key, path)? {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => {
            validate_non_empty_str(s, path)?;
            Ok(Some(s.clone()))
        }
        _ => Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be a string or null"),
        )),
    }
}

fn require_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<bool, TaskError> {
    require_field(map, key, path)?.as_bool().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be a boolean"),
        )
    })
}

fn require_u64(map: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<u64, TaskError> {
    let n = require_field(map, key, path)?.as_i64().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be an integer"),
        )
    })?;
    if n < 0 {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be non-negative"),
        ));
    }
    Ok(n as u64)
}

fn require_opt_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, TaskError> {
    match require_field(map, key, path)? {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) if *n >= 0 => Ok(Some(*n as u64)),
        JsonValue::Int(_) => Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be non-negative"),
        )),
        _ => Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be an integer or null"),
        )),
    }
}

fn require_object<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, TaskError> {
    require_field(map, key, path)?.as_object().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be an object"),
        )
    })
}

fn require_array<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<&'a [JsonValue], TaskError> {
    require_field(map, key, path)?.as_array().ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("field '{key}' must be an array"),
        )
    })
}

fn validate_sha256_hex(value: &str, path: &str) -> Result<(), TaskError> {
    let is_valid = value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !is_valid {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            "expected 64 lowercase hexadecimal SHA-256 characters",
        ));
    }
    Ok(())
}

/// Reject empty targets, whitespace, control characters, wildcards/globs, template placeholders,
/// path traversal, and unresolved aliases.
pub fn validate_concrete_target(value: &str, path: &str) -> Result<(), TaskError> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| is_whitespace_char(c) || is_control_char(c))
    {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            "target must be a non-empty concrete identifier without whitespace or control chars",
        ));
    }
    if value.contains('*') || value.contains('?') || value.contains('[') || value.contains(']') {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!("wildcard or glob target '{value}' is forbidden"),
        ));
    }
    if value.contains("${") || value.contains("{{") || value.contains("}}") {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!("unresolved template target '{value}' is forbidden"),
        ));
    }
    if value.contains("..") {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!("relative path traversal target '{value}' is forbidden"),
        ));
    }
    let lower = value.to_ascii_lowercase();
    const ALIAS_PREFIXES: &[&str] = &[
        "alias:",
        "latest:",
        "recent:",
        "pick:",
        "unpinned:",
        "@",
        "~",
    ];
    if ALIAS_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!("unresolved alias target '{value}' is forbidden"),
        ));
    }
    const BARE_ALIASES: &[&str] = &[
        "latest",
        "current",
        "default",
        "auto",
        "any",
        "all",
        "unresolved",
    ];
    if BARE_ALIASES.contains(&lower.as_str()) {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!("unresolved bare alias target '{value}' is forbidden"),
        ));
    }
    Ok(())
}

/// External dispatch destinations must be concrete URIs (`<scheme>://<authority>...`) so
/// bare names cannot masquerade as an external destination identity.
fn validate_destination_identity(value: &str, path: &str) -> Result<(), TaskError> {
    validate_concrete_target(value, path)?;
    let Some((scheme, rest)) = value.split_once("://") else {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!(
                "destination_identity '{value}' must include an explicit '<scheme>://<authority>'"
            ),
        ));
    };
    let valid_scheme = !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'-' | b'.'))
        && scheme.as_bytes()[0].is_ascii_lowercase();
    let authority = rest.split('/').next().unwrap_or("");
    if !valid_scheme || authority.is_empty() {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path.to_string()),
            format!(
                "destination_identity '{value}' must have a valid scheme and concrete authority"
            ),
        ));
    }
    Ok(())
}

/// Identifiers embedded into `pinned:<binding>` and `node:<node_id>.<output>` references
/// must not contain `.` or `:` so cross-reference parsing is unambiguous.
fn validate_identifier(value: &str, path: &str) -> Result<(), TaskError> {
    validate_concrete_target(value, path)?;
    if value.contains('.') || value.contains(':') {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(path.to_string()),
            format!("identifier '{value}' must not contain '.' or ':'"),
        ));
    }
    Ok(())
}

// --- Object parsers ---

fn parse_standalone_budget(map: &BTreeMap<String, JsonValue>) -> Result<Budget, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "cpu_ms",
            "memory_bytes",
            "storage_bytes",
            "device_units",
            "external_calls",
            "max_delegation_depth",
        ],
        None,
    )?;
    parse_budget_fields(map, None)
}

fn parse_budget_body(map: &BTreeMap<String, JsonValue>, prefix: &str) -> Result<Budget, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "cpu_ms",
            "memory_bytes",
            "storage_bytes",
            "device_units",
            "external_calls",
            "max_delegation_depth",
        ],
        Some(prefix),
    )?;
    parse_budget_fields(map, Some(prefix))
}

fn parse_budget_fields(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<Budget, TaskError> {
    let cpu_path = join_path(prefix, "cpu_ms");
    let mem_path = join_path(prefix, "memory_bytes");
    let sto_path = join_path(prefix, "storage_bytes");
    let dev_path = join_path(prefix, "device_units");
    let ext_path = join_path(prefix, "external_calls");
    let depth_path = join_path(prefix, "max_delegation_depth");

    let cpu_ms = require_u64(map, "cpu_ms", &cpu_path)?;
    let memory_bytes = require_u64(map, "memory_bytes", &mem_path)?;
    let storage_bytes = require_u64(map, "storage_bytes", &sto_path)?;
    let device_units = require_u64(map, "device_units", &dev_path)?;
    let external_calls = require_u64(map, "external_calls", &ext_path)?;
    let max_delegation_depth = require_u64(map, "max_delegation_depth", &depth_path)?;

    if cpu_ms == 0 {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(cpu_path),
            "cpu_ms must be >= 1",
        ));
    }
    if memory_bytes == 0 {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(mem_path),
            "memory_bytes must be >= 1",
        ));
    }
    if cpu_ms > MAX_BUDGET_CPU_MS {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(cpu_path),
            format!("cpu_ms {cpu_ms} exceeds hard cap {MAX_BUDGET_CPU_MS}"),
        ));
    }
    if memory_bytes > MAX_BUDGET_MEMORY_BYTES {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(mem_path),
            format!("memory_bytes {memory_bytes} exceeds hard cap {MAX_BUDGET_MEMORY_BYTES}"),
        ));
    }
    if storage_bytes > MAX_BUDGET_STORAGE_BYTES {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(sto_path),
            format!("storage_bytes {storage_bytes} exceeds hard cap {MAX_BUDGET_STORAGE_BYTES}"),
        ));
    }
    if device_units > MAX_BUDGET_DEVICE_UNITS {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(dev_path),
            format!("device_units {device_units} exceeds hard cap {MAX_BUDGET_DEVICE_UNITS}"),
        ));
    }
    if external_calls > MAX_BUDGET_EXTERNAL_CALLS {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(ext_path),
            format!("external_calls {external_calls} exceeds hard cap {MAX_BUDGET_EXTERNAL_CALLS}"),
        ));
    }
    if max_delegation_depth > MAX_DELEGATION_DEPTH {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(depth_path),
            format!(
                "max_delegation_depth {max_delegation_depth} exceeds hard cap {MAX_DELEGATION_DEPTH}"
            ),
        ));
    }

    Ok(Budget {
        cpu_ms,
        memory_bytes,
        storage_bytes,
        device_units,
        external_calls,
        max_delegation_depth,
    })
}

fn check_budget_within(child: &Budget, parent: &Budget, path: &str) -> Result<(), TaskError> {
    if child.cpu_ms > parent.cpu_ms {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.cpu_ms")),
            "child cpu_ms exceeds task budget",
        ));
    }
    if child.memory_bytes > parent.memory_bytes {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.memory_bytes")),
            "child memory_bytes exceeds task budget",
        ));
    }
    if child.storage_bytes > parent.storage_bytes {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.storage_bytes")),
            "child storage_bytes exceeds task budget",
        ));
    }
    if child.device_units > parent.device_units {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.device_units")),
            "child device_units exceeds task budget",
        ));
    }
    if child.external_calls > parent.external_calls {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.external_calls")),
            "child external_calls exceeds task budget",
        ));
    }
    if child.max_delegation_depth > parent.max_delegation_depth {
        return Err(TaskError::new(
            ErrorCode::BudgetExceeded,
            Some(format!("{path}.max_delegation_depth")),
            "child max_delegation_depth exceeds task budget",
        ));
    }
    Ok(())
}

fn parse_standalone_cancellation(
    map: &BTreeMap<String, JsonValue>,
) -> Result<CancellationPolicy, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "triggers",
            "grace_window_ms",
            "drain_mode",
            "compensation_task_ref",
        ],
        None,
    )?;
    parse_cancellation_fields(map, None)
}

fn parse_cancellation_body(
    map: &BTreeMap<String, JsonValue>,
    prefix: &str,
) -> Result<CancellationPolicy, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "triggers",
            "grace_window_ms",
            "drain_mode",
            "compensation_task_ref",
        ],
        Some(prefix),
    )?;
    parse_cancellation_fields(map, Some(prefix))
}

fn parse_cancellation_fields(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<CancellationPolicy, TaskError> {
    let trig_path = join_path(prefix, "triggers");
    let raw_triggers = require_array(map, "triggers", &trig_path)?;
    if raw_triggers.is_empty() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(trig_path),
            "triggers must not be empty",
        ));
    }
    let mut triggers = Vec::with_capacity(raw_triggers.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in raw_triggers.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{trig_path}[{idx}]")),
                "trigger must be a string",
            )
        })?;
        let trigger = CancelTrigger::parse(s).ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{trig_path}[{idx}]")),
                format!("unknown cancellation trigger '{s}'"),
            )
        })?;
        if !seen.insert(trigger) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{trig_path}[{idx}]")),
                format!("duplicate cancellation trigger '{s}'"),
            ));
        }
        triggers.push(trigger);
    }

    let grace_path = join_path(prefix, "grace_window_ms");
    let grace_window_ms = require_u64(map, "grace_window_ms", &grace_path)?;
    if grace_window_ms > MAX_GRACE_WINDOW_MS {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(grace_path),
            format!("grace_window_ms {grace_window_ms} exceeds cap {MAX_GRACE_WINDOW_MS}"),
        ));
    }

    let drain_path = join_path(prefix, "drain_mode");
    let drain_str = require_str(map, "drain_mode", &drain_path)?;
    let drain_mode = DrainMode::parse(drain_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(drain_path),
            format!("unknown drain_mode '{drain_str}'"),
        )
    })?;

    let comp_path = join_path(prefix, "compensation_task_ref");
    let compensation_task_ref = match require_field(map, "compensation_task_ref", &comp_path)? {
        JsonValue::Null => None,
        JsonValue::Str(s) => {
            validate_concrete_target(s, &comp_path)?;
            Some(s.clone())
        }
        _ => {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(comp_path),
                "compensation_task_ref must be a string or null",
            ))
        }
    };

    Ok(CancellationPolicy {
        triggers,
        grace_window_ms,
        drain_mode,
        compensation_task_ref,
    })
}

fn parse_standalone_action_node(
    map: &BTreeMap<String, JsonValue>,
) -> Result<ActionNode, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "node_id",
            "operation",
            "inputs",
            "outputs",
            "side_effects",
            "deadline_ms",
            "max_spend",
            "cancellation_rule",
            "depends_on",
        ],
        None,
    )?;
    parse_action_node_fields(map, None)
}

fn parse_action_node_body(
    map: &BTreeMap<String, JsonValue>,
    prefix: &str,
) -> Result<ActionNode, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "node_id",
            "operation",
            "inputs",
            "outputs",
            "side_effects",
            "deadline_ms",
            "max_spend",
            "cancellation_rule",
            "depends_on",
        ],
        Some(prefix),
    )?;
    parse_action_node_fields(map, Some(prefix))
}

fn parse_action_node_fields(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<ActionNode, TaskError> {
    let node_id_path = join_path(prefix, "node_id");
    let node_id = require_str(map, "node_id", &node_id_path)?;
    validate_identifier(node_id, &node_id_path)?;

    let op_path = join_path(prefix, "operation");
    let operation = require_non_empty_str(map, "operation", &op_path)?;

    let inputs_path = join_path(prefix, "inputs");
    let raw_inputs = require_array(map, "inputs", &inputs_path)?;
    let mut inputs = Vec::with_capacity(raw_inputs.len());
    let mut input_names = BTreeSet::new();
    for (idx, item) in raw_inputs.iter().enumerate() {
        let item_path = format!("{inputs_path}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "input binding must be an object",
            )
        })?;
        reject_unknown_fields(obj, &["name", "value_type", "source"], Some(&item_path))?;
        let name = require_non_empty_str(obj, "name", &format!("{item_path}.name"))?;
        if !input_names.insert(name) {
            return Err(TaskError::new(
                ErrorCode::AmbiguousTarget,
                Some(format!("{item_path}.name")),
                format!("duplicate input binding name '{name}'"),
            ));
        }
        let value_type =
            require_non_empty_str(obj, "value_type", &format!("{item_path}.value_type"))?;
        let source_path = format!("{item_path}.source");
        let source = require_str(obj, "source", &source_path)?;
        validate_input_source_syntax(source, &source_path)?;
        inputs.push(TypedInput {
            name: name.to_string(),
            value_type: value_type.to_string(),
            source: source.to_string(),
        });
    }

    let outputs_path = join_path(prefix, "outputs");
    let raw_outputs = require_array(map, "outputs", &outputs_path)?;
    if raw_outputs.is_empty() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(outputs_path),
            "outputs must not be empty",
        ));
    }
    let mut outputs = Vec::with_capacity(raw_outputs.len());
    let mut output_names = BTreeSet::new();
    for (idx, item) in raw_outputs.iter().enumerate() {
        let item_path = format!("{outputs_path}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "output must be an object",
            )
        })?;
        reject_unknown_fields(
            obj,
            &["name", "value_type", "sensitivity"],
            Some(&item_path),
        )?;
        let name_path = format!("{item_path}.name");
        let name = require_str(obj, "name", &name_path)?;
        validate_identifier(name, &name_path)?;
        if !output_names.insert(name) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{item_path}.name")),
                format!("duplicate output name '{name}'"),
            ));
        }
        let value_type =
            require_non_empty_str(obj, "value_type", &format!("{item_path}.value_type"))?;
        let sens_path = format!("{item_path}.sensitivity");
        let sens_str = require_str(obj, "sensitivity", &sens_path)?;
        let sensitivity = Sensitivity::parse(sens_str).ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(sens_path),
                format!("unknown sensitivity '{sens_str}'"),
            )
        })?;
        outputs.push(TypedOutput {
            name: name.to_string(),
            value_type: value_type.to_string(),
            sensitivity,
        });
    }

    let effects_path = join_path(prefix, "side_effects");
    let raw_effects = require_array(map, "side_effects", &effects_path)?;
    if raw_effects.is_empty() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(effects_path),
            "side_effects must not be empty",
        ));
    }
    let mut side_effects = Vec::with_capacity(raw_effects.len());
    let mut has_pure = false;
    for (idx, item) in raw_effects.iter().enumerate() {
        let item_path = format!("{effects_path}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "side_effect must be an object",
            )
        })?;
        let effect = parse_effect(obj, &item_path)?;
        if matches!(effect, Effect::Pure) {
            has_pure = true;
        }
        side_effects.push(effect);
    }
    if has_pure && side_effects.len() > 1 {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(effects_path),
            "'pure' side_effect cannot be combined with other side effects",
        ));
    }

    let deadline_path = join_path(prefix, "deadline_ms");
    let deadline_ms = require_u64(map, "deadline_ms", &deadline_path)?;
    if deadline_ms == 0 || deadline_ms > MAX_DEADLINE_MS {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(deadline_path),
            format!("deadline_ms must be in 1..={MAX_DEADLINE_MS}"),
        ));
    }

    let spend_path = join_path(prefix, "max_spend");
    let max_spend = parse_budget_body(require_object(map, "max_spend", &spend_path)?, &spend_path)?;

    let cancel_path = join_path(prefix, "cancellation_rule");
    let cancellation_rule = parse_cancellation_body(
        require_object(map, "cancellation_rule", &cancel_path)?,
        &cancel_path,
    )?;

    let deps_path = join_path(prefix, "depends_on");
    let raw_deps = require_array(map, "depends_on", &deps_path)?;
    let mut depends_on = Vec::with_capacity(raw_deps.len());
    let mut seen_deps = BTreeSet::new();
    for (idx, item) in raw_deps.iter().enumerate() {
        let dep = item.as_str().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{deps_path}[{idx}]")),
                "depends_on entries must be strings",
            )
        })?;
        validate_concrete_target(dep, &format!("{deps_path}[{idx}]"))?;
        if dep == node_id {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(format!("{deps_path}[{idx}]")),
                format!("node '{node_id}' cannot depend on itself"),
            ));
        }
        if !seen_deps.insert(dep) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{deps_path}[{idx}]")),
                format!("duplicate dependency '{dep}'"),
            ));
        }
        depends_on.push(dep.to_string());
    }

    Ok(ActionNode {
        node_id: node_id.to_string(),
        operation: operation.to_string(),
        inputs,
        outputs,
        side_effects,
        deadline_ms,
        max_spend,
        cancellation_rule,
        depends_on,
    })
}

fn validate_input_source_syntax(source: &str, path: &str) -> Result<(), TaskError> {
    validate_concrete_target(source, path)?;
    if let Some(binding) = source.strip_prefix("pinned:") {
        validate_concrete_target(binding, path)?;
        return Ok(());
    }
    if let Some(node_ref) = source.strip_prefix("node:") {
        let mut parts = node_ref.split('.');
        let node_part = parts.next().unwrap_or("");
        let out_part = parts.next().unwrap_or("");
        if parts.next().is_some() || node_part.is_empty() || out_part.is_empty() {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(path.to_string()),
                "node input source must have format 'node:<node_id>.<output_name>'",
            ));
        }
        validate_concrete_target(node_part, path)?;
        validate_concrete_target(out_part, path)?;
        return Ok(());
    }
    if let Some(digest) = source.strip_prefix("literal_digest:") {
        validate_sha256_hex(digest, path)?;
        return Ok(());
    }
    Err(TaskError::new(
        ErrorCode::InvalidSchema,
        Some(path.to_string()),
        format!("input source '{source}' must start with 'pinned:', 'node:', or 'literal_digest:'"),
    ))
}

fn parse_effect(map: &BTreeMap<String, JsonValue>, path: &str) -> Result<Effect, TaskError> {
    let kind_path = format!("{path}.kind");
    let kind = require_str(map, "kind", &kind_path)?;
    match kind {
        "pure" => {
            reject_unknown_fields(map, &["kind"], Some(path))?;
            Ok(Effect::Pure)
        }
        "local_branch_write" => {
            reject_unknown_fields(map, &["kind", "branch_id", "target_object_id"], Some(path))?;
            let branch_path = format!("{path}.branch_id");
            let branch_id = require_str(map, "branch_id", &branch_path)?;
            validate_concrete_target(branch_id, &branch_path)?;
            let target_path = format!("{path}.target_object_id");
            let target_object_id = require_str(map, "target_object_id", &target_path)?;
            validate_concrete_target(target_object_id, &target_path)?;
            Ok(Effect::LocalBranchWrite {
                branch_id: branch_id.to_string(),
                target_object_id: target_object_id.to_string(),
            })
        }
        "external_dispatch" => {
            reject_unknown_fields(
                map,
                &[
                    "kind",
                    "destination_identity",
                    "deduplication_mode",
                    "requires_approval",
                ],
                Some(path),
            )?;
            let dest_path = format!("{path}.destination_identity");
            let destination_identity = require_str(map, "destination_identity", &dest_path)?;
            validate_destination_identity(destination_identity, &dest_path)?;

            let dedup_path = format!("{path}.deduplication_mode");
            let dedup_str = require_str(map, "deduplication_mode", &dedup_path)?;
            let deduplication_mode = DeduplicationMode::parse(dedup_str).ok_or_else(|| {
                TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(dedup_path),
                    format!("unknown deduplication_mode '{dedup_str}'"),
                )
            })?;

            let req_path = format!("{path}.requires_approval");
            let requires_approval = require_bool(map, "requires_approval", &req_path)?;
            if !requires_approval {
                return Err(TaskError::new(
                    ErrorCode::InsufficientAuthority,
                    Some(req_path),
                    "external_dispatch must declare requires_approval=true",
                ));
            }
            Ok(Effect::ExternalDispatch {
                destination_identity: destination_identity.to_string(),
                deduplication_mode,
                requires_approval,
            })
        }
        _ => Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(kind_path),
            format!("unknown side_effect kind '{kind}'"),
        )),
    }
}

fn parse_task_contract(map: &BTreeMap<String, JsonValue>) -> Result<TaskContract, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "task_id",
            "principal",
            "session_id",
            "purpose",
            "pinned_inputs",
            "plan",
            "budget",
            "cancellation",
            "created_epoch_ms",
        ],
        None,
    )?;

    let raw_inputs = require_array(map, "pinned_inputs", "pinned_inputs")?;
    let mut pinned_inputs = Vec::with_capacity(raw_inputs.len());
    let mut seen_bindings = BTreeSet::new();
    let mut seen_object_digests: BTreeMap<String, String> = BTreeMap::new();
    for (idx, item) in raw_inputs.iter().enumerate() {
        let item_path = format!("pinned_inputs[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "pinned_input must be an object",
            )
        })?;
        reject_unknown_fields(
            obj,
            &[
                "binding_name",
                "object_id",
                "content_digest",
                "allowed_readers",
                "sensitivity",
                "origin",
                "resolution",
            ],
            Some(&item_path),
        )?;

        let binding_path = format!("{item_path}.binding_name");
        let binding_name = require_str(obj, "binding_name", &binding_path)?;
        validate_identifier(binding_name, &binding_path)?;
        if !seen_bindings.insert(binding_name.to_string()) {
            return Err(TaskError::new(
                ErrorCode::AmbiguousTarget,
                Some(binding_path),
                format!("duplicate conflicting pinned_input binding_name '{binding_name}'"),
            ));
        }

        let obj_path = format!("{item_path}.object_id");
        let object_id = require_str(obj, "object_id", &obj_path)?;
        validate_concrete_target(object_id, &obj_path)?;

        let digest_path = format!("{item_path}.content_digest");
        let content_digest = require_str(obj, "content_digest", &digest_path)?;
        validate_concrete_target(content_digest, &digest_path)?;
        validate_sha256_hex(content_digest, &digest_path)?;

        if let Some(prev_digest) = seen_object_digests.get(object_id) {
            if prev_digest != content_digest {
                return Err(TaskError::new(
                    ErrorCode::AmbiguousTarget,
                    Some(obj_path),
                    format!(
                        "conflicting content_digest bindings for object_id '{object_id}' without picker resolution"
                    ),
                ));
            }
        } else {
            let _ = seen_object_digests.insert(object_id.to_string(), content_digest.to_string());
        }

        let readers_path = format!("{item_path}.allowed_readers");
        let raw_readers = require_array(obj, "allowed_readers", &readers_path)?;
        if raw_readers.is_empty() {
            return Err(TaskError::new(
                ErrorCode::AmbiguousTarget,
                Some(readers_path),
                "allowed_readers must not be empty",
            ));
        }
        let mut allowed_readers = Vec::with_capacity(raw_readers.len());
        let mut seen_readers = BTreeSet::new();
        for (ridx, rval) in raw_readers.iter().enumerate() {
            let rpath = format!("{readers_path}[{ridx}]");
            let reader = rval.as_str().ok_or_else(|| {
                TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(rpath.clone()),
                    "allowed_readers entries must be strings",
                )
            })?;
            validate_concrete_target(reader, &rpath)?;
            if !seen_readers.insert(reader) {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(rpath),
                    format!("duplicate reader '{reader}'"),
                ));
            }
            allowed_readers.push(reader.to_string());
        }

        let sens_path = format!("{item_path}.sensitivity");
        let sens_str = require_str(obj, "sensitivity", &sens_path)?;
        let sensitivity = Sensitivity::parse(sens_str).ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(sens_path),
                format!("unknown sensitivity '{sens_str}'"),
            )
        })?;

        let origin = require_non_empty_str(obj, "origin", &format!("{item_path}.origin"))?;

        let res_path = format!("{item_path}.resolution");
        let res_str = require_str(obj, "resolution", &res_path)?;
        let resolution = match res_str {
            "explicit" => InputResolution::Explicit,
            "picker_resolved" => InputResolution::PickerResolved,
            "unresolved" => {
                return Err(TaskError::new(
                    ErrorCode::AmbiguousTarget,
                    Some(res_path),
                    "pinned input resolution is unresolved; picker resolution required",
                ))
            }
            _ => {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(res_path),
                    format!("unknown resolution '{res_str}'"),
                ))
            }
        };

        pinned_inputs.push(PinnedInput {
            binding_name: binding_name.to_string(),
            object_id: object_id.to_string(),
            content_digest: content_digest.to_string(),
            allowed_readers,
            sensitivity,
            origin: origin.to_string(),
            resolution,
        });
    }

    let plan_map = require_object(map, "plan", "plan")?;
    let plan = parse_task_plan(plan_map, &seen_bindings)?;

    let budget = parse_budget_body(require_object(map, "budget", "budget")?, "budget")?;

    // Enforce budget containment for every outer node and every supervised loop.
    for (idx, node) in plan.nodes.iter().enumerate() {
        check_budget_within(
            &node.max_spend,
            &budget,
            &format!("plan.nodes[{idx}].max_spend"),
        )?;
    }
    for (lidx, lp) in plan.supervised_loops.iter().enumerate() {
        let lp_path = format!("plan.supervised_loops[{lidx}]");
        for (bidx, bnode) in lp.body_nodes.iter().enumerate() {
            check_budget_within(
                &bnode.max_spend,
                &lp.per_iteration_budget,
                &format!("{lp_path}.body_nodes[{bidx}].max_spend"),
            )?;
        }
        let total = Budget {
            cpu_ms: lp
                .per_iteration_budget
                .cpu_ms
                .saturating_mul(lp.max_iterations),
            memory_bytes: lp.per_iteration_budget.memory_bytes,
            storage_bytes: lp
                .per_iteration_budget
                .storage_bytes
                .saturating_mul(lp.max_iterations),
            device_units: lp
                .per_iteration_budget
                .device_units
                .saturating_mul(lp.max_iterations),
            external_calls: lp
                .per_iteration_budget
                .external_calls
                .saturating_mul(lp.max_iterations),
            max_delegation_depth: lp.per_iteration_budget.max_delegation_depth,
        };
        check_budget_within(&total, &budget, &format!("{lp_path}.per_iteration_budget"))?;
    }

    let cancellation = parse_cancellation_body(
        require_object(map, "cancellation", "cancellation")?,
        "cancellation",
    )?;

    let principal = require_str(map, "principal", "principal")?;
    validate_concrete_target(principal, "principal")?;
    let session_id = require_non_empty_str(map, "session_id", "session_id")?;
    let purpose = require_non_empty_str(map, "purpose", "purpose")?;
    let created_epoch_ms = require_u64(map, "created_epoch_ms", "created_epoch_ms")?;

    let task_id = require_str(map, "task_id", "task_id")?;
    validate_sha256_hex(task_id, "task_id")?;

    let contract = TaskContract {
        task_id: task_id.to_string(),
        principal: principal.to_string(),
        session_id: session_id.to_string(),
        purpose: purpose.to_string(),
        pinned_inputs,
        plan,
        budget,
        cancellation,
        created_epoch_ms,
    };

    let expected_task_id = contract.derive_task_id();
    if contract.task_id != expected_task_id {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("task_id".to_string()),
            format!(
                "task_id '{}' does not match derived canonical digest '{}'",
                contract.task_id, expected_task_id
            ),
        ));
    }

    Ok(contract)
}

fn parse_task_plan(
    map: &BTreeMap<String, JsonValue>,
    pinned_bindings: &BTreeSet<String>,
) -> Result<TaskPlan, TaskError> {
    reject_unknown_fields(map, &["nodes", "supervised_loops"], Some("plan"))?;

    let raw_nodes = require_array(map, "nodes", "plan.nodes")?;
    if raw_nodes.is_empty() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("plan.nodes".to_string()),
            "plan.nodes must not be empty",
        ));
    }
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    let mut all_ids = BTreeSet::new();
    let mut outer_ids = BTreeSet::new();

    for (idx, item) in raw_nodes.iter().enumerate() {
        let path = format!("plan.nodes[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(path.clone()),
                "action node must be an object",
            )
        })?;
        let node = parse_action_node_body(obj, &path)?;
        if !all_ids.insert(node.node_id.clone()) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{path}.node_id")),
                format!("duplicate node_id '{}'", node.node_id),
            ));
        }
        let _ = outer_ids.insert(node.node_id.clone());
        nodes.push(node);
    }

    let raw_loops = require_array(map, "supervised_loops", "plan.supervised_loops")?;
    let mut supervised_loops = Vec::with_capacity(raw_loops.len());
    for (idx, item) in raw_loops.iter().enumerate() {
        let path = format!("plan.supervised_loops[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(path.clone()),
                "supervised loop must be an object",
            )
        })?;
        let lp = parse_supervised_loop(obj, &path, &mut all_ids)?;
        let _ = outer_ids.insert(lp.loop_id.clone());
        supervised_loops.push(lp);
    }

    // Build outer dependency edges and verify acyclicity via Kahn's algorithm.
    let mut outer_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        for dep in &node.depends_on {
            if !outer_ids.contains(dep) {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(format!("plan.nodes[{idx}].depends_on")),
                    format!("unknown dependency '{dep}'"),
                ));
            }
        }
        let _ = outer_deps.insert(node.node_id.clone(), node.depends_on.clone());
    }
    for (idx, lp) in supervised_loops.iter().enumerate() {
        for dep in &lp.depends_on {
            if !outer_ids.contains(dep) {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(format!("plan.supervised_loops[{idx}].depends_on")),
                    format!("unknown dependency '{dep}'"),
                ));
            }
        }
        let _ = outer_deps.insert(lp.loop_id.clone(), lp.depends_on.clone());
    }

    verify_acyclic(&outer_deps, "plan")?;

    // Collect outputs produced by each outer node/loop and verify input references.
    let mut outer_outputs: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for node in &nodes {
        let outs = node
            .outputs
            .iter()
            .map(|o| (node.node_id.clone(), o.name.clone()))
            .collect();
        let _ = outer_outputs.insert(node.node_id.clone(), outs);
    }
    for lp in &supervised_loops {
        let outs = lp
            .body_nodes
            .iter()
            .flat_map(|bnode| {
                bnode
                    .outputs
                    .iter()
                    .map(|o| (bnode.node_id.clone(), o.name.clone()))
            })
            .collect();
        let _ = outer_outputs.insert(lp.loop_id.clone(), outs);
    }

    let outer_ancestors = compute_ancestors(&outer_deps);
    for (idx, node) in nodes.iter().enumerate() {
        let available_outputs =
            collect_ancestor_outputs(outer_ancestors.get(&node.node_id), &outer_outputs);
        validate_node_inputs_in_plan(
            node,
            pinned_bindings,
            &available_outputs,
            &format!("plan.nodes[{idx}]"),
        )?;
    }

    for (lidx, lp) in supervised_loops.iter().enumerate() {
        let outer_avail =
            collect_ancestor_outputs(outer_ancestors.get(&lp.loop_id), &outer_outputs);
        let body_deps: BTreeMap<String, Vec<String>> = lp
            .body_nodes
            .iter()
            .map(|bnode| (bnode.node_id.clone(), bnode.depends_on.clone()))
            .collect();
        let body_outputs: BTreeMap<String, BTreeSet<(String, String)>> = lp
            .body_nodes
            .iter()
            .map(|bnode| {
                let outs = bnode
                    .outputs
                    .iter()
                    .map(|o| (bnode.node_id.clone(), o.name.clone()))
                    .collect();
                (bnode.node_id.clone(), outs)
            })
            .collect();
        let body_ancestors = compute_ancestors(&body_deps);
        for (bidx, bnode) in lp.body_nodes.iter().enumerate() {
            let mut avail = outer_avail.clone();
            avail.extend(collect_ancestor_outputs(
                body_ancestors.get(&bnode.node_id),
                &body_outputs,
            ));
            validate_node_inputs_in_plan(
                bnode,
                pinned_bindings,
                &avail,
                &format!("plan.supervised_loops[{lidx}].body_nodes[{bidx}]"),
            )?;
        }
    }

    Ok(TaskPlan {
        nodes,
        supervised_loops,
    })
}

fn parse_supervised_loop(
    map: &BTreeMap<String, JsonValue>,
    path: &str,
    all_ids: &mut BTreeSet<String>,
) -> Result<SupervisedLoop, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "loop_id",
            "body_nodes",
            "depends_on",
            "max_iterations",
            "stop_condition",
            "per_iteration_budget",
        ],
        Some(path),
    )?;

    let loop_id_path = format!("{path}.loop_id");
    let loop_id = require_str(map, "loop_id", &loop_id_path)?;
    validate_identifier(loop_id, &loop_id_path)?;
    if !all_ids.insert(loop_id.to_string()) {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(loop_id_path),
            format!("duplicate loop_id '{loop_id}'"),
        ));
    }

    let max_iter_path = format!("{path}.max_iterations");
    let max_iterations = match map.get("max_iterations") {
        None | Some(JsonValue::Null) => {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(max_iter_path),
                "supervised_loop requires finite max_iterations",
            ))
        }
        Some(JsonValue::Int(n)) if *n >= 1 && (*n as u64) <= MAX_LOOP_ITERATIONS => *n as u64,
        Some(JsonValue::Int(n)) => {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(max_iter_path),
                format!("supervised_loop max_iterations {n} must be in 1..={MAX_LOOP_ITERATIONS}"),
            ))
        }
        Some(_) => {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(max_iter_path),
                "max_iterations must be an integer",
            ))
        }
    };

    let stop_path = format!("{path}.stop_condition");
    let stop_obj = match map.get("stop_condition") {
        None | Some(JsonValue::Null) => {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(stop_path),
                "supervised_loop requires a non-empty typed stop_condition",
            ))
        }
        Some(v) => v.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(stop_path.clone()),
                "stop_condition must be an object",
            )
        })?,
    };
    reject_unknown_fields(
        stop_obj,
        &["kind", "expression", "target_output"],
        Some(&stop_path),
    )?;
    let stop_kind_path = format!("{stop_path}.kind");
    let stop_kind_str = require_str(stop_obj, "kind", &stop_kind_path)?;
    let stop_kind = StopConditionKind::parse(stop_kind_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some(stop_kind_path),
            format!("unknown stop_condition kind '{stop_kind_str}'"),
        )
    })?;
    let expr_path = format!("{stop_path}.expression");
    let expression = require_str(stop_obj, "expression", &expr_path)?;
    if is_blank_str(expression) {
        return Err(TaskError::new(
            ErrorCode::UnboundedCycle,
            Some(expr_path),
            "stop_condition.expression must not be empty",
        ));
    }
    let target_out_path = format!("{stop_path}.target_output");
    let target_output = require_str(stop_obj, "target_output", &target_out_path)?;
    if is_blank_str(target_output) {
        return Err(TaskError::new(
            ErrorCode::UnboundedCycle,
            Some(target_out_path),
            "stop_condition.target_output must not be empty",
        ));
    }

    let budget_path = format!("{path}.per_iteration_budget");
    let budget_obj = match map.get("per_iteration_budget") {
        None | Some(JsonValue::Null) => {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(budget_path),
                "supervised_loop requires a finite per_iteration_budget",
            ))
        }
        Some(v) => v.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(budget_path.clone()),
                "per_iteration_budget must be an object",
            )
        })?,
    };
    let per_iteration_budget = parse_budget_body(budget_obj, &budget_path)?;

    let body_path = format!("{path}.body_nodes");
    let raw_body = require_array(map, "body_nodes", &body_path)?;
    if raw_body.is_empty() {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(body_path),
            "supervised_loop.body_nodes must not be empty",
        ));
    }
    let mut body_nodes = Vec::with_capacity(raw_body.len());
    let mut body_ids = BTreeSet::new();
    let mut declared_body_outputs = BTreeSet::new();
    for (idx, item) in raw_body.iter().enumerate() {
        let item_path = format!("{body_path}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "body node must be an object",
            )
        })?;
        let node = parse_action_node_body(obj, &item_path)?;
        if !all_ids.insert(node.node_id.clone()) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{item_path}.node_id")),
                format!("duplicate node_id '{}'", node.node_id),
            ));
        }
        let _ = body_ids.insert(node.node_id.clone());
        for out in &node.outputs {
            let _ = declared_body_outputs.insert(format!("{}.{}", node.node_id, out.name));
        }
        body_nodes.push(node);
    }

    let mut body_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (idx, bnode) in body_nodes.iter().enumerate() {
        for dep in &bnode.depends_on {
            if !body_ids.contains(dep) {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(format!("{body_path}[{idx}].depends_on")),
                    format!(
                        "body node dependency '{dep}' must reference a node in the same loop body"
                    ),
                ));
            }
        }
        let _ = body_deps.insert(bnode.node_id.clone(), bnode.depends_on.clone());
    }
    verify_acyclic(&body_deps, &body_path)?;

    if !declared_body_outputs.contains(target_output) {
        return Err(TaskError::new(
            ErrorCode::UnboundedCycle,
            Some(target_out_path),
            format!(
                "stop_condition.target_output '{target_output}' does not match any declared body node output"
            ),
        ));
    }

    let deps_path = format!("{path}.depends_on");
    let raw_deps = require_array(map, "depends_on", &deps_path)?;
    let mut depends_on = Vec::with_capacity(raw_deps.len());
    let mut seen_deps = BTreeSet::new();
    for (idx, item) in raw_deps.iter().enumerate() {
        let dep = item.as_str().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{deps_path}[{idx}]")),
                "depends_on entries must be strings",
            )
        })?;
        validate_concrete_target(dep, &format!("{deps_path}[{idx}]"))?;
        if dep == loop_id {
            return Err(TaskError::new(
                ErrorCode::UnboundedCycle,
                Some(format!("{deps_path}[{idx}]")),
                format!("supervised_loop '{loop_id}' cannot depend on itself"),
            ));
        }
        if !seen_deps.insert(dep) {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some(format!("{deps_path}[{idx}]")),
                format!("duplicate dependency '{dep}'"),
            ));
        }
        depends_on.push(dep.to_string());
    }

    Ok(SupervisedLoop {
        loop_id: loop_id.to_string(),
        body_nodes,
        depends_on,
        max_iterations,
        stop_condition: StopCondition {
            kind: stop_kind,
            expression: expression.to_string(),
            target_output: target_output.to_string(),
        },
        per_iteration_budget,
    })
}

/// Kahn's topological sort cycle detector.
fn verify_acyclic(deps: &BTreeMap<String, Vec<String>>, path: &str) -> Result<(), TaskError> {
    let mut in_degree: BTreeMap<&str, usize> = deps
        .iter()
        .map(|(node, node_deps)| (node.as_str(), node_deps.len()))
        .collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = deps
        .keys()
        .map(|node| (node.as_str(), Vec::new()))
        .collect();

    for (node, node_deps) in deps {
        for dep in node_deps {
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(node.as_str());
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();
    let mut visited = 0usize;

    while let Some(curr) = queue.pop_front() {
        visited += 1;
        if let Some(children) = dependents.get(curr) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if visited != deps.len() {
        let cycle_members: Vec<&str> = in_degree
            .into_iter()
            .filter_map(|(node, deg)| (deg > 0).then_some(node))
            .collect();
        return Err(TaskError::new(
            ErrorCode::UnboundedCycle,
            Some(path.to_string()),
            format!(
                "unbounded cycle detected involving: {}",
                cycle_members.join(", ")
            ),
        ));
    }
    Ok(())
}

fn compute_ancestors(deps: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, BTreeSet<String>> {
    deps.keys()
        .map(|node| {
            let mut seen = BTreeSet::new();
            let mut stack: Vec<&str> = deps[node].iter().map(String::as_str).collect();
            while let Some(curr) = stack.pop() {
                if seen.insert(curr.to_string()) {
                    if let Some(next_deps) = deps.get(curr) {
                        stack.extend(next_deps.iter().map(String::as_str));
                    }
                }
            }
            (node.clone(), seen)
        })
        .collect()
}

fn collect_ancestor_outputs(
    ancestors: Option<&BTreeSet<String>>,
    outputs_by_owner: &BTreeMap<String, BTreeSet<(String, String)>>,
) -> BTreeSet<(String, String)> {
    let mut avail = BTreeSet::new();
    if let Some(anc) = ancestors {
        for id in anc {
            if let Some(outs) = outputs_by_owner.get(id) {
                avail.extend(outs.iter().cloned());
            }
        }
    }
    avail
}

fn validate_node_inputs_in_plan(
    node: &ActionNode,
    pinned_bindings: &BTreeSet<String>,
    available_outputs: &BTreeSet<(String, String)>,
    path: &str,
) -> Result<(), TaskError> {
    for (idx, inp) in node.inputs.iter().enumerate() {
        let src_path = format!("{path}.inputs[{idx}].source");
        if let Some(binding) = inp.source.strip_prefix("pinned:") {
            if !pinned_bindings.contains(binding) {
                return Err(TaskError::new(
                    ErrorCode::AmbiguousTarget,
                    Some(src_path),
                    format!("pinned input binding '{binding}' is not declared in pinned_inputs"),
                ));
            }
        } else if let Some(node_ref) = inp.source.strip_prefix("node:") {
            let Some((src_node, src_out)) = node_ref.split_once('.') else {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(src_path),
                    "node input source must have format 'node:<node_id>.<output_name>'",
                ));
            };
            if !available_outputs.contains(&(src_node.to_string(), src_out.to_string())) {
                return Err(TaskError::new(
                    ErrorCode::InvalidSchema,
                    Some(src_path),
                    format!(
                        "input source '{}' is not produced by any upstream dependency",
                        inp.source
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn parse_error_record(map: &BTreeMap<String, JsonValue>) -> Result<ErrorRecord, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "code",
            "message",
            "field_path",
            "task_id",
            "node_id",
            "retryable",
            "recorded_epoch_ms",
        ],
        None,
    )?;

    let code_str = require_str(map, "code", "code")?;
    let code = ErrorCode::parse(code_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some("code".to_string()),
            format!("unknown error code '{code_str}'"),
        )
    })?;
    let message = require_non_empty_str(map, "message", "message")?;
    let field_path = match require_field(map, "field_path", "field_path")? {
        JsonValue::Null => None,
        JsonValue::Str(s) => Some(s.clone()),
        _ => {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some("field_path".to_string()),
                "field_path must be a string or null",
            ))
        }
    };
    let task_id = match require_field(map, "task_id", "task_id")? {
        JsonValue::Null => None,
        JsonValue::Str(s) => {
            validate_sha256_hex(s, "task_id")?;
            Some(s.clone())
        }
        _ => {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some("task_id".to_string()),
                "task_id must be a 64-hex string or null",
            ))
        }
    };
    let node_id = require_opt_str(map, "node_id", "node_id")?;
    let retryable = require_bool(map, "retryable", "retryable")?;
    let recorded_epoch_ms = require_u64(map, "recorded_epoch_ms", "recorded_epoch_ms")?;

    Ok(ErrorRecord {
        code,
        message: message.to_string(),
        field_path,
        task_id,
        node_id,
        retryable,
        recorded_epoch_ms,
    })
}

fn parse_evidence_record(map: &BTreeMap<String, JsonValue>) -> Result<EvidenceRecord, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "event_id",
            "prev_event_digest",
            "task_id",
            "node_id",
            "principal",
            "decision",
            "effect_status",
            "measured_costs",
            "input_digests",
            "output_digests",
            "component_versions",
            "redaction",
            "recorded_epoch_ms",
        ],
        None,
    )?;

    let prev_event_digest = match require_field(map, "prev_event_digest", "prev_event_digest")? {
        JsonValue::Null => None,
        JsonValue::Str(s) => {
            validate_sha256_hex(s, "prev_event_digest")?;
            Some(s.clone())
        }
        _ => {
            return Err(TaskError::new(
                ErrorCode::InvalidSchema,
                Some("prev_event_digest".to_string()),
                "prev_event_digest must be a 64-hex string or null",
            ))
        }
    };

    let task_id = require_str(map, "task_id", "task_id")?;
    validate_sha256_hex(task_id, "task_id")?;
    let node_id = require_opt_str(map, "node_id", "node_id")?;
    let principal = require_str(map, "principal", "principal")?;
    validate_concrete_target(principal, "principal")?;

    let decision_str = require_str(map, "decision", "decision")?;
    let decision = Decision::parse(decision_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some("decision".to_string()),
            format!("unknown decision '{decision_str}'"),
        )
    })?;

    let status_str = require_str(map, "effect_status", "effect_status")?;
    let effect_status = EffectStatus::parse(status_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some("effect_status".to_string()),
            format!("unknown effect_status '{status_str}'"),
        )
    })?;

    let costs_map = require_object(map, "measured_costs", "measured_costs")?;
    reject_unknown_fields(
        costs_map,
        &[
            "cpu_ms",
            "memory_peak_bytes",
            "storage_bytes_written",
            "device_units",
            "external_calls",
            "accounting_quality",
        ],
        Some("measured_costs"),
    )?;
    let quality_str = require_str(
        costs_map,
        "accounting_quality",
        "measured_costs.accounting_quality",
    )?;
    let accounting_quality = AccountingQuality::parse(quality_str).ok_or_else(|| {
        TaskError::new(
            ErrorCode::InvalidSchema,
            Some("measured_costs.accounting_quality".to_string()),
            format!("unknown accounting_quality '{quality_str}'"),
        )
    })?;
    let measured_costs = MeasuredCosts {
        cpu_ms: require_opt_u64(costs_map, "cpu_ms", "measured_costs.cpu_ms")?,
        memory_peak_bytes: require_opt_u64(
            costs_map,
            "memory_peak_bytes",
            "measured_costs.memory_peak_bytes",
        )?,
        storage_bytes_written: require_opt_u64(
            costs_map,
            "storage_bytes_written",
            "measured_costs.storage_bytes_written",
        )?,
        device_units: require_opt_u64(costs_map, "device_units", "measured_costs.device_units")?,
        external_calls: require_u64(costs_map, "external_calls", "measured_costs.external_calls")?,
        accounting_quality,
    };

    let input_digests = parse_digest_list(map, "input_digests")?;
    let output_digests = parse_digest_list(map, "output_digests")?;

    let raw_versions = require_array(map, "component_versions", "component_versions")?;
    let mut component_versions = Vec::with_capacity(raw_versions.len());
    for (idx, item) in raw_versions.iter().enumerate() {
        let item_path = format!("component_versions[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "component_version must be an object",
            )
        })?;
        reject_unknown_fields(obj, &["name", "version", "digest"], Some(&item_path))?;
        let name = require_non_empty_str(obj, "name", &format!("{item_path}.name"))?;
        let version = require_non_empty_str(obj, "version", &format!("{item_path}.version"))?;
        let digest_path = format!("{item_path}.digest");
        let digest = require_str(obj, "digest", &digest_path)?;
        validate_sha256_hex(digest, &digest_path)?;
        component_versions.push(ComponentVersion {
            name: name.to_string(),
            version: version.to_string(),
            digest: digest.to_string(),
        });
    }

    let redaction_map = require_object(map, "redaction", "redaction")?;
    reject_unknown_fields(
        redaction_map,
        &[
            "raw_prompts_excluded",
            "credentials_excluded",
            "document_contents_excluded",
            "policy",
        ],
        Some("redaction"),
    )?;
    let raw_prompts_excluded = require_bool(
        redaction_map,
        "raw_prompts_excluded",
        "redaction.raw_prompts_excluded",
    )?;
    let credentials_excluded = require_bool(
        redaction_map,
        "credentials_excluded",
        "redaction.credentials_excluded",
    )?;
    let document_contents_excluded = require_bool(
        redaction_map,
        "document_contents_excluded",
        "redaction.document_contents_excluded",
    )?;
    let policy = require_str(redaction_map, "policy", "redaction.policy")?;
    if !raw_prompts_excluded
        || !credentials_excluded
        || !document_contents_excluded
        || policy != "default_redacted"
    {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("redaction".to_string()),
            "evidence records must exclude raw prompts, credentials, and document contents under 'default_redacted' policy",
        ));
    }

    let recorded_epoch_ms = require_u64(map, "recorded_epoch_ms", "recorded_epoch_ms")?;
    let event_id = require_str(map, "event_id", "event_id")?;
    validate_sha256_hex(event_id, "event_id")?;

    let record = EvidenceRecord {
        event_id: event_id.to_string(),
        prev_event_digest,
        task_id: task_id.to_string(),
        node_id,
        principal: principal.to_string(),
        decision,
        effect_status,
        measured_costs,
        input_digests,
        output_digests,
        component_versions,
        redaction: RedactionMarker {
            raw_prompts_excluded,
            credentials_excluded,
            document_contents_excluded,
            policy: policy.to_string(),
        },
        recorded_epoch_ms,
    };

    let expected_event_id = record.derive_event_id();
    if record.event_id != expected_event_id {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some("event_id".to_string()),
            format!(
                "event_id '{}' does not match derived canonical digest '{}'",
                record.event_id, expected_event_id
            ),
        ));
    }

    Ok(record)
}

fn parse_digest_list(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, TaskError> {
    let raw = require_array(map, key, key)?;
    let mut out = Vec::with_capacity(raw.len());
    for (idx, item) in raw.iter().enumerate() {
        let path = format!("{key}[{idx}]");
        let s = item.as_str().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(path.clone()),
                "digest entry must be a string",
            )
        })?;
        validate_sha256_hex(s, &path)?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_pinned_input_versions(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<Vec<PinnedInputVersion>, TaskError> {
    let path = join_path(prefix, "pinned_input_versions");
    let raw = require_array(map, "pinned_input_versions", &path)?;
    if raw.is_empty() {
        return Err(TaskError::new(
            ErrorCode::AmbiguousTarget,
            Some(path),
            "pinned_input_versions must not be empty",
        ));
    }
    let mut versions = Vec::with_capacity(raw.len());
    let mut seen_ids = BTreeSet::new();
    for (idx, item) in raw.iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let obj = item.as_object().ok_or_else(|| {
            TaskError::new(
                ErrorCode::InvalidSchema,
                Some(item_path.clone()),
                "pinned_input_version must be an object",
            )
        })?;
        reject_unknown_fields(obj, &["object_id", "content_digest"], Some(&item_path))?;
        let obj_path = format!("{item_path}.object_id");
        let object_id = require_str(obj, "object_id", &obj_path)?;
        validate_concrete_target(object_id, &obj_path)?;
        if !seen_ids.insert(object_id) {
            return Err(TaskError::new(
                ErrorCode::AmbiguousTarget,
                Some(obj_path),
                format!("duplicate object_id '{object_id}' in pinned_input_versions"),
            ));
        }
        let dig_path = format!("{item_path}.content_digest");
        let content_digest = require_str(obj, "content_digest", &dig_path)?;
        validate_concrete_target(content_digest, &dig_path)?;
        validate_sha256_hex(content_digest, &dig_path)?;
        versions.push(PinnedInputVersion {
            object_id: object_id.to_string(),
            content_digest: content_digest.to_string(),
        });
    }
    Ok(versions)
}

fn parse_approval_binding(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<ApprovalBinding, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "schema_version",
            "kind",
            "must_understand",
            "approval_id",
            "approver_principal",
            "canonical_plan_digest",
            "payload_digest",
            "destination_identity",
            "pinned_input_versions",
            "expiry_epoch_ms",
            "policy_version",
        ],
        prefix,
    )?;

    let approver_path = join_path(prefix, "approver_principal");
    let approver_principal = require_str(map, "approver_principal", &approver_path)?;
    validate_concrete_target(approver_principal, &approver_path)?;

    let plan_path = join_path(prefix, "canonical_plan_digest");
    let canonical_plan_digest = require_str(map, "canonical_plan_digest", &plan_path)?;
    validate_sha256_hex(canonical_plan_digest, &plan_path)?;

    let payload_path = join_path(prefix, "payload_digest");
    let payload_digest = require_str(map, "payload_digest", &payload_path)?;
    validate_sha256_hex(payload_digest, &payload_path)?;

    let dest_path = join_path(prefix, "destination_identity");
    let destination_identity = require_str(map, "destination_identity", &dest_path)?;
    validate_destination_identity(destination_identity, &dest_path)?;

    let pinned_input_versions = parse_pinned_input_versions(map, prefix)?;

    let exp_path = join_path(prefix, "expiry_epoch_ms");
    let expiry_epoch_ms = require_u64(map, "expiry_epoch_ms", &exp_path)?;
    if expiry_epoch_ms == 0 {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(exp_path),
            "expiry_epoch_ms must be >= 1",
        ));
    }

    let policy_path = join_path(prefix, "policy_version");
    let policy_version = require_non_empty_str(map, "policy_version", &policy_path)?;

    let id_path = join_path(prefix, "approval_id");
    let approval_id = require_str(map, "approval_id", &id_path)?;
    validate_sha256_hex(approval_id, &id_path)?;

    let binding = ApprovalBinding {
        approval_id: approval_id.to_string(),
        approver_principal: approver_principal.to_string(),
        canonical_plan_digest: canonical_plan_digest.to_string(),
        payload_digest: payload_digest.to_string(),
        destination_identity: destination_identity.to_string(),
        pinned_input_versions,
        expiry_epoch_ms,
        policy_version: policy_version.to_string(),
    };

    let expected_id = binding.derive_approval_id();
    if binding.approval_id != expected_id {
        return Err(TaskError::new(
            ErrorCode::InvalidSchema,
            Some(id_path),
            format!(
                "approval_id '{}' does not match derived canonical digest '{}'",
                binding.approval_id, expected_id
            ),
        ));
    }

    Ok(binding)
}

fn parse_approval_context_map(
    map: &BTreeMap<String, JsonValue>,
    prefix: Option<&str>,
) -> Result<ApprovalDispatchContext, TaskError> {
    reject_unknown_fields(
        map,
        &[
            "canonical_plan_digest",
            "payload_digest",
            "destination_identity",
            "pinned_input_versions",
            "current_epoch_ms",
            "policy_version",
        ],
        prefix,
    )?;

    let plan_path = join_path(prefix, "canonical_plan_digest");
    let canonical_plan_digest = require_str(map, "canonical_plan_digest", &plan_path)?;
    validate_sha256_hex(canonical_plan_digest, &plan_path)?;

    let payload_path = join_path(prefix, "payload_digest");
    let payload_digest = require_str(map, "payload_digest", &payload_path)?;
    validate_sha256_hex(payload_digest, &payload_path)?;

    let dest_path = join_path(prefix, "destination_identity");
    let destination_identity = require_str(map, "destination_identity", &dest_path)?;
    validate_destination_identity(destination_identity, &dest_path)?;

    let pinned_input_versions = parse_pinned_input_versions(map, prefix)?;

    let now_path = join_path(prefix, "current_epoch_ms");
    let current_epoch_ms = require_u64(map, "current_epoch_ms", &now_path)?;

    let policy_path = join_path(prefix, "policy_version");
    let policy_version = require_non_empty_str(map, "policy_version", &policy_path)?;

    Ok(ApprovalDispatchContext {
        canonical_plan_digest: canonical_plan_digest.to_string(),
        payload_digest: payload_digest.to_string(),
        destination_identity: destination_identity.to_string(),
        pinned_input_versions,
        current_epoch_ms,
        policy_version: policy_version.to_string(),
    })
}
