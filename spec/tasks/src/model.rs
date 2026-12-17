//! Strongly-typed `auxos.task.v1` domain models and canonical JSON encoding.

use std::collections::BTreeMap;

use crate::json::{to_canonical_json, JsonValue};
use crate::sha256::domain_sha256_hex;

pub const SCHEMA_VERSION: &str = "auxos.task.v1";

pub const MAX_BUDGET_CPU_MS: u64 = 86_400_000;
pub const MAX_BUDGET_MEMORY_BYTES: u64 = 1_099_511_627_776;
pub const MAX_BUDGET_STORAGE_BYTES: u64 = 1_099_511_627_776;
pub const MAX_BUDGET_DEVICE_UNITS: u64 = 1_000_000_000;
pub const MAX_BUDGET_EXTERNAL_CALLS: u64 = 10_000;
pub const MAX_DELEGATION_DEPTH: u64 = 8;
pub const MAX_DEADLINE_MS: u64 = 86_400_000;
pub const MAX_GRACE_WINDOW_MS: u64 = 300_000;
pub const MAX_LOOP_ITERATIONS: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidSchema,
    AmbiguousTarget,
    UnknownRequiredField,
    UnboundedCycle,
    InsufficientAuthority,
    StaleApproval,
    BudgetExceeded,
    OutcomeUnknown,
    Cancelled,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSchema => "InvalidSchema",
            Self::AmbiguousTarget => "AmbiguousTarget",
            Self::UnknownRequiredField => "UnknownRequiredField",
            Self::UnboundedCycle => "UnboundedCycle",
            Self::InsufficientAuthority => "InsufficientAuthority",
            Self::StaleApproval => "StaleApproval",
            Self::BudgetExceeded => "BudgetExceeded",
            Self::OutcomeUnknown => "OutcomeUnknown",
            Self::Cancelled => "Cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "InvalidSchema" => Some(Self::InvalidSchema),
            "AmbiguousTarget" => Some(Self::AmbiguousTarget),
            "UnknownRequiredField" => Some(Self::UnknownRequiredField),
            "UnboundedCycle" => Some(Self::UnboundedCycle),
            "InsufficientAuthority" => Some(Self::InsufficientAuthority),
            "StaleApproval" => Some(Self::StaleApproval),
            "BudgetExceeded" => Some(Self::BudgetExceeded),
            "OutcomeUnknown" => Some(Self::OutcomeUnknown),
            "Cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskError {
    pub code: ErrorCode,
    pub message: String,
    pub field_path: Option<String>,
}

impl TaskError {
    pub fn new(
        code: ErrorCode,
        field_path: impl Into<Option<String>>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            field_path: field_path.into(),
        }
    }

    pub fn to_error_record(&self, recorded_epoch_ms: u64) -> ErrorRecord {
        ErrorRecord {
            code: self.code,
            message: self.message.clone(),
            field_path: self.field_path.clone(),
            task_id: None,
            node_id: None,
            retryable: matches!(self.code, ErrorCode::OutcomeUnknown),
            recorded_epoch_ms,
        }
    }
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.field_path {
            Some(path) => write!(f, "{}: {} ({})", self.code.as_str(), self.message, path),
            None => write!(f, "{}: {}", self.code.as_str(), self.message),
        }
    }
}

impl std::error::Error for TaskError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentKind {
    TaskContract,
    ActionNode,
    Budget,
    ErrorRecord,
    CancellationPolicy,
    EvidenceRecord,
    ApprovalBinding,
}

impl DocumentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskContract => "task_contract",
            Self::ActionNode => "action_node",
            Self::Budget => "budget",
            Self::ErrorRecord => "error_record",
            Self::CancellationPolicy => "cancellation_policy",
            Self::EvidenceRecord => "evidence_record",
            Self::ApprovalBinding => "approval_binding",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "task_contract" => Some(Self::TaskContract),
            "action_node" => Some(Self::ActionNode),
            "budget" => Some(Self::Budget),
            "error_record" => Some(Self::ErrorRecord),
            "cancellation_policy" => Some(Self::CancellationPolicy),
            "evidence_record" => Some(Self::EvidenceRecord),
            "approval_binding" => Some(Self::ApprovalBinding),
            _ => None,
        }
    }

    pub fn domain_tag(self) -> &'static str {
        match self {
            Self::TaskContract => "auxos.task.v1.task_contract",
            Self::ActionNode => "auxos.task.v1.action_node",
            Self::Budget => "auxos.task.v1.budget",
            Self::ErrorRecord => "auxos.task.v1.error_record",
            Self::CancellationPolicy => "auxos.task.v1.cancellation_policy",
            Self::EvidenceRecord => "auxos.task.v1.evidence_record",
            Self::ApprovalBinding => "auxos.task.v1.approval_binding",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    Public,
    Workspace,
    Private,
    Restricted,
}

impl Sensitivity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Workspace => "workspace",
            Self::Private => "private",
            Self::Restricted => "restricted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "workspace" => Some(Self::Workspace),
            "private" => Some(Self::Private),
            "restricted" => Some(Self::Restricted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputResolution {
    Explicit,
    PickerResolved,
}

impl InputResolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::PickerResolved => "picker_resolved",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeduplicationMode {
    IdempotencyKey,
    ProviderStatusQuery,
    NoneRequireHumanReconcile,
}

impl DeduplicationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdempotencyKey => "idempotency_key",
            Self::ProviderStatusQuery => "provider_status_query",
            Self::NoneRequireHumanReconcile => "none_require_human_reconcile",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "idempotency_key" => Some(Self::IdempotencyKey),
            "provider_status_query" => Some(Self::ProviderStatusQuery),
            "none_require_human_reconcile" => Some(Self::NoneRequireHumanReconcile),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Pure,
    LocalBranchWrite {
        branch_id: String,
        target_object_id: String,
    },
    ExternalDispatch {
        destination_identity: String,
        deduplication_mode: DeduplicationMode,
        requires_approval: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub cpu_ms: u64,
    pub memory_bytes: u64,
    pub storage_bytes: u64,
    pub device_units: u64,
    pub external_calls: u64,
    pub max_delegation_depth: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CancelTrigger {
    UserStop,
    GrantRevoked,
    DeadlineExceeded,
    BudgetExceeded,
    ParentCancelled,
    PolicyChanged,
}

impl CancelTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserStop => "user_stop",
            Self::GrantRevoked => "grant_revoked",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::BudgetExceeded => "budget_exceeded",
            Self::ParentCancelled => "parent_cancelled",
            Self::PolicyChanged => "policy_changed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user_stop" => Some(Self::UserStop),
            "grant_revoked" => Some(Self::GrantRevoked),
            "deadline_exceeded" => Some(Self::DeadlineExceeded),
            "budget_exceeded" => Some(Self::BudgetExceeded),
            "parent_cancelled" => Some(Self::ParentCancelled),
            "policy_changed" => Some(Self::PolicyChanged),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainMode {
    ImmediateAbort,
    DrainInflight,
    CheckpointAndStop,
}

impl DrainMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImmediateAbort => "immediate_abort",
            Self::DrainInflight => "drain_inflight",
            Self::CheckpointAndStop => "checkpoint_and_stop",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "immediate_abort" => Some(Self::ImmediateAbort),
            "drain_inflight" => Some(Self::DrainInflight),
            "checkpoint_and_stop" => Some(Self::CheckpointAndStop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancellationPolicy {
    pub triggers: Vec<CancelTrigger>,
    pub grace_window_ms: u64,
    pub drain_mode: DrainMode,
    pub compensation_task_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedInput {
    pub name: String,
    pub value_type: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedOutput {
    pub name: String,
    pub value_type: String,
    pub sensitivity: Sensitivity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionNode {
    pub node_id: String,
    pub operation: String,
    pub inputs: Vec<TypedInput>,
    pub outputs: Vec<TypedOutput>,
    pub side_effects: Vec<Effect>,
    pub deadline_ms: u64,
    pub max_spend: Budget,
    pub cancellation_rule: CancellationPolicy,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopConditionKind {
    PredicateMatch,
    ConvergenceThreshold,
    ArtifactVerified,
    ExplicitSignal,
}

impl StopConditionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PredicateMatch => "predicate_match",
            Self::ConvergenceThreshold => "convergence_threshold",
            Self::ArtifactVerified => "artifact_verified",
            Self::ExplicitSignal => "explicit_signal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "predicate_match" => Some(Self::PredicateMatch),
            "convergence_threshold" => Some(Self::ConvergenceThreshold),
            "artifact_verified" => Some(Self::ArtifactVerified),
            "explicit_signal" => Some(Self::ExplicitSignal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopCondition {
    pub kind: StopConditionKind,
    pub expression: String,
    pub target_output: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisedLoop {
    pub loop_id: String,
    pub body_nodes: Vec<ActionNode>,
    pub depends_on: Vec<String>,
    pub max_iterations: u64,
    pub stop_condition: StopCondition,
    pub per_iteration_budget: Budget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPlan {
    pub nodes: Vec<ActionNode>,
    pub supervised_loops: Vec<SupervisedLoop>,
}

impl TaskPlan {
    pub fn canonical_digest(&self) -> String {
        let canonical = to_canonical_json(&self.to_json());
        domain_sha256_hex("auxos.task.v1.plan", canonical.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedInput {
    pub binding_name: String,
    pub object_id: String,
    pub content_digest: String,
    pub allowed_readers: Vec<String>,
    pub sensitivity: Sensitivity,
    pub origin: String,
    pub resolution: InputResolution,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskContract {
    pub task_id: String,
    pub principal: String,
    pub session_id: String,
    pub purpose: String,
    pub pinned_inputs: Vec<PinnedInput>,
    pub plan: TaskPlan,
    pub budget: Budget,
    pub cancellation: CancellationPolicy,
    pub created_epoch_ms: u64,
}

impl TaskContract {
    pub fn derive_task_id(&self) -> String {
        let map = with_envelope(self.body_fields_without_id(), DocumentKind::TaskContract);
        let canonical = to_canonical_json(&JsonValue::Object(map));
        domain_sha256_hex("auxos.task.v1.task_id", canonical.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorRecord {
    pub code: ErrorCode,
    pub message: String,
    pub field_path: Option<String>,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub retryable: bool,
    pub recorded_epoch_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Admitted,
    Denied,
    Approved,
    Dispatched,
    Completed,
    Failed,
    Cancelled,
    Reconciled,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Denied => "denied",
            Self::Approved => "approved",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Reconciled => "reconciled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admitted" => Some(Self::Admitted),
            "denied" => Some(Self::Denied),
            "approved" => Some(Self::Approved),
            "dispatched" => Some(Self::Dispatched),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "reconciled" => Some(Self::Reconciled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectStatus {
    None,
    PendingDispatch,
    Confirmed,
    OutcomeUnknown,
    Denied,
    Compensated,
}

impl EffectStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PendingDispatch => "pending_dispatch",
            Self::Confirmed => "confirmed",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Denied => "denied",
            Self::Compensated => "compensated",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "pending_dispatch" => Some(Self::PendingDispatch),
            "confirmed" => Some(Self::Confirmed),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "denied" => Some(Self::Denied),
            "compensated" => Some(Self::Compensated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountingQuality {
    Measured,
    Estimated,
    Unavailable,
}

impl AccountingQuality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Estimated => "estimated",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "measured" => Some(Self::Measured),
            "estimated" => Some(Self::Estimated),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasuredCosts {
    pub cpu_ms: Option<u64>,
    pub memory_peak_bytes: Option<u64>,
    pub storage_bytes_written: Option<u64>,
    pub device_units: Option<u64>,
    pub external_calls: u64,
    pub accounting_quality: AccountingQuality,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentVersion {
    pub name: String,
    pub version: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionMarker {
    pub raw_prompts_excluded: bool,
    pub credentials_excluded: bool,
    pub document_contents_excluded: bool,
    pub policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub event_id: String,
    pub prev_event_digest: Option<String>,
    pub task_id: String,
    pub node_id: Option<String>,
    pub principal: String,
    pub decision: Decision,
    pub effect_status: EffectStatus,
    pub measured_costs: MeasuredCosts,
    pub input_digests: Vec<String>,
    pub output_digests: Vec<String>,
    pub component_versions: Vec<ComponentVersion>,
    pub redaction: RedactionMarker,
    pub recorded_epoch_ms: u64,
}

impl EvidenceRecord {
    pub fn derive_event_id(&self) -> String {
        let map = with_envelope(self.body_fields_without_id(), DocumentKind::EvidenceRecord);
        let canonical = to_canonical_json(&JsonValue::Object(map));
        domain_sha256_hex("auxos.task.v1.event_id", canonical.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedInputVersion {
    pub object_id: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBinding {
    pub approval_id: String,
    pub approver_principal: String,
    pub canonical_plan_digest: String,
    pub payload_digest: String,
    pub destination_identity: String,
    pub pinned_input_versions: Vec<PinnedInputVersion>,
    pub expiry_epoch_ms: u64,
    pub policy_version: String,
}

impl ApprovalBinding {
    pub fn derive_approval_id(&self) -> String {
        let map = with_envelope(self.body_fields_without_id(), DocumentKind::ApprovalBinding);
        let canonical = to_canonical_json(&JsonValue::Object(map));
        domain_sha256_hex("auxos.task.v1.approval_id", canonical.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDispatchContext {
    pub canonical_plan_digest: String,
    pub payload_digest: String,
    pub destination_identity: String,
    pub pinned_input_versions: Vec<PinnedInputVersion>,
    pub current_epoch_ms: u64,
    pub policy_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Document {
    TaskContract(TaskContract),
    ActionNode(ActionNode),
    Budget(Budget),
    ErrorRecord(ErrorRecord),
    CancellationPolicy(CancellationPolicy),
    EvidenceRecord(EvidenceRecord),
    ApprovalBinding(ApprovalBinding),
}

impl Document {
    pub fn kind(&self) -> DocumentKind {
        match self {
            Self::TaskContract(_) => DocumentKind::TaskContract,
            Self::ActionNode(_) => DocumentKind::ActionNode,
            Self::Budget(_) => DocumentKind::Budget,
            Self::ErrorRecord(_) => DocumentKind::ErrorRecord,
            Self::CancellationPolicy(_) => DocumentKind::CancellationPolicy,
            Self::EvidenceRecord(_) => DocumentKind::EvidenceRecord,
            Self::ApprovalBinding(_) => DocumentKind::ApprovalBinding,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::TaskContract(v) => v.to_document_json(),
            Self::ActionNode(v) => v.to_document_json(),
            Self::Budget(v) => v.to_document_json(),
            Self::ErrorRecord(v) => v.to_document_json(),
            Self::CancellationPolicy(v) => v.to_document_json(),
            Self::EvidenceRecord(v) => v.to_document_json(),
            Self::ApprovalBinding(v) => v.to_document_json(),
        }
    }

    pub fn canonical_json(&self) -> String {
        to_canonical_json(&self.to_json())
    }

    pub fn stable_id(&self) -> String {
        let canonical = self.canonical_json();
        domain_sha256_hex(self.kind().domain_tag(), canonical.as_bytes())
    }
}

fn with_envelope(
    mut map: BTreeMap<String, JsonValue>,
    kind: DocumentKind,
) -> BTreeMap<String, JsonValue> {
    map.extend(fields([
        ("schema_version", string(SCHEMA_VERSION)),
        ("kind", string(kind.as_str())),
    ]));
    map
}

fn fields<const N: usize>(entries: [(&str, JsonValue); N]) -> BTreeMap<String, JsonValue> {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn string(value: &str) -> JsonValue {
    JsonValue::Str(value.to_string())
}

/// Every integer reaching the model was parsed from an `i64` or is bounded by a `MAX_*` cap.
fn int(value: u64) -> JsonValue {
    JsonValue::Int(value as i64)
}

fn strings(values: &[String]) -> JsonValue {
    JsonValue::Array(values.iter().map(|v| string(v)).collect())
}

fn opt_string(value: &Option<String>) -> JsonValue {
    value.as_deref().map_or(JsonValue::Null, string)
}

fn opt_int(value: Option<u64>) -> JsonValue {
    value.map_or(JsonValue::Null, int)
}

impl Budget {
    pub fn to_body_map(&self) -> BTreeMap<String, JsonValue> {
        fields([
            ("cpu_ms", int(self.cpu_ms)),
            ("memory_bytes", int(self.memory_bytes)),
            ("storage_bytes", int(self.storage_bytes)),
            ("device_units", int(self.device_units)),
            ("external_calls", int(self.external_calls)),
            ("max_delegation_depth", int(self.max_delegation_depth)),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        JsonValue::Object(with_envelope(self.to_body_map(), DocumentKind::Budget))
    }
}

impl CancellationPolicy {
    pub fn to_body_map(&self) -> BTreeMap<String, JsonValue> {
        fields([
            (
                "triggers",
                JsonValue::Array(self.triggers.iter().map(|t| string(t.as_str())).collect()),
            ),
            ("grace_window_ms", int(self.grace_window_ms)),
            ("drain_mode", string(self.drain_mode.as_str())),
            (
                "compensation_task_ref",
                opt_string(&self.compensation_task_ref),
            ),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        JsonValue::Object(with_envelope(
            self.to_body_map(),
            DocumentKind::CancellationPolicy,
        ))
    }
}

impl Effect {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(match self {
            Self::Pure => fields([("kind", string("pure"))]),
            Self::LocalBranchWrite {
                branch_id,
                target_object_id,
            } => fields([
                ("kind", string("local_branch_write")),
                ("branch_id", string(branch_id)),
                ("target_object_id", string(target_object_id)),
            ]),
            Self::ExternalDispatch {
                destination_identity,
                deduplication_mode,
                requires_approval,
            } => fields([
                ("kind", string("external_dispatch")),
                ("destination_identity", string(destination_identity)),
                ("deduplication_mode", string(deduplication_mode.as_str())),
                ("requires_approval", JsonValue::Bool(*requires_approval)),
            ]),
        })
    }
}

impl ActionNode {
    pub fn to_body_map(&self) -> BTreeMap<String, JsonValue> {
        let inputs = self
            .inputs
            .iter()
            .map(|input| {
                JsonValue::Object(fields([
                    ("name", string(&input.name)),
                    ("value_type", string(&input.value_type)),
                    ("source", string(&input.source)),
                ]))
            })
            .collect();
        let outputs = self
            .outputs
            .iter()
            .map(|output| {
                JsonValue::Object(fields([
                    ("name", string(&output.name)),
                    ("value_type", string(&output.value_type)),
                    ("sensitivity", string(output.sensitivity.as_str())),
                ]))
            })
            .collect();
        fields([
            ("node_id", string(&self.node_id)),
            ("operation", string(&self.operation)),
            ("inputs", JsonValue::Array(inputs)),
            ("outputs", JsonValue::Array(outputs)),
            (
                "side_effects",
                JsonValue::Array(self.side_effects.iter().map(Effect::to_json).collect()),
            ),
            ("deadline_ms", int(self.deadline_ms)),
            ("max_spend", JsonValue::Object(self.max_spend.to_body_map())),
            (
                "cancellation_rule",
                JsonValue::Object(self.cancellation_rule.to_body_map()),
            ),
            ("depends_on", strings(&self.depends_on)),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        JsonValue::Object(with_envelope(self.to_body_map(), DocumentKind::ActionNode))
    }
}

impl SupervisedLoop {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(fields([
            ("loop_id", string(&self.loop_id)),
            (
                "body_nodes",
                JsonValue::Array(
                    self.body_nodes
                        .iter()
                        .map(|n| JsonValue::Object(n.to_body_map()))
                        .collect(),
                ),
            ),
            ("depends_on", strings(&self.depends_on)),
            ("max_iterations", int(self.max_iterations)),
            (
                "stop_condition",
                JsonValue::Object(fields([
                    ("kind", string(self.stop_condition.kind.as_str())),
                    ("expression", string(&self.stop_condition.expression)),
                    ("target_output", string(&self.stop_condition.target_output)),
                ])),
            ),
            (
                "per_iteration_budget",
                JsonValue::Object(self.per_iteration_budget.to_body_map()),
            ),
        ]))
    }
}

impl TaskPlan {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(fields([
            (
                "nodes",
                JsonValue::Array(
                    self.nodes
                        .iter()
                        .map(|n| JsonValue::Object(n.to_body_map()))
                        .collect(),
                ),
            ),
            (
                "supervised_loops",
                JsonValue::Array(
                    self.supervised_loops
                        .iter()
                        .map(SupervisedLoop::to_json)
                        .collect(),
                ),
            ),
        ]))
    }
}

impl TaskContract {
    fn body_fields_without_id(&self) -> BTreeMap<String, JsonValue> {
        let pinned_inputs = self
            .pinned_inputs
            .iter()
            .map(|input| {
                JsonValue::Object(fields([
                    ("binding_name", string(&input.binding_name)),
                    ("object_id", string(&input.object_id)),
                    ("content_digest", string(&input.content_digest)),
                    ("allowed_readers", strings(&input.allowed_readers)),
                    ("sensitivity", string(input.sensitivity.as_str())),
                    ("origin", string(&input.origin)),
                    ("resolution", string(input.resolution.as_str())),
                ]))
            })
            .collect();
        fields([
            ("principal", string(&self.principal)),
            ("session_id", string(&self.session_id)),
            ("purpose", string(&self.purpose)),
            ("pinned_inputs", JsonValue::Array(pinned_inputs)),
            ("plan", self.plan.to_json()),
            ("budget", JsonValue::Object(self.budget.to_body_map())),
            (
                "cancellation",
                JsonValue::Object(self.cancellation.to_body_map()),
            ),
            ("created_epoch_ms", int(self.created_epoch_ms)),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        let mut map = with_envelope(self.body_fields_without_id(), DocumentKind::TaskContract);
        map.extend(fields([("task_id", string(&self.task_id))]));
        JsonValue::Object(map)
    }
}

impl ErrorRecord {
    pub fn to_document_json(&self) -> JsonValue {
        let body = fields([
            ("code", string(self.code.as_str())),
            ("message", string(&self.message)),
            ("field_path", opt_string(&self.field_path)),
            ("task_id", opt_string(&self.task_id)),
            ("node_id", opt_string(&self.node_id)),
            ("retryable", JsonValue::Bool(self.retryable)),
            ("recorded_epoch_ms", int(self.recorded_epoch_ms)),
        ]);
        JsonValue::Object(with_envelope(body, DocumentKind::ErrorRecord))
    }
}

impl EvidenceRecord {
    fn body_fields_without_id(&self) -> BTreeMap<String, JsonValue> {
        let costs = &self.measured_costs;
        let component_versions = self
            .component_versions
            .iter()
            .map(|cv| {
                JsonValue::Object(fields([
                    ("name", string(&cv.name)),
                    ("version", string(&cv.version)),
                    ("digest", string(&cv.digest)),
                ]))
            })
            .collect();
        fields([
            ("prev_event_digest", opt_string(&self.prev_event_digest)),
            ("task_id", string(&self.task_id)),
            ("node_id", opt_string(&self.node_id)),
            ("principal", string(&self.principal)),
            ("decision", string(self.decision.as_str())),
            ("effect_status", string(self.effect_status.as_str())),
            (
                "measured_costs",
                JsonValue::Object(fields([
                    ("cpu_ms", opt_int(costs.cpu_ms)),
                    ("memory_peak_bytes", opt_int(costs.memory_peak_bytes)),
                    (
                        "storage_bytes_written",
                        opt_int(costs.storage_bytes_written),
                    ),
                    ("device_units", opt_int(costs.device_units)),
                    ("external_calls", int(costs.external_calls)),
                    (
                        "accounting_quality",
                        string(costs.accounting_quality.as_str()),
                    ),
                ])),
            ),
            ("input_digests", strings(&self.input_digests)),
            ("output_digests", strings(&self.output_digests)),
            ("component_versions", JsonValue::Array(component_versions)),
            (
                "redaction",
                JsonValue::Object(fields([
                    (
                        "raw_prompts_excluded",
                        JsonValue::Bool(self.redaction.raw_prompts_excluded),
                    ),
                    (
                        "credentials_excluded",
                        JsonValue::Bool(self.redaction.credentials_excluded),
                    ),
                    (
                        "document_contents_excluded",
                        JsonValue::Bool(self.redaction.document_contents_excluded),
                    ),
                    ("policy", string(&self.redaction.policy)),
                ])),
            ),
            ("recorded_epoch_ms", int(self.recorded_epoch_ms)),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        let mut map = with_envelope(self.body_fields_without_id(), DocumentKind::EvidenceRecord);
        map.extend(fields([("event_id", string(&self.event_id))]));
        JsonValue::Object(map)
    }
}

impl ApprovalBinding {
    fn body_fields_without_id(&self) -> BTreeMap<String, JsonValue> {
        let pinned_input_versions = self
            .pinned_input_versions
            .iter()
            .map(|v| {
                JsonValue::Object(fields([
                    ("object_id", string(&v.object_id)),
                    ("content_digest", string(&v.content_digest)),
                ]))
            })
            .collect();
        fields([
            ("approver_principal", string(&self.approver_principal)),
            ("canonical_plan_digest", string(&self.canonical_plan_digest)),
            ("payload_digest", string(&self.payload_digest)),
            ("destination_identity", string(&self.destination_identity)),
            (
                "pinned_input_versions",
                JsonValue::Array(pinned_input_versions),
            ),
            ("expiry_epoch_ms", int(self.expiry_epoch_ms)),
            ("policy_version", string(&self.policy_version)),
        ])
    }

    pub fn to_document_json(&self) -> JsonValue {
        let mut map = with_envelope(self.body_fields_without_id(), DocumentKind::ApprovalBinding);
        map.extend(fields([("approval_id", string(&self.approval_id))]));
        JsonValue::Object(map)
    }
}
