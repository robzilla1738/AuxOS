# AuxOS Task Protocol Specification (`auxos.task.v1`)

This document defines the versioned `auxos.task.v1` schemas, deterministic canonical JSON encoding, content-addressed stable IDs, validation invariants, and cross-consumer verification contract for `spec/tasks/` (Release 0 `TASK`).

## 1. Architecture Decision Record (Roadmap §19)

- **Problem**: User services, planners, Wasm/native workers, audit logs, and approval prompts need a single unambiguous, versioned protocol describing tasks, effects, resource limits, errors, cancellation, evidence, and approval bindings without sharing runtime memory or depending on a specific language or third-party serializer.
- **Rejected alternatives**:
  - *Ad-hoc serde JSON with floats and unordered maps*: Produces non-deterministic bytes across languages, allows silent floating-point drift, and permits duplicate JSON keys to shadow authority checks.
  - *Protobuf / FlatBuffers*: Requires external codegen toolchains in Release 0 and obscures human-inspectable canonical approval previews.
  - *RFC 8785 UTF-16 key ordering*: Introduces UTF-16 surrogate-order mismatch against native Rust UTF-8 `str` and Python 3 Unicode scalar `str` ordering.
- **Invariants**:
  1. Every valid `auxos.task.v1` object has a unique canonical UTF-8 byte sequence (`canonical(canonical(x)) == canonical(x)`).
  2. Two independent consumers (Rust stdlib-only `auxos-tasks` and Python 3.10+ stdlib-only `auxos_tasks.py`) agree byte-for-byte on canonical output, SHA-256 stable IDs, and rejection error codes.
  3. All targets are concrete and pinned; wildcards, globs, empty targets, unresolved aliases, and conflicting bindings fail closed with `AmbiguousTarget`.
  4. All unknown schema fields and unrecognized `must_understand` extensions fail closed with `UnknownRequiredField`.
  5. Plan graphs are strict DAGs; cycles fail closed with `UnboundedCycle` unless expressed as a `SupervisedLoop` with finite `max_iterations` (`1..=64`), a typed `stop_condition` referencing a declared loop output, and a finite `per_iteration_budget` within the parent task budget.
  6. `ApprovalBinding` binds `canonical_plan_digest`, `payload_digest`, `destination_identity`, `pinned_input_versions`, `expiry_epoch_ms`, and `policy_version`; drift in any bound field fails closed with `StaleApproval`.
  7. `EvidenceRecord` records decisions, digests, component versions, and measured/estimated/unavailable costs while structurally excluding raw prompts, credentials, and document contents.
- **Verification method**: Rust unit tests (`cargo test`), Python `unittest` suite (`python3 -m unittest`), and bidirectional cross-consumer round-trip verification (`python3 spec/tasks/verify_roundtrip.py`) over versioned `fixtures/v1/valid/` and `fixtures/v1/invalid/` sets.
- **Migration trigger**: Introducing `auxos.task.v2` requires dual-consumer v1->v2 migration fixtures, downgrade rejection tests, and preserving v1 fixtures unchanged.
- **Removal plan for temporary scaffolding**: The standalone `[workspace]` table in `spec/tasks/Cargo.toml` exists only for parallel Release 0 development; once integrated into the root AuxOS Cargo workspace, remove `[workspace]` from `spec/tasks/Cargo.toml` and add `"spec/tasks"` to root `workspace.members`.

## 2. Canonical Encoding (`auxos.canonical_json.v1`)

1. **Character encoding**: Strict UTF-8 without BOM.
2. **Whitespace**: None outside string literals (`{"a":1,"b":[2,3]}`). No trailing newline in canonical byte representation.
3. **Object keys**:
   - Duplicate keys within any JSON object are forbidden (`InvalidSchema`).
   - Keys are sorted in ascending **Unicode scalar value (code point)** order (identical to Rust UTF-8 `str::cmp` and Python 3 `str` ordering).
4. **Numbers**:
   - Exact signed 64-bit integers only (`-9223372036854775808..=9223372036854775807`).
   - Fractional numbers (`1.0`, `1.5`), scientific notation (`1e5`), negative zero (`-0`), `NaN`, and `Infinity` are forbidden (`InvalidSchema`).
   - Canonical integer syntax: `0` or `-?[1-9][0-9]*`.
   - All schema budgets, durations, counts, and timestamps are non-negative integers in `0..=9223372036854775807`.
5. **Strings**:
   - Lone UTF-16 surrogates (`\uD800`..`\uDFFF` unpaired) and unescaped control characters (`U+0000`..`U+001F`) are forbidden (`InvalidSchema`).
   - Canonical escaping: `"` -> `\"`, `\` -> `\\`, `U+0008` -> `\b`, `U+000C` -> `\f`, `U+000A` -> `\n`, `U+000D` -> `\r`, `U+0009` -> `\t`, all other `U+0000..=U+001F` -> lowercase `\u00xx`. Forward slash `/` and all non-ASCII Unicode scalar values (`>= U+0080`) are emitted verbatim as UTF-8.

## 3. Domain-Tagged Stable IDs

Every content-addressed digest uses FIPS 180-4 SHA-256 with a NUL-separated domain tag, encoded as 64 lowercase hexadecimal characters:

```text
stable_id(domain_tag, canonical_bytes) = hex_lower(sha256(domain_tag || 0x00 || canonical_bytes))
```

| Object / Digest | Domain Tag | Input Canonical Bytes |
| --- | --- | --- |
| `TaskContract` document ID | `auxos.task.v1.task_contract` | Full canonical `TaskContract` |
| `TaskContract.task_id` | `auxos.task.v1.task_id` | Canonical `TaskContract` omitting `task_id` |
| `TaskPlan` digest (`canonical_plan_digest`) | `auxos.task.v1.plan` | Canonical `TaskContract.plan` |
| `ActionNode` document ID | `auxos.task.v1.action_node` | Full canonical `ActionNode` |
| `Budget` document ID | `auxos.task.v1.budget` | Full canonical `Budget` |
| `ErrorRecord` document ID | `auxos.task.v1.error_record` | Full canonical `ErrorRecord` |
| `CancellationPolicy` document ID | `auxos.task.v1.cancellation_policy` | Full canonical `CancellationPolicy` |
| `EvidenceRecord` document ID | `auxos.task.v1.evidence_record` | Full canonical `EvidenceRecord` |
| `EvidenceRecord.event_id` | `auxos.task.v1.event_id` | Canonical `EvidenceRecord` omitting `event_id` |
| `ApprovalBinding` document ID | `auxos.task.v1.approval_binding` | Full canonical `ApprovalBinding` |
| `ApprovalBinding.approval_id` | `auxos.task.v1.approval_id` | Canonical `ApprovalBinding` omitting `approval_id` |

## 4. Schema Bounds and Constants (`v1`)

| Constant | Value | Rationale |
| --- | --- | --- |
| `SCHEMA_VERSION` | `"auxos.task.v1"` | Exact supported protocol version |
| `MAX_BUDGET_CPU_MS` | `86_400_000` (24 hours) | Finite CPU cap |
| `MAX_BUDGET_MEMORY_BYTES` | `1_099_511_627_776` (1 TiB) | Finite memory cap |
| `MAX_BUDGET_STORAGE_BYTES` | `1_099_511_627_776` (1 TiB) | Finite storage cap |
| `MAX_BUDGET_DEVICE_UNITS` | `1_000_000_000` | Finite accelerator unit cap |
| `MAX_BUDGET_EXTERNAL_CALLS` | `10_000` | Finite external dispatch cap |
| `MAX_DELEGATION_DEPTH` | `8` | Finite delegation lineage cap (Roadmap §05) |
| `MAX_DEADLINE_MS` | `86_400_000` (24 hours) | Finite action deadline |
| `MAX_GRACE_WINDOW_MS` | `300_000` (5 minutes) | Finite cancellation drain window |
| `MAX_LOOP_ITERATIONS` | `64` | Finite `SupervisedLoop` iteration bound |

## 5. The Seven Versioned v1 Schemas

Machine-readable JSON Schema (Draft 2020-12) files live under `spec/tasks/schema/v1/`.

Every top-level document carries:
- `schema_version`: `"auxos.task.v1"`
- `kind`: one of `"task_contract"`, `"action_node"`, `"budget"`, `"error_record"`, `"cancellation_policy"`, `"evidence_record"`, `"approval_binding"`
- `must_understand` (optional): array of extension names; in v1.0 no extensions are recognized, so any non-empty array is rejected with `UnknownRequiredField`.

### 5.1 `TaskContract` (`kind: "task_contract"`)
- `task_id`: 64-hex derived ID (`auxos.task.v1.task_id`)
- `principal`, `session_id`, `purpose`: non-empty concrete strings
- `pinned_inputs`: array of `PinnedInput`:
  - `binding_name`: unique concrete identifier
  - `object_id`: concrete non-ambiguous object reference
  - `content_digest`: 64-hex SHA-256 content digest
  - `allowed_readers`: non-empty list of concrete principal IDs (no wildcards)
  - `sensitivity`: `"public" | "workspace" | "private" | "restricted"`
  - `origin`: non-empty data provenance label
  - `resolution`: `"explicit" | "picker_resolved"` (passing `"unresolved"` fails with `AmbiguousTarget`)
- `plan`: `{ "nodes": ActionNode[], "supervised_loops": SupervisedLoop[] }`
  - `nodes` is non-empty; every outer `node_id` and `loop_id` is globally unique (including inside loop bodies).
  - Outer graph (`nodes ∪ supervised_loops`) and each loop's `body_nodes` must be strict DAGs.
  - Each `SupervisedLoop` has `loop_id`, `body_nodes` (non-empty DAG), `depends_on`, `max_iterations` (`1..=64`), `stop_condition` (`kind`, non-empty `expression`, `target_output` referencing `<body_node_id>.<output_name>`), and `per_iteration_budget` (`Budget`, with `per_iteration_budget * max_iterations <= task.budget`).
- `budget`: `Budget`
- `cancellation`: `CancellationPolicy`
- `created_epoch_ms`: non-negative integer

### 5.2 `ActionNode` and `Effect` (`kind: "action_node"`)
- `node_id`, `operation`: non-empty concrete identifiers
- `inputs`: array of `{ "name", "value_type", "source" }` (`pinned:<binding>`, `node:<node_id>.<output>`, or `literal_digest:<64-hex>`)
- `outputs`: non-empty array of `{ "name", "value_type", "sensitivity" }`
- `side_effects`: non-empty array of `Effect`:
  - `{"kind": "pure"}` (must be sole entry if present)
  - `{"kind": "local_branch_write", "branch_id": "<concrete>", "target_object_id": "<concrete>"}`
  - `{"kind": "external_dispatch", "destination_identity": "<concrete>", "deduplication_mode": "idempotency_key" | "provider_status_query" | "none_require_human_reconcile", "requires_approval": true}`
- `deadline_ms`: `1..=MAX_DEADLINE_MS`
- `max_spend`: `Budget`
- `cancellation_rule`: `CancellationPolicy`
- `depends_on`: array of unique upstream IDs

### 5.3 `Budget` (`kind: "budget"`)
- `cpu_ms` (`1..=MAX_BUDGET_CPU_MS`), `memory_bytes` (`1..=MAX_BUDGET_MEMORY_BYTES`), `storage_bytes` (`0..=MAX_BUDGET_STORAGE_BYTES`), `device_units` (`0..=MAX_BUDGET_DEVICE_UNITS`), `external_calls` (`0..=MAX_BUDGET_EXTERNAL_CALLS`), `max_delegation_depth` (`0..=MAX_DELEGATION_DEPTH`).

### 5.4 `ErrorRecord` (`kind: "error_record"`)
- `code`: `"InvalidSchema" | "AmbiguousTarget" | "UnknownRequiredField" | "UnboundedCycle" | "InsufficientAuthority" | "StaleApproval" | "BudgetExceeded" | "OutcomeUnknown" | "Cancelled"`
- `message`: non-empty diagnostic string
- `field_path`: nullable string
- `task_id`: nullable 64-hex string
- `node_id`: nullable string
- `retryable`: boolean
- `recorded_epoch_ms`: non-negative integer

### 5.5 `CancellationPolicy` (`kind: "cancellation_policy"`)
- `triggers`: non-empty array of unique triggers from `user_stop | grant_revoked | deadline_exceeded | budget_exceeded | parent_cancelled | policy_changed`
- `grace_window_ms`: `0..=MAX_GRACE_WINDOW_MS`
- `drain_mode`: `"immediate_abort" | "drain_inflight" | "checkpoint_and_stop"`
- `compensation_task_ref`: nullable concrete task/template reference (no wildcards or unresolved aliases)

### 5.6 `EvidenceRecord` (`kind: "evidence_record"`)
- `event_id`: 64-hex derived ID (`auxos.task.v1.event_id`)
- `prev_event_digest`: nullable 64-hex string
- `task_id`: 64-hex string
- `node_id`: nullable string
- `principal`: non-empty string
- `decision`: `"admitted" | "denied" | "approved" | "dispatched" | "completed" | "failed" | "cancelled" | "reconciled"`
- `effect_status`: `"none" | "pending_dispatch" | "confirmed" | "outcome_unknown" | "denied" | "compensated"`
- `measured_costs`: `{ "cpu_ms": int|null, "memory_peak_bytes": int|null, "storage_bytes_written": int|null, "device_units": int|null, "external_calls": int, "accounting_quality": "measured"|"estimated"|"unavailable" }` (`null` represents an unavailable counter; absent counters are never fabricated as zero)
- `input_digests`, `output_digests`: arrays of 64-hex digests
- `component_versions`: array of `{ "name", "version", "digest" }`
- `redaction`: `{ "raw_prompts_excluded": true, "credentials_excluded": true, "document_contents_excluded": true, "policy": "default_redacted" }` (any `false` flag is rejected with `InvalidSchema`)
- `recorded_epoch_ms`: non-negative integer

### 5.7 `ApprovalBinding` (`kind: "approval_binding"`)
- `approval_id`: 64-hex derived ID (`auxos.task.v1.approval_id`)
- `approver_principal`: non-empty concrete principal
- `canonical_plan_digest`: 64-hex SHA-256 of `auxos.task.v1.plan\0` + canonical `TaskPlan`
- `payload_digest`: 64-hex SHA-256 of outgoing payload
- `destination_identity`: concrete non-ambiguous destination
- `pinned_input_versions`: non-empty array of unique `{ "object_id", "content_digest" }` pairs
- `expiry_epoch_ms`: integer `>= 1`
- `policy_version`: non-empty string

**Dispatch recheck (`verify_against`)**:
Given a dispatch context `{canonical_plan_digest, payload_digest, destination_identity, pinned_input_versions, current_epoch_ms, policy_version}`, verification succeeds only if all six conditions hold:
1. `context.canonical_plan_digest == binding.canonical_plan_digest`
2. `context.payload_digest == binding.payload_digest`
3. `context.destination_identity == binding.destination_identity`
4. Exact map equality of `object_id -> content_digest` between `context.pinned_input_versions` and `binding.pinned_input_versions`
5. `context.current_epoch_ms < binding.expiry_epoch_ms`
6. `context.policy_version == binding.policy_version`

Any mismatch returns `StaleApproval`.

## 6. Deterministic Validation Order

Both consumers apply checks in this exact order so invalid inputs yield identical `ErrorRecord.code` values:

1. Strict UTF-8 and JSON parsing (duplicate keys, floats/exponents/`-0`, out-of-range integers, lone surrogates, excessive nesting -> `InvalidSchema`).
2. Root object check, `schema_version == "auxos.task.v1"`, and valid `kind` (`InvalidSchema`).
3. `must_understand` check: any entry -> `UnknownRequiredField` (an empty array `[]` is normalized out on canonicalization).
4. Per-object validation in field order (`pinned_inputs` -> `plan` -> `budget` -> `cancellation` -> scalar metadata -> derived IDs):
   - Every schema object rejects unknown fields first -> `UnknownRequiredField`.
   - Targets (`object_id`, `binding_name`, `branch_id`, `target_object_id`, `destination_identity`, `allowed_readers`, `compensation_task_ref`, `principal`, `node_id`, `loop_id`) enforce concrete target rules (no empty values, whitespace, wildcards `*`/`?`/`[`/`]`, template placeholders `${`/`{{`, `..`, unresolved aliases, `resolution: "unresolved"`, duplicate `binding_name`, or conflicting `object_id` digests) -> `AmbiguousTarget`.
   - `SupervisedLoop` bounds (`max_iterations` in `1..=64`, non-empty `stop_condition` referencing a declared body output, finite `per_iteration_budget`), self-dependencies, and Kahn's topological DAG cycle checks on both the outer plan graph and each loop's `body_nodes` -> `UnboundedCycle`.
   - Structural types, required fields, enums, 64-hex digests, zero-floors (`cpu_ms >= 1`, `memory_bytes >= 1`), and evidence redaction markers -> `InvalidSchema`.
   - `external_dispatch` with `requires_approval: false` -> `InsufficientAuthority`.
   - Hard budget caps (`MAX_*`) and spend containment (`node.max_spend <= task.budget`, `loop.per_iteration_budget * max_iterations <= task.budget`) -> `BudgetExceeded`.
   - Cross-references (`pinned:<binding>` -> `AmbiguousTarget` if undeclared; `node:<id>.<output>` -> `InvalidSchema` if not produced by an upstream dependency).
5. Derived content-addressed ID integrity (`task_id`, `event_id`, `approval_id`) checked last -> `InvalidSchema`.
