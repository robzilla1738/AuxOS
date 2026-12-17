#![forbid(unsafe_code)]

pub mod json;
pub mod model;
pub mod sha256;
pub mod validate;

pub use model::{
    ActionNode, ApprovalBinding, ApprovalDispatchContext, Budget, CancellationPolicy, Document,
    DocumentKind, Effect, ErrorCode, ErrorRecord, EvidenceRecord, SupervisedLoop, TaskContract,
    TaskError, TaskPlan, SCHEMA_VERSION,
};
pub use validate::{
    parse_and_validate, parse_and_verify_approval_bundle, parse_approval_context,
    verify_approval_binding,
};

#[cfg(test)]
// Test code uses `.expect()` / `.unwrap_err()` / `panic!` for readable assertion failures.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::model::*;

    fn sample_budget() -> Budget {
        Budget {
            cpu_ms: 5_000,
            memory_bytes: 64 * 1024 * 1024,
            storage_bytes: 16 * 1024 * 1024,
            device_units: 100,
            external_calls: 1,
            max_delegation_depth: 2,
        }
    }

    fn sample_cancellation() -> CancellationPolicy {
        CancellationPolicy {
            triggers: vec![CancelTrigger::UserStop, CancelTrigger::GrantRevoked],
            grace_window_ms: 2_000,
            drain_mode: DrainMode::DrainInflight,
            compensation_task_ref: None,
        }
    }

    fn sample_contract() -> TaskContract {
        let digest = sha256::sha256_hex(b"sample-note-v1");
        let node_a = ActionNode {
            node_id: "collect_notes".to_string(),
            operation: "notes.collect".to_string(),
            inputs: vec![TypedInput {
                name: "source_note".to_string(),
                value_type: "auxos.doc.markdown.v1".to_string(),
                source: "pinned:project_notes".to_string(),
            }],
            outputs: vec![TypedOutput {
                name: "summary".to_string(),
                value_type: "auxos.doc.markdown.v1".to_string(),
                sensitivity: Sensitivity::Workspace,
            }],
            side_effects: vec![Effect::Pure],
            deadline_ms: 3_000,
            max_spend: sample_budget(),
            cancellation_rule: sample_cancellation(),
            depends_on: vec![],
        };
        let node_b = ActionNode {
            node_id: "publish_release".to_string(),
            operation: "release.publish".to_string(),
            inputs: vec![TypedInput {
                name: "draft".to_string(),
                value_type: "auxos.doc.markdown.v1".to_string(),
                source: "node:collect_notes.summary".to_string(),
            }],
            outputs: vec![TypedOutput {
                name: "receipt".to_string(),
                value_type: "auxos.receipt.v1".to_string(),
                sensitivity: Sensitivity::Workspace,
            }],
            side_effects: vec![Effect::ExternalDispatch {
                destination_identity: "https://releases.auxos.example/v1/publish".to_string(),
                deduplication_mode: DeduplicationMode::IdempotencyKey,
                requires_approval: true,
            }],
            deadline_ms: 4_000,
            max_spend: sample_budget(),
            cancellation_rule: sample_cancellation(),
            depends_on: vec!["collect_notes".to_string()],
        };
        let mut contract = TaskContract {
            task_id: String::new(),
            principal: "user:robert".to_string(),
            session_id: "sess-2026-12-17-01".to_string(),
            purpose: "Prepare and publish release notes".to_string(),
            pinned_inputs: vec![PinnedInput {
                binding_name: "project_notes".to_string(),
                object_id: "obj://workspace/notes/release-0".to_string(),
                content_digest: digest,
                allowed_readers: vec!["user:robert".to_string(), "agent:release-prep".to_string()],
                sensitivity: Sensitivity::Workspace,
                origin: "user.local_file".to_string(),
                resolution: InputResolution::Explicit,
            }],
            plan: TaskPlan {
                nodes: vec![node_a, node_b],
                supervised_loops: vec![],
            },
            budget: sample_budget(),
            cancellation: sample_cancellation(),
            created_epoch_ms: 1_797_546_000_000,
        };
        contract.task_id = contract.derive_task_id();
        contract
    }

    #[test]
    fn roundtrip_task_contract_and_approval_drift() {
        let contract = sample_contract();
        let doc = Document::TaskContract(contract.clone());
        let canonical = doc.canonical_json();
        let reparsed = parse_and_validate(canonical.as_bytes()).expect("valid canonical contract");
        assert_eq!(reparsed.canonical_json(), canonical);
        assert_eq!(reparsed.stable_id(), doc.stable_id());

        let payload_digest = sha256::sha256_hex(b"release-payload-v1");
        let ctx = ApprovalDispatchContext::from_contract(
            &contract,
            "publish_release",
            &payload_digest,
            1_797_546_100_000,
            "auxos.policy.2026-12-17.v1",
        )
        .expect("context from contract");

        let mut binding = ApprovalBinding {
            approval_id: String::new(),
            approver_principal: "user:robert".to_string(),
            canonical_plan_digest: ctx.canonical_plan_digest.clone(),
            payload_digest: ctx.payload_digest.clone(),
            destination_identity: ctx.destination_identity.clone(),
            pinned_input_versions: ctx.pinned_input_versions.clone(),
            expiry_epoch_ms: 1_797_546_600_000,
            policy_version: ctx.policy_version.clone(),
        };
        binding.approval_id = binding.derive_approval_id();
        verify_approval_binding(&binding, &ctx).expect("exact match passes");

        // Drift in every single bound dimension must fail with StaleApproval.
        let mut drifted = ctx.clone();
        drifted.canonical_plan_digest = sha256::sha256_hex(b"changed-plan");
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );

        let mut drifted = ctx.clone();
        drifted.payload_digest = sha256::sha256_hex(b"changed-payload");
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );

        let mut drifted = ctx.clone();
        drifted.destination_identity = "https://evil.example/publish".to_string();
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );

        let mut drifted = ctx.clone();
        drifted.pinned_input_versions[0].content_digest = sha256::sha256_hex(b"mutated-note");
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );

        let mut drifted = ctx.clone();
        drifted.current_epoch_ms = binding.expiry_epoch_ms;
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );

        let mut drifted = ctx.clone();
        drifted.policy_version = "auxos.policy.2026-12-18.v2".to_string();
        assert_eq!(
            verify_approval_binding(&binding, &drifted)
                .unwrap_err()
                .code,
            ErrorCode::StaleApproval
        );
    }

    #[test]
    fn detects_direct_and_indirect_cycles() {
        let mut contract = sample_contract();
        contract.plan.nodes[0]
            .depends_on
            .push("publish_release".to_string());
        contract.task_id = contract.derive_task_id();
        let raw = Document::TaskContract(contract).canonical_json();
        let err = parse_and_validate(raw.as_bytes()).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnboundedCycle);
    }

    #[test]
    fn rejects_ambiguous_targets_and_unknown_fields() {
        let mut contract = sample_contract();
        contract.pinned_inputs[0].object_id = "obj://workspace/notes/*.md".to_string();
        contract.task_id = contract.derive_task_id();
        let raw = Document::TaskContract(contract).canonical_json();
        assert_eq!(
            parse_and_validate(raw.as_bytes()).unwrap_err().code,
            ErrorCode::AmbiguousTarget
        );

        let unknown_ext = r#"{"schema_version":"auxos.task.v1","kind":"budget","must_understand":["gpu_lease_v2"],"cpu_ms":100,"memory_bytes":1024,"storage_bytes":0,"device_units":0,"external_calls":0,"max_delegation_depth":0}"#;
        assert_eq!(
            parse_and_validate(unknown_ext.as_bytes()).unwrap_err().code,
            ErrorCode::UnknownRequiredField
        );

        let unknown_field = r#"{"schema_version":"auxos.task.v1","kind":"budget","extra_flag":true,"cpu_ms":100,"memory_bytes":1024,"storage_bytes":0,"device_units":0,"external_calls":0,"max_delegation_depth":0}"#;
        assert_eq!(
            parse_and_validate(unknown_field.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::UnknownRequiredField
        );

        let empty_must_understand = r#"{"schema_version":"auxos.task.v1","kind":"budget","must_understand":[],"cpu_ms":100,"memory_bytes":1024,"storage_bytes":0,"device_units":0,"external_calls":0,"max_delegation_depth":0}"#;
        let without_must_understand = r#"{"schema_version":"auxos.task.v1","kind":"budget","cpu_ms":100,"memory_bytes":1024,"storage_bytes":0,"device_units":0,"external_calls":0,"max_delegation_depth":0}"#;
        assert_eq!(
            parse_and_validate(empty_must_understand.as_bytes())
                .expect("empty must_understand")
                .canonical_json(),
            parse_and_validate(without_must_understand.as_bytes())
                .expect("absent must_understand")
                .canonical_json()
        );
    }

    #[test]
    fn validates_all_versioned_v1_fixtures() {
        let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/v1");
        let valid_dir = fixtures_dir.join("valid");
        let mut valid_count = 0usize;
        for entry in std::fs::read_dir(&valid_dir).expect("read valid fixtures dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = std::fs::read(&path).expect("read valid fixture");
            let doc = parse_and_validate(&raw)
                .unwrap_or_else(|e| panic!("valid fixture {:?} failed: {e}", path));
            let canonical = doc.canonical_json();
            let reparsed = parse_and_validate(canonical.as_bytes()).expect("reparse canonical");
            assert_eq!(reparsed.canonical_json(), canonical);
            assert_eq!(reparsed.stable_id(), doc.stable_id());
            valid_count += 1;
        }
        assert_eq!(valid_count, 9);

        let invalid_dir = fixtures_dir.join("invalid");
        let manifest_raw =
            std::fs::read_to_string(invalid_dir.join("manifest.json")).expect("read manifest");
        let manifest = crate::json::parse_strict_json(&manifest_raw).expect("parse manifest");
        let cases = manifest
            .as_object()
            .and_then(|m| m.get("cases"))
            .and_then(|v| v.as_array())
            .expect("manifest cases");
        assert_eq!(cases.len(), 29);

        for case in cases {
            let obj = case.as_object().expect("case object");
            let file = obj["file"].as_str().expect("file");
            let command = obj["command"].as_str().expect("command");
            let expected = ErrorCode::parse(obj["expected_error"].as_str().expect("code"))
                .expect("valid error code");
            let bytes = std::fs::read(invalid_dir.join(file)).expect("read invalid fixture");
            let actual = match command {
                "verify-approval" => {
                    parse_and_verify_approval_bundle(&bytes)
                        .expect_err(&format!("expected failure for {file}"))
                        .code
                }
                _ => {
                    parse_and_validate(&bytes)
                        .expect_err(&format!("expected failure for {file}"))
                        .code
                }
            };
            assert_eq!(actual, expected, "mismatch on {file}");
        }
    }

    #[test]
    fn differential_parity_regressions() {
        // B1: ASCII separators U+001C..=U+001F are treated as blank strings identically to Python.
        for cp in ["\\u001c", "\\u001d", "\\u001e", "\\u001f"] {
            let raw = format!(
                r#"{{"schema_version":"auxos.task.v1","kind":"error_record","code":"InvalidSchema","message":"{cp}","field_path":null,"task_id":null,"node_id":null,"retryable":false,"recorded_epoch_ms":0}}"#
            );
            assert_eq!(
                parse_and_validate(raw.as_bytes()).unwrap_err().code,
                ErrorCode::InvalidSchema
            );
        }

        // B2: Unicode Kelvin sign U+212A is NOT ASCII-folded into 'pick:' alias prefix.
        let mut kelvin_contract = sample_contract();
        kelvin_contract.pinned_inputs[0].object_id = "pic\u{212a}:notes".to_string();
        kelvin_contract.task_id = kelvin_contract.derive_task_id();
        let kelvin_json = Document::TaskContract(kelvin_contract).canonical_json();
        assert!(parse_and_validate(kelvin_json.as_bytes()).is_ok());

        // B3: Huge (>4300-digit) integer fails cleanly as InvalidSchema.
        let huge = "9".repeat(5000);
        let huge_json = format!(
            r#"{{"schema_version":"auxos.task.v1","kind":"error_record","code":"InvalidSchema","message":"ok","field_path":null,"task_id":null,"node_id":null,"retryable":false,"recorded_epoch_ms":{huge}}}"#
        );
        assert_eq!(
            parse_and_validate(huge_json.as_bytes()).unwrap_err().code,
            ErrorCode::InvalidSchema
        );

        // M1: Duplicate object_id with identical content_digest deduplicates in from_contract.
        let mut dup_contract = sample_contract();
        let mut second = dup_contract.pinned_inputs[0].clone();
        second.binding_name = "project_notes_alias".to_string();
        dup_contract.pinned_inputs.push(second);
        dup_contract.task_id = dup_contract.derive_task_id();
        let payload_digest = sha256::sha256_hex(b"release-payload-v1");
        let ctx = ApprovalDispatchContext::from_contract(
            &dup_contract,
            "publish_release",
            &payload_digest,
            1_797_546_100_000,
            "auxos.policy.2026-12-17.v1",
        )
        .expect("context from contract with shared object_id");
        assert_eq!(ctx.pinned_input_versions.len(), 1);
    }
}
