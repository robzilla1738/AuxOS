//! AuxOS Release 2 AUDIT contracts: fixture lineage tracing, anchored tamper/missing
//! record detection, redaction of secrets/payloads, retention/purge receipts, and scoped
//! signed export.

use std::fmt::Write as _;

use auxos_evidence_service::{
    ANCHOR_INTERVAL, AuditRecord, ChargeResource, DataClass, DecisionVerdict, Digest,
    EffectOutcome, EvidenceError, EvidenceLog, FixtureTrace, Lineage, MAX_EXPORT_RECORDS,
    MAX_PUBLIC_TEXT, MAX_RECORDS, ModelVersionRef, QueryFilter, RecordMeta, RecordPayload,
    RecordTag, RedactedValue, RedactionPolicy, ResultReference, RetentionClass, RetentionPolicy,
    Scope, ZERO_DIGEST, compute_record_hash, hmac_sha256, redact, sha256, verify_export,
    verify_history,
};

const KEY: [u8; 32] = [0x5a; 32];
const OTHER_KEY: [u8; 32] = [0x6b; 32];

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn accept<T, E: core::fmt::Debug>(result: Result<T, E>) {
    let _ = must_ok(result);
}

fn scope(workspace: u32, task: u16) -> Scope {
    must_ok(Scope::new(workspace, task))
}

fn meta(
    tick: u64,
    scope: Scope,
    grant: u32,
    operator: u32,
    fixture: u32,
    retention: RetentionClass,
) -> RecordMeta {
    RecordMeta::new(
        tick,
        scope,
        Lineage::new(grant, operator, fixture),
        retention,
    )
}

fn digest(seed: &[u8]) -> Digest {
    sha256(seed)
}

fn to_hex(digest: &Digest) -> String {
    let mut text = String::new();
    for byte in digest {
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn redacted_value(record: &AuditRecord) -> &RedactedValue {
    match &record.payload {
        RecordPayload::Redacted { value } => value,
        _ => unreachable!(),
    }
}

fn fixture_log() -> (EvidenceLog, Scope, Scope) {
    let mut log = EvidenceLog::new(KEY);
    let scope_a = scope(1, 7);
    let scope_b = scope(2, 3);
    let fixture_digest = digest(b"external-fixture:report");
    accept(log.append(
        meta(100, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::Decision {
            proposal_digest: digest(b"proposal"),
            policy_digest: digest(b"policy"),
            verdict: DecisionVerdict::Approved,
        },
    ));
    accept(log.append(
        meta(101, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::ModelVersion {
            model_id: 3,
            version: 2,
            weights_digest: digest(b"model-weights"),
        },
    ));
    accept(log.append(
        meta(102, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::ExternalEffect {
            fixture_digest,
            effect_digest: digest(b"effect-delivered"),
            outcome: EffectOutcome::Succeeded,
        },
    ));
    accept(log.append(
        meta(103, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::ResultRef {
            result_id: 11,
            digest: digest(b"result-bytes"),
            bytes: 512,
        },
    ));
    accept(log.append(
        meta(104, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::Charge {
            resource: ChargeResource::Cpu,
            measured: 1_200,
            limit: 2_000,
        },
    ));
    accept(log.append(
        meta(105, scope_a, 42, 9, 77, RetentionClass::Standard),
        RecordPayload::Charge {
            resource: ChargeResource::Memory,
            measured: 64,
            limit: 256,
        },
    ));
    (log, scope_a, scope_b)
}

#[test]
fn crypto_matches_reference_vectors() {
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn trace_external_fixture_to_grant_operator_and_scope_queries() {
    let (mut log, scope_a, scope_b) = fixture_log();
    let trace = must_ok(log.trace_fixture(77, 110));
    assert_eq!(trace.fixture, 77);
    assert_eq!(trace.grant, 42);
    assert_eq!(trace.operator, 9);
    assert_eq!(trace.fixture_digest, digest(b"external-fixture:report"));
    assert_eq!(trace.effect_digest, digest(b"effect-delivered"));
    assert_eq!(trace.effect_outcome, Some(EffectOutcome::Succeeded));
    assert_eq!(trace.decision, Some(DecisionVerdict::Approved));
    assert_eq!(
        trace.model,
        Some(ModelVersionRef {
            model_id: 3,
            version: 2,
            digest: digest(b"model-weights"),
        })
    );
    assert_eq!(
        trace.result,
        Some(ResultReference {
            result_id: 11,
            digest: digest(b"result-bytes"),
            bytes: 512,
        })
    );
    assert_eq!(trace.measured_charges, 1_264);
    assert_eq!(trace.record_count, 6);
    assert_eq!(
        must_err(log.trace_fixture(78, 110)),
        EvidenceError::FixtureNotFound
    );
    assert_eq!(
        must_err(log.trace_fixture(0, 110)),
        EvidenceError::FixtureNotFound
    );

    // A different scope sees none of the fixture records.
    let b_view = log.query(&QueryFilter::new(scope_b, 110));
    assert_eq!(b_view.len(), 0);
    // Scoped queries filter by scope, fixture, lineage, and tag.
    let a_fixture = log.query(&QueryFilter::new(scope_a, 110).fixture(77));
    assert_eq!(a_fixture.len(), 6);
    let charges = log.query(
        &QueryFilter::new(scope_a, 110)
            .fixture(77)
            .tag(RecordTag::Charge),
    );
    assert_eq!(charges.len(), 2);
    let lineage = log.query(&QueryFilter::new(scope_a, 110).grant(42).operator(9));
    assert_eq!(lineage.len(), 6);
    assert_eq!(
        log.query(&QueryFilter::new(scope_a, 110).grant(43)).len(),
        0
    );
    assert_eq!(
        log.query(&QueryFilter::new(scope_a, 110).operator(10))
            .len(),
        0
    );

    // A scope-B record is isolated from scope-A queries and traces.
    accept(log.append_redacted(
        meta(106, scope_b, 42, 9, 0, RetentionClass::Standard),
        DataClass::Public,
        b"SCOPE_B_ONLY",
    ));
    assert_eq!(log.query(&QueryFilter::new(scope_b, 110)).len(), 1);
    assert_eq!(log.query(&QueryFilter::new(scope_a, 110)).len(), 6);

    // Lineage is enforced on capture.
    for (payload, meta) in [
        (
            RecordPayload::Decision {
                proposal_digest: digest(b"p"),
                policy_digest: digest(b"q"),
                verdict: DecisionVerdict::Denied,
            },
            meta(107, scope_a, 0, 9, 0, RetentionClass::Standard),
        ),
        (
            RecordPayload::ExternalEffect {
                fixture_digest: digest(b"f"),
                effect_digest: digest(b"e"),
                outcome: EffectOutcome::Failed,
            },
            meta(107, scope_a, 42, 9, 0, RetentionClass::Standard),
        ),
    ] {
        assert_eq!(
            must_err(log.append(meta, payload)),
            EvidenceError::InvalidLineage
        );
    }
}

#[test]
fn detect_tamper_deletion_reordering_and_anchor_forgery() {
    let mut log = EvidenceLog::new(KEY);
    let base = scope(1, 1);
    for index in 0..8u64 {
        accept(log.append(
            meta(
                200 + index,
                base,
                10,
                20,
                300 + index as u32,
                RetentionClass::Standard,
            ),
            RecordPayload::Charge {
                resource: ChargeResource::Cpu,
                measured: (index + 1) * 10,
                limit: 1_000,
            },
        ));
    }
    let report = must_ok(log.verify());
    assert_eq!(report.records, 8);
    assert_eq!(report.anchored_records, 8);
    assert_eq!(report.unanchored_records, 0);
    assert_eq!(report.checkpoints, 2);
    assert_eq!(report.purged_records, 0);

    // Payload tamper (hash chain untouched) is caught by the content digest.
    let mut tampered = log.records().to_vec();
    match &mut tampered[2].payload {
        RecordPayload::Charge { measured, .. } => *measured += 1,
        _ => unreachable!(),
    }
    assert_eq!(
        must_err(verify_history(&tampered, log.checkpoints(), &KEY)),
        EvidenceError::PayloadMismatch { seq: 3 }
    );

    // Metadata tamper is caught by the record hash.
    let mut metadata = log.records().to_vec();
    metadata[1].scope.workspace = 99;
    assert_eq!(
        must_err(verify_history(&metadata, log.checkpoints(), &KEY)),
        EvidenceError::RecordHashMismatch { seq: 2 }
    );

    // Reordering breaks sequence and chain checks.
    let mut reordered = log.records().to_vec();
    reordered.swap(2, 3);
    assert_eq!(
        must_err(verify_history(&reordered, log.checkpoints(), &KEY)),
        EvidenceError::NonContiguousSequence {
            expected: 3,
            found: 4,
        }
    );

    // Raw deletion is immediately visible as a sequence gap.
    let mut deleted = log.records().to_vec();
    let _ = deleted.remove(2);
    assert_eq!(
        must_err(verify_history(&deleted, log.checkpoints(), &KEY)),
        EvidenceError::NonContiguousSequence {
            expected: 3,
            found: 4,
        }
    );

    // Even an attacker who renumbers and rehashes the chain without the key cannot
    // rewrite the signed anchored history.
    let mut forged = log.records().to_vec();
    let _ = forged.remove(2);
    let mut prev = ZERO_DIGEST;
    for (index, record) in forged.iter_mut().enumerate() {
        record.seq = index as u64 + 1;
        record.prev_hash = prev;
        record.record_hash = compute_record_hash(record);
        prev = record.record_hash;
    }
    let forged_error = must_err(verify_history(&forged, log.checkpoints(), &KEY));
    assert!(matches!(
        forged_error,
        EvidenceError::CheckpointHeadMismatch { .. }
            | EvidenceError::CheckpointRootMismatch { .. }
            | EvidenceError::CheckpointOutOfRange { .. }
    ));

    // Dropping the anchored tail leaves a checkpoint beyond the visible history.
    let mut truncated = log.records().to_vec();
    let _ = truncated.pop();
    assert_eq!(
        must_err(verify_history(&truncated, log.checkpoints(), &KEY)),
        EvidenceError::CheckpointOutOfRange { index: 1 }
    );

    // Checkpoint MAC tampering and wrong keys are rejected.
    let mut checkpoints = log.checkpoints().to_vec();
    checkpoints[0].mac[0] ^= 1;
    assert_eq!(
        must_err(verify_history(log.records(), &checkpoints, &KEY)),
        EvidenceError::CheckpointSignatureInvalid { index: 0 }
    );
    assert_eq!(
        must_err(verify_history(log.records(), log.checkpoints(), &OTHER_KEY)),
        EvidenceError::CheckpointSignatureInvalid { index: 0 }
    );

    // Explicit anchoring seals an unanchored tail; adding one record reports it honestly.
    let mut tail = EvidenceLog::new(KEY);
    for index in 0..5u64 {
        accept(tail.append(
            meta(
                250 + index,
                base,
                10,
                20,
                index as u32,
                RetentionClass::Standard,
            ),
            RecordPayload::Charge {
                resource: ChargeResource::Memory,
                measured: 10,
                limit: 100,
            },
        ));
    }
    let sealed = must_ok(tail.create_checkpoint(255));
    assert_eq!(sealed.count, 5);
    assert_eq!(
        must_err(tail.create_checkpoint(256)),
        EvidenceError::CheckpointNotAdvanced
    );
    assert_eq!(must_ok(tail.verify()).anchored_records, 5);
    accept(tail.append(
        meta(256, base, 10, 20, 9, RetentionClass::Standard),
        RecordPayload::Charge {
            resource: ChargeResource::Memory,
            measured: 10,
            limit: 100,
        },
    ));
    let report = must_ok(tail.verify());
    assert_eq!(report.records, 6);
    assert_eq!(report.anchored_records, 5);
    assert_eq!(report.unanchored_records, 1);
    assert_eq!(
        must_err(tail.create_checkpoint(255)),
        EvidenceError::TickRegression
    );
    assert_eq!(
        must_err(EvidenceLog::new(KEY).create_checkpoint(0)),
        EvidenceError::NoRecordsToAnchor
    );
    assert_eq!(tail.records().len() as u64, 6);
    assert_eq!(ANCHOR_INTERVAL, 4);
}

#[test]
fn redaction_keeps_raw_secrets_and_payloads_out_of_default_logs_and_exports() {
    let raw_secret = b"Bearer sk-live-RAW-SECRET-0123456789";
    let raw_payload = b"RAW_TOOL_PAYLOAD: {\"body\":\"not-for-default-logs\"}";
    let raw_public = b"note\npublic";
    let raw_long = b"012345678901234567890123456789012345";
    let mut log = must_ok(EvidenceLog::with_policies(
        KEY,
        RetentionPolicy::default(),
        RedactionPolicy::default(),
    ));
    let target = scope(4, 2);
    let standard = RetentionClass::Standard;
    accept(log.append_redacted(
        meta(500, target, 7, 8, 0, standard),
        DataClass::Secret,
        raw_secret,
    ));
    accept(log.append_redacted(
        meta(501, target, 7, 8, 0, standard),
        DataClass::Payload,
        raw_payload,
    ));
    accept(log.append_redacted(
        meta(502, target, 7, 8, 0, standard),
        DataClass::Public,
        raw_public,
    ));
    accept(log.append_redacted(
        meta(503, target, 7, 8, 0, standard),
        DataClass::Public,
        raw_long,
    ));

    let records = log.records();
    let secret = redacted_value(&records[0]);
    assert_eq!(secret.class, DataClass::Secret);
    assert!(secret.redacted);
    assert_eq!(secret.text_len, 0);
    assert!(secret.text().is_empty());
    assert_eq!(secret.digest, sha256(raw_secret));
    assert_eq!(secret.length, raw_secret.len() as u32);

    let payload = redacted_value(&records[1]);
    assert_eq!(payload.class, DataClass::Payload);
    assert!(payload.redacted);
    assert_eq!(payload.text_len, 0);
    assert_eq!(payload.digest, sha256(raw_payload));
    assert_eq!(payload.length, raw_payload.len() as u32);

    let public = redacted_value(&records[2]);
    assert_eq!(public.class, DataClass::Public);
    assert!(!public.redacted);
    assert_eq!(public.text(), &b"note?public"[..]);
    assert_eq!(public.digest, sha256(raw_public));

    let limited = redacted_value(&records[3]);
    assert_eq!(
        limited.text(),
        &raw_long[..usize::from(RedactionPolicy::default().public_text_limit)]
    );
    assert_eq!(limited.length, raw_long.len() as u32);
    assert_eq!(limited.digest, sha256(raw_long));

    // Default Display log, redacted render, and scoped export contain no raw bytes.
    let display = format!("{log}");
    assert!(!display.contains("RAW-SECRET"));
    assert!(!display.contains("RAW_TOOL_PAYLOAD"));
    assert!(!display.contains("not-for-default-logs"));
    assert!(display.contains("[redacted:secret"));
    assert!(display.contains("[redacted:payload"));
    assert!(display.contains("note?public"));

    let debug = format!("{log:?}");
    assert!(!debug.contains("RAW-SECRET"));
    assert!(!debug.contains("RAW_TOOL_PAYLOAD"));

    let mut rendered = [0u8; 4096];
    let used = must_ok(log.render_redacted(600, &mut rendered));
    let rendered = &rendered[..used];
    assert!(!contains(rendered, raw_secret));
    assert!(!contains(rendered, raw_payload));
    assert!(contains(rendered, b"[redacted:secret"));
    assert!(contains(rendered, b"[redacted:payload"));

    let bundle = must_ok(log.export_scoped(target, 600));
    let exported = bundle.as_bytes();
    assert!(!contains(exported, raw_secret));
    assert!(!contains(exported, raw_payload));
    assert!(!contains(exported, b"RAW-SECRET"));
    assert!(!contains(exported, b"RAW_TOOL_PAYLOAD"));
    assert!(!contains(exported, b"not-for-default-logs"));
    assert_eq!(bundle.record_count, 4);
    assert_eq!(must_ok(bundle.verify(&KEY)).record_count, 4);

    let mut tiny = [0u8; 4];
    assert_eq!(
        must_err(log.render_redacted(600, &mut tiny)),
        EvidenceError::RenderBufferTooSmall
    );
}

#[test]
fn redaction_policy_and_payload_invariants_are_enforced() {
    let bad_policy = RedactionPolicy {
        public_text_limit: (MAX_PUBLIC_TEXT + 1) as u8,
        ..RedactionPolicy::default()
    };
    assert!(matches!(
        EvidenceLog::with_policies(KEY, RetentionPolicy::default(), bad_policy),
        Err(EvidenceError::InvalidRedactionPolicy)
    ));
    assert_eq!(
        must_err(redact(&bad_policy, DataClass::Secret, b"x")),
        EvidenceError::InvalidRedactionPolicy
    );
    let minimal = RedactionPolicy {
        include_digests: false,
        include_lengths: false,
        public_text_limit: 4,
    };
    let hidden = must_ok(redact(&minimal, DataClass::Secret, b"secret-value"));
    assert!(hidden.redacted);
    assert_eq!(hidden.digest, ZERO_DIGEST);
    assert_eq!(hidden.length, 0);
    assert_eq!(hidden.text_len, 0);
    let clipped = must_ok(redact(&minimal, DataClass::Public, b"abcdefgh"));
    assert_eq!(clipped.text(), &b"abcd"[..]);
    assert_eq!(clipped.digest, ZERO_DIGEST);
    assert_eq!(clipped.length, 0);

    let mut log = EvidenceLog::new(KEY);
    let target = scope(1, 1);
    let standard = RetentionClass::Standard;
    // A forged redacted value that keeps raw bytes is rejected.
    let mut forged_secret = must_ok(redact(
        &RedactionPolicy::default(),
        DataClass::Secret,
        b"raw",
    ));
    forged_secret.text[0] = b'x';
    assert_eq!(
        must_err(log.append(
            meta(10, target, 1, 2, 0, standard),
            RecordPayload::Redacted {
                value: forged_secret
            }
        )),
        EvidenceError::InvalidRedactedValue
    );
    let mut forged_public = must_ok(redact(
        &RedactionPolicy::default(),
        DataClass::Public,
        b"ok",
    ));
    forged_public.redacted = true;
    assert_eq!(
        must_err(log.append(
            meta(10, target, 1, 2, 0, standard),
            RecordPayload::Redacted {
                value: forged_public
            }
        )),
        EvidenceError::InvalidRedactedValue
    );
    assert_eq!(
        must_err(log.append(
            meta(10, target, 1, 2, 0, standard),
            RecordPayload::Purged {
                original: RecordTag::Decision,
                purged_at: 10,
            }
        )),
        EvidenceError::InvalidPayload
    );
    let zero_scope = Scope {
        workspace: 0,
        task: 0,
    };
    assert_eq!(
        must_err(log.append(
            RecordMeta::new(10, zero_scope, Lineage::none(), standard),
            RecordPayload::Charge {
                resource: ChargeResource::Cpu,
                measured: 1,
                limit: 2,
            }
        )),
        EvidenceError::InvalidScope
    );
    accept(log.append(
        meta(20, target, 1, 2, 0, standard),
        RecordPayload::Charge {
            resource: ChargeResource::Cpu,
            measured: 1,
            limit: 2,
        },
    ));
    assert_eq!(
        must_err(log.append(
            meta(19, target, 1, 2, 0, standard),
            RecordPayload::Charge {
                resource: ChargeResource::Cpu,
                measured: 1,
                limit: 2,
            }
        )),
        EvidenceError::TickRegression
    );
    // A leaked raw field inside a stored Redacted record is rejected at verification.
    let mut tampered = log.records().to_vec();
    let mut value = must_ok(redact(&RedactionPolicy::default(), DataClass::Secret, b"s"));
    value.text[0] = b'x';
    value.text_len = 1;
    tampered[0].payload = RecordPayload::Redacted { value };
    tampered[0].content_digest = auxos_evidence_service::hash_payload(&tampered[0].payload);
    tampered[0].record_hash = compute_record_hash(&tampered[0]);
    assert_eq!(
        must_err(verify_history(&tampered, &[], &KEY)),
        EvidenceError::PayloadInvariant { seq: 1 }
    );
}

#[test]
fn retention_purge_receipts_and_scoped_signed_export() {
    let retention = RetentionPolicy {
        session_ttl: 10,
        standard_ttl: 100,
        extended_ttl: 1_000,
    };
    let mut log = must_ok(EvidenceLog::with_policies(
        KEY,
        retention,
        RedactionPolicy::default(),
    ));
    let scope_a = scope(1, 1);
    let scope_b = scope(2, 2);
    accept(log.append_redacted(
        meta(100, scope_a, 1, 2, 0, RetentionClass::Session),
        DataClass::Public,
        b"SESSION_ONLY",
    ));
    accept(log.append(
        meta(100, scope_a, 1, 2, 0, RetentionClass::Standard),
        RecordPayload::ResultRef {
            result_id: 5,
            digest: digest(b"standard-result"),
            bytes: 12,
        },
    ));
    accept(log.append(
        meta(100, scope_a, 1, 2, 0, RetentionClass::LegalHold),
        RecordPayload::Decision {
            proposal_digest: digest(b"hold-proposal"),
            policy_digest: digest(b"hold-policy"),
            verdict: DecisionVerdict::Approved,
        },
    ));
    accept(log.append(
        meta(100, scope_a, 1, 2, 0, RetentionClass::Extended),
        RecordPayload::Charge {
            resource: ChargeResource::Storage,
            measured: 40,
            limit: 100,
        },
    ));
    accept(log.append_redacted(
        meta(101, scope_b, 1, 2, 0, RetentionClass::Standard),
        DataClass::Public,
        b"SCOPE_B_ONLY",
    ));
    assert_eq!(log.records()[0].retain_until, 110);
    assert_eq!(
        log.records()[2].retain_until,
        auxos_evidence_service::NO_EXPIRY
    );

    // Scoped queries enforce retention.
    assert_eq!(log.query(&QueryFilter::new(scope_a, 109)).len(), 4);
    assert_eq!(log.query(&QueryFilter::new(scope_a, 110)).len(), 3);
    assert_eq!(
        log.query(&QueryFilter::new(scope_a, 110).include_expired(true))
            .len(),
        4
    );
    assert_eq!(log.query(&QueryFilter::new(scope_b, 110)).len(), 1);
    assert_eq!(log.query(&QueryFilter::new(scope_a, 1_000_000)).len(), 1);
    assert_eq!(log.query(&QueryFilter::new(scope_b, 1_000_000)).len(), 0);

    // Scoped exports contain only retained records for the requested scope.
    let before_expiry = must_ok(log.export_scoped(scope_a, 109));
    assert_eq!(before_expiry.record_count, 4);
    assert!(contains(before_expiry.as_bytes(), b"SESSION_ONLY"));
    assert!(!contains(before_expiry.as_bytes(), b"SCOPE_B_ONLY"));
    assert_eq!(must_ok(before_expiry.verify(&KEY)).scope, scope_a);

    let exported = must_ok(log.export_scoped(scope_a, 110));
    assert_eq!(exported.record_count, 3);
    assert!(!contains(exported.as_bytes(), b"SESSION_ONLY"));
    assert!(!contains(exported.as_bytes(), b"SCOPE_B_ONLY"));
    let header = must_ok(verify_export(&exported, &KEY));
    assert_eq!(header.scope, scope_a);
    assert_eq!(header.exported_at, 110);
    assert_eq!(header.record_count, 3);

    let scope_b_export = must_ok(log.export_scoped(scope_b, 110));
    assert_eq!(scope_b_export.record_count, 1);
    assert!(contains(scope_b_export.as_bytes(), b"SCOPE_B_ONLY"));
    assert!(!contains(scope_b_export.as_bytes(), b"SESSION_ONLY"));
    assert_eq!(must_ok(scope_b_export.verify(&KEY)).scope, scope_b);

    // Export tampering, metadata mismatch, truncation, and wrong keys are rejected.
    let mut tampered = exported.clone();
    tampered.bytes[60] ^= 1;
    assert_eq!(
        must_err(tampered.verify(&KEY)),
        EvidenceError::ExportMacMismatch
    );
    let mut wrong_metadata = exported.clone();
    wrong_metadata.scope = scope_b;
    assert_eq!(
        must_err(wrong_metadata.verify(&KEY)),
        EvidenceError::ExportMetadataMismatch
    );
    let mut short = exported.clone();
    short.len = 8;
    assert_eq!(must_err(short.verify(&KEY)), EvidenceError::ExportMalformed);
    assert_eq!(
        must_err(exported.verify(&OTHER_KEY)),
        EvidenceError::ExportMacMismatch
    );

    // Purge expires only the session record and writes a keyed tombstone receipt.
    let purge = must_ok(log.purge_expired(110));
    assert_eq!(purge.purged, 1);
    assert_eq!(purge.already_purged, 0);
    assert_eq!(purge.legal_holds_retained, 1);
    assert_eq!(purge.active_remaining, 4);
    assert_eq!(log.records()[0].tag(), RecordTag::Purged);
    let report = must_ok(log.verify());
    assert_eq!(report.purged_records, 1);
    assert_eq!(report.records, 5);
    assert_eq!(report.anchored_records, 4);
    assert_eq!(report.unanchored_records, 1);

    let again = must_ok(log.purge_expired(110));
    assert_eq!(again.purged, 0);
    assert_eq!(again.already_purged, 1);
    assert_eq!(again.active_remaining, 4);

    // Purged records are excluded by default, visible only with include_purged.
    assert_eq!(log.query(&QueryFilter::new(scope_a, 110)).len(), 3);
    let with_purged = log.query(&QueryFilter::new(scope_a, 110).include_purged(true));
    assert_eq!(with_purged.len(), 4);
    assert!(with_purged.iter().any(|record| record.is_purged()));
    let purged_export = must_ok(log.export_scoped(scope_a, 110));
    assert_eq!(purged_export.record_count, 3);
    assert_eq!(must_ok(purged_export.verify(&KEY)).record_count, 3);

    // Later purge removes the expired standard record but keeps the legal hold.
    let later = must_ok(log.purge_expired(200));
    assert_eq!(later.purged, 1);
    assert_eq!(later.already_purged, 1);
    assert_eq!(later.legal_holds_retained, 1);
    assert_eq!(later.active_remaining, 3);
    assert_eq!(must_ok(log.verify()).purged_records, 2);
    let late_export = must_ok(log.export_scoped(scope_a, 200));
    assert_eq!(late_export.record_count, 2);
    assert_eq!(must_ok(late_export.verify(&KEY)).record_count, 2);

    // Tampering a purge receipt or forging a purge payload is detected.
    let mut broken_receipt = log.records().to_vec();
    broken_receipt[0].purge_receipt[0] ^= 1;
    assert_eq!(
        must_err(verify_history(&broken_receipt, log.checkpoints(), &KEY)),
        EvidenceError::InvalidPurgeReceipt { seq: 1 }
    );
    let mut forged_purge = log.records().to_vec();
    forged_purge[2].payload = RecordPayload::Purged {
        original: RecordTag::Decision,
        purged_at: 150,
    };
    forged_purge[2].purge_receipt = ZERO_DIGEST;
    assert_eq!(
        must_err(verify_history(&forged_purge, log.checkpoints(), &KEY)),
        EvidenceError::InvalidPurgeReceipt { seq: 3 }
    );

    // Retention overflow is rejected instead of wrapping.
    let overflowing = RetentionPolicy {
        session_ttl: u64::MAX,
        ..RetentionPolicy::default()
    };
    let mut overflow_log = must_ok(EvidenceLog::with_policies(
        KEY,
        overflowing,
        RedactionPolicy::default(),
    ));
    assert_eq!(
        must_err(overflow_log.append(
            meta(1, scope(1, 1), 1, 2, 0, RetentionClass::Session),
            RecordPayload::Charge {
                resource: ChargeResource::Cpu,
                measured: 1,
                limit: 2,
            }
        )),
        EvidenceError::RetentionOverflow
    );
}

#[test]
fn bounded_capacity_and_export_limits_are_enforced() {
    let mut log = EvidenceLog::new(KEY);
    let target = scope(9, 1);
    for index in 0..MAX_RECORDS {
        accept(log.append(
            meta(
                1_000 + index as u64,
                target,
                1,
                2,
                0,
                RetentionClass::Standard,
            ),
            RecordPayload::ResultRef {
                result_id: index as u32,
                digest: digest(&[index as u8]),
                bytes: 1,
            },
        ));
    }
    assert_eq!(log.records().len(), MAX_RECORDS);
    assert_eq!(
        must_err(log.append(
            meta(2_000, target, 1, 2, 0, RetentionClass::Standard),
            RecordPayload::Charge {
                resource: ChargeResource::Cpu,
                measured: 1,
                limit: 2,
            }
        )),
        EvidenceError::RecordLimit
    );
    assert_eq!(
        must_err(log.export_scoped(target, 2_000)),
        EvidenceError::ExportTooLarge
    );
    let report = must_ok(log.verify());
    assert_eq!(report.records as usize, MAX_RECORDS);
    assert_eq!(report.anchored_records as usize, MAX_RECORDS);
    assert_eq!(MAX_EXPORT_RECORDS * 2, 32);
}

#[test]
fn audit_release2_drill() {
    // 1. Capture a scoped external fixture with decisions, model version, result, charges,
    //    redacted secret/payload fields, and an unrelated scope record.
    let mut log = EvidenceLog::new(KEY);
    let scope_a = scope(1, 7);
    let scope_b = scope(2, 3);
    let standard = RetentionClass::Standard;
    let fixture_digest = digest(b"external-fixture:report");
    let effect_digest = digest(b"effect-delivered");
    accept(log.append(
        meta(100, scope_a, 42, 9, 77, standard),
        RecordPayload::Decision {
            proposal_digest: digest(b"proposal"),
            policy_digest: digest(b"policy"),
            verdict: DecisionVerdict::Approved,
        },
    ));
    accept(log.append(
        meta(101, scope_a, 42, 9, 77, standard),
        RecordPayload::ModelVersion {
            model_id: 3,
            version: 2,
            weights_digest: digest(b"model-weights"),
        },
    ));
    accept(log.append(
        meta(102, scope_a, 42, 9, 77, standard),
        RecordPayload::ExternalEffect {
            fixture_digest,
            effect_digest,
            outcome: EffectOutcome::Succeeded,
        },
    ));
    accept(log.append(
        meta(103, scope_a, 42, 9, 77, standard),
        RecordPayload::ResultRef {
            result_id: 11,
            digest: digest(b"result-bytes"),
            bytes: 512,
        },
    ));
    accept(log.append(
        meta(104, scope_a, 42, 9, 77, standard),
        RecordPayload::Charge {
            resource: ChargeResource::Cpu,
            measured: 1_200,
            limit: 2_000,
        },
    ));
    accept(log.append(
        meta(105, scope_a, 42, 9, 77, standard),
        RecordPayload::Charge {
            resource: ChargeResource::Memory,
            measured: 64,
            limit: 256,
        },
    ));
    accept(log.append_redacted(
        meta(106, scope_b, 42, 9, 0, standard),
        DataClass::Public,
        b"SCOPE_B_ONLY",
    ));
    let raw_secret = b"Bearer sk-live-RAW-SECRET-0123456789";
    let raw_payload = b"RAW_TOOL_PAYLOAD: {\"body\":\"not-for-default-logs\"}";
    accept(log.append_redacted(
        meta(107, scope_a, 42, 9, 0, standard),
        DataClass::Secret,
        raw_secret,
    ));
    accept(log.append_redacted(
        meta(108, scope_a, 42, 9, 0, standard),
        DataClass::Payload,
        raw_payload,
    ));
    let tail_checkpoint = must_ok(log.create_checkpoint(109));
    assert_eq!(tail_checkpoint.count, 9);

    // 2. Trace the external fixture to its grant and operator.
    let trace: FixtureTrace = must_ok(log.trace_fixture(77, 110));
    assert_eq!(trace.grant, 42);
    assert_eq!(trace.operator, 9);
    assert_eq!(trace.fixture_digest, fixture_digest);
    assert_eq!(trace.effect_digest, effect_digest);
    assert_eq!(trace.effect_outcome, Some(EffectOutcome::Succeeded));
    assert_eq!(trace.decision, Some(DecisionVerdict::Approved));
    assert_eq!(
        trace.model,
        Some(ModelVersionRef {
            model_id: 3,
            version: 2,
            digest: digest(b"model-weights"),
        })
    );
    assert_eq!(
        trace.result,
        Some(ResultReference {
            result_id: 11,
            digest: digest(b"result-bytes"),
            bytes: 512,
        })
    );
    assert_eq!(trace.measured_charges, 1_264);
    assert_eq!(trace.record_count, 6);

    // 3. Anchored history detects tampering, missing records, and reordering.
    let clean = must_ok(log.verify());
    assert_eq!(clean.records, 9);
    assert_eq!(clean.anchored_records, 9);
    assert_eq!(clean.unanchored_records, 0);
    assert_eq!(clean.checkpoints, 3);

    let mut tampered = log.records().to_vec();
    match &mut tampered[4].payload {
        RecordPayload::Charge { measured, .. } => *measured += 1,
        _ => unreachable!(),
    }
    assert_eq!(
        must_err(verify_history(&tampered, log.checkpoints(), &KEY)),
        EvidenceError::PayloadMismatch { seq: 5 }
    );

    let mut missing = log.records().to_vec();
    let _ = missing.remove(2);
    assert_eq!(
        must_err(verify_history(&missing, log.checkpoints(), &KEY)),
        EvidenceError::NonContiguousSequence {
            expected: 3,
            found: 4,
        }
    );

    let mut rehashed = log.records().to_vec();
    let _ = rehashed.remove(2);
    let mut prev = ZERO_DIGEST;
    for (index, record) in rehashed.iter_mut().enumerate() {
        record.seq = index as u64 + 1;
        record.prev_hash = prev;
        record.record_hash = compute_record_hash(record);
        prev = record.record_hash;
    }
    let anchored_error = must_err(verify_history(&rehashed, log.checkpoints(), &KEY));
    assert!(matches!(
        anchored_error,
        EvidenceError::CheckpointHeadMismatch { .. }
            | EvidenceError::CheckpointRootMismatch { .. }
            | EvidenceError::CheckpointOutOfRange { .. }
    ));

    let mut reordered = log.records().to_vec();
    reordered.swap(2, 3);
    assert_eq!(
        must_err(verify_history(&reordered, log.checkpoints(), &KEY)),
        EvidenceError::NonContiguousSequence {
            expected: 3,
            found: 4,
        }
    );

    // 4. Secrets and payloads never reach default logs, Debug output, or exports.
    let display = format!("{log}");
    let debug = format!("{log:?}");
    let mut rendered = [0u8; 4096];
    let used = must_ok(log.render_redacted(110, &mut rendered));
    let rendered = &rendered[..used];
    let export_a = must_ok(log.export_scoped(scope_a, 110));
    let export_b = must_ok(log.export_scoped(scope_b, 110));
    for surface in [
        display.as_bytes(),
        debug.as_bytes(),
        rendered,
        export_a.as_bytes(),
        export_b.as_bytes(),
    ] {
        assert!(!contains(surface, raw_secret));
        assert!(!contains(surface, raw_payload));
        assert!(!contains(surface, b"RAW-SECRET"));
        assert!(!contains(surface, b"RAW_TOOL_PAYLOAD"));
        assert!(!contains(surface, b"not-for-default-logs"));
    }
    assert!(contains(rendered, b"[redacted:secret"));
    assert!(contains(rendered, b"[redacted:payload"));
    assert!(contains(display.as_bytes(), b"[redacted:secret"));
    assert!(contains(display.as_bytes(), b"[redacted:payload"));

    // 5. Scoped export excludes scope B, is HMAC-sealed, and rejects tampering.
    assert_eq!(export_a.record_count, 8);
    assert!(!contains(export_a.as_bytes(), b"SCOPE_B_ONLY"));
    let header_a = must_ok(export_a.verify(&KEY));
    assert_eq!(header_a.scope, scope_a);
    assert_eq!(header_a.record_count, 8);
    assert_eq!(export_b.record_count, 1);
    assert!(contains(export_b.as_bytes(), b"SCOPE_B_ONLY"));
    assert_eq!(must_ok(export_b.verify(&KEY)).scope, scope_b);
    let mut altered = export_a.clone();
    altered.bytes[64] ^= 1;
    assert_eq!(
        must_err(altered.verify(&KEY)),
        EvidenceError::ExportMacMismatch
    );
    assert_eq!(log.query(&QueryFilter::new(scope_b, 110)).len(), 1);

    // 6. Retention filters queries/exports and purges with a signed tombstone.
    let policy = RetentionPolicy {
        session_ttl: 10,
        standard_ttl: 100,
        extended_ttl: 1_000,
    };
    let mut retained = must_ok(EvidenceLog::with_policies(
        KEY,
        policy,
        RedactionPolicy::default(),
    ));
    let target = scope(5, 1);
    accept(retained.append_redacted(
        meta(500, target, 7, 8, 0, RetentionClass::Session),
        DataClass::Public,
        b"EXPIRING_SESSION",
    ));
    accept(retained.append_redacted(
        meta(500, target, 7, 8, 0, RetentionClass::Standard),
        DataClass::Public,
        b"RETAINED_STANDARD",
    ));
    assert_eq!(retained.query(&QueryFilter::new(target, 510)).len(), 1);
    let kept = must_ok(retained.export_scoped(target, 510));
    assert_eq!(kept.record_count, 1);
    assert!(!contains(kept.as_bytes(), b"EXPIRING_SESSION"));
    assert!(contains(kept.as_bytes(), b"RETAINED_STANDARD"));
    let purge = must_ok(retained.purge_expired(510));
    assert_eq!(purge.purged, 1);
    assert_eq!(purge.active_remaining, 1);
    let retention_report = must_ok(retained.verify());
    assert_eq!(retention_report.purged_records, 1);
    assert_eq!(
        must_err(verify_history(
            &{
                let mut records = retained.records().to_vec();
                records[0].purge_receipt[0] ^= 1;
                records
            },
            retained.checkpoints(),
            &KEY,
        )),
        EvidenceError::InvalidPurgeReceipt { seq: 1 }
    );

    // 7. Bounded history and export capacities.
    assert_eq!(MAX_RECORDS, 32);
    assert_eq!(log.records().len(), 9);
    println!(
        "AUDIT_DRILL status=pass traced_fixture=1 grant_operator=1 fixture_records=9 anchored_records=9 checkpoints=3 tamper_detected=1 missing_record_detected=1 rehashed_delete_detected=1 reorder_detected=1 secret_redacted=1 payload_redacted=1 scoped_export=8 scope_b_records=1 export_mac_verified=1 retention_purged=1 purge_receipt_verified=1"
    );
}
