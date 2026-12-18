//! Regression coverage for independent review findings in the evidence service.

use auxos_evidence_service::{
    ChargeResource, DataClass, EvidenceError, EvidenceLog, Lineage, MAX_PUBLIC_TEXT, RecordMeta,
    RecordPayload, RecordTag, RedactedValue, RedactionPolicy, RetentionClass, RetentionPolicy,
    Scope, ZERO_DIGEST, compute_record_hash, redact,
};

const KEY: [u8; 32] = [0x5a; 32];

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn accept<T, E: core::fmt::Debug>(result: Result<T, E>) {
    let _ = must_ok(result);
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn scope(workspace: u32, task: u16) -> Scope {
    must_ok(Scope::new(workspace, task))
}

fn meta(tick: u64, scope: Scope, retention: RetentionClass) -> RecordMeta {
    RecordMeta::new(tick, scope, Lineage::new(1, 2, 0), retention)
}

fn charge(measured: u64) -> RecordPayload {
    RecordPayload::Charge {
        resource: ChargeResource::Cpu,
        measured,
        limit: 1_000,
    }
}

#[test]
fn ticks_are_non_decreasing_across_records_and_checkpoints() {
    let target = scope(1, 1);
    let standard = RetentionClass::Standard;
    let mut log = EvidenceLog::new(KEY);
    accept(log.append(meta(100, target, standard), charge(1)));
    let checkpoint = must_ok(log.create_checkpoint(500));
    assert_eq!(checkpoint.created_tick, 500);

    // Neither a record nor another checkpoint may move the service tick backwards.
    assert_eq!(
        must_err(log.append(meta(499, target, standard), charge(2))),
        EvidenceError::TickRegression
    );
    assert_eq!(log.records().len(), 1);
    assert_eq!(log.checkpoints().len(), 1);

    accept(log.append(meta(500, target, standard), charge(3)));
    assert_eq!(
        must_err(log.create_checkpoint(499)),
        EvidenceError::TickRegression
    );
    let second = must_ok(log.create_checkpoint(500));
    assert_eq!(second.count, 2);
    assert_eq!(second.created_tick, 500);

    // A rehashed chain with a decreasing record tick still violates the tick invariant.
    let mut records = log.records().to_vec();
    records[1].tick = 99;
    let mut prev = ZERO_DIGEST;
    for record in &mut records {
        record.prev_hash = prev;
        record.record_hash = compute_record_hash(record);
        prev = record.record_hash;
    }
    assert_eq!(
        must_err(auxos_evidence_service::verify_history(&records, &[], &KEY)),
        EvidenceError::TickRegression
    );
}

#[test]
fn direct_redacted_payloads_must_obey_the_log_policy() {
    let target = scope(1, 1);
    let standard = RetentionClass::Standard;
    let mut log = EvidenceLog::new(KEY);

    // Default policy public_text_limit is 24; a caller-supplied 32-byte value is rejected.
    let mut text = [0u8; MAX_PUBLIC_TEXT];
    for (index, byte) in text.iter_mut().enumerate() {
        *byte = b'a' + (index as u8 % 26);
    }
    let over_limit = RedactedValue {
        class: DataClass::Public,
        redacted: false,
        digest: ZERO_DIGEST,
        length: 0,
        text,
        text_len: MAX_PUBLIC_TEXT as u8,
    };
    assert_eq!(
        must_err(log.append(
            meta(1, target, standard),
            RecordPayload::Redacted { value: over_limit },
        )),
        EvidenceError::InvalidRedactedValue
    );
    assert!(log.records().is_empty());

    // A value redacted under a stricter policy is still safe to store.
    let strict = RedactionPolicy {
        include_digests: false,
        include_lengths: false,
        public_text_limit: 4,
    };
    let strict_public = must_ok(redact(&strict, DataClass::Public, b"abcdefgh"));
    accept(log.append(
        meta(2, target, standard),
        RecordPayload::Redacted {
            value: strict_public,
        },
    ));

    // A policy that excludes digests/lengths must not accept a value carrying them.
    let mut minimal = must_ok(EvidenceLog::with_policies(
        KEY,
        RetentionPolicy::default(),
        strict,
    ));
    let secret_with_metadata = must_ok(redact(
        &RedactionPolicy::default(),
        DataClass::Secret,
        b"s3cret",
    ));
    assert_eq!(
        must_err(minimal.append(
            meta(3, target, standard),
            RecordPayload::Redacted {
                value: secret_with_metadata,
            },
        )),
        EvidenceError::InvalidRedactedValue
    );
    let secret_without_metadata = must_ok(redact(&strict, DataClass::Secret, b"s3cret"));
    accept(minimal.append(
        meta(4, target, standard),
        RecordPayload::Redacted {
            value: secret_without_metadata,
        },
    ));
    let public_with_length = RedactedValue {
        class: DataClass::Public,
        redacted: false,
        digest: ZERO_DIGEST,
        length: 8,
        text: {
            let mut buffer = [0u8; MAX_PUBLIC_TEXT];
            buffer[..4].copy_from_slice(b"abcd");
            buffer
        },
        text_len: 4,
    };
    assert_eq!(
        must_err(minimal.append(
            meta(5, target, standard),
            RecordPayload::Redacted {
                value: public_with_length,
            },
        )),
        EvidenceError::InvalidRedactedValue
    );
    assert_eq!(minimal.records().len(), 1);
    assert_eq!(minimal.records()[0].tag(), RecordTag::Redacted);
}
