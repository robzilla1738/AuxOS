#![allow(clippy::expect_used)]

use auxos_accounting_service::Amounts;
use auxos_boot_handoff::sha256::Sha256;
use auxos_local_models::{
    CACHE_ENTRY_BYTES, LocalModelError, LocalModelService, SourceGrant, StreamControl, StreamStatus,
};
use auxos_memory_service::{FactKind, MemoryScope, MemoryService, NO_EXPIRY, Provenance, SaveRule};

const MANIFEST: &[u8] = include_bytes!("../fixtures/manifest.txt");
const WEIGHTS: &[u8] = include_bytes!("../fixtures/model_weights.bin");
const TOKENIZER: &[u8] = include_bytes!("../fixtures/tokenizer.bin");
const LICENSE: &[u8] = include_bytes!("../fixtures/license.txt");
const EVAL_SET: &[u8] = include_bytes!("../fixtures/evaluation_set.bin");
const EVAL_RESULTS: &[u8] = include_bytes!("../fixtures/evaluation_results.bin");
const TEST_KEY: [u8; 32] = [0xa5; 32];

fn limits() -> (Amounts, Amounts) {
    (
        Amounts::new(1000, 4096, 2048, 512),
        Amounts::new(50, 128, 64, 32),
    )
}

fn memory_and_grant() -> (MemoryService, SourceGrant, u32, u32) {
    let mut memory = MemoryService::new(1);
    let provenance = Provenance {
        author: b"alice",
        source: b"notes.txt",
        source_digest: Sha256::digest(b"notes.txt"),
    };
    let project = memory
        .put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"project",
            b"alpha gamma notes",
            provenance,
            NO_EXPIRY,
        )
        .expect("project fact");
    let secret = memory
        .put_fact(
            1,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"secret",
            b"beta secret",
            provenance,
            NO_EXPIRY,
        )
        .expect("secret fact");
    let other_workspace = memory
        .put_fact(
            2,
            MemoryScope::new(FactKind::ProjectFact, SaveRule::WorkspacePolicy),
            b"project",
            b"delta",
            provenance,
            NO_EXPIRY,
        )
        .expect("other workspace fact");
    let mut grant = SourceGrant::new(1).expect("grant");
    grant.allow(project).expect("allow project");
    (memory, grant, secret, other_workspace)
}

fn load_fixture(service: &mut LocalModelService) -> auxos_local_models::ModelIdentity {
    service
        .load_signed_model(
            MANIFEST,
            WEIGHTS,
            TOKENIZER,
            LICENSE,
            EVAL_SET,
            &TEST_KEY,
            &mut || false,
        )
        .expect("load signed model")
}

#[test]
fn signed_local_model_streams_offline_report_with_identity_eval_and_domain_caches() {
    let (memory, grant, secret, other_workspace) = memory_and_grant();
    let (total, recovery) = limits();
    let mut service = LocalModelService::new(total, recovery).expect("service");
    let identity = load_fixture(&mut service);
    assert_eq!(identity.model_id.as_str(), "auxos-local-cpu-fixture-v1");
    assert_eq!(identity.tokenizer_id.as_str(), "auxos-local-tokenizer-v1");
    assert_eq!(identity.runtime_id.as_str(), "auxos-local-cpu-runtime-v1");
    assert_eq!(
        identity.license_id.as_str(),
        "auxos-local-fixture-license-v1"
    );
    assert_eq!(
        identity.evaluation_set_id.as_str(),
        "auxos-local-fixed-eval-v1"
    );
    assert_eq!(identity.weights_sha256, Sha256::digest(WEIGHTS));
    assert_eq!(identity.tokenizer_sha256, Sha256::digest(TOKENIZER));
    assert_eq!(identity.license_sha256, Sha256::digest(LICENSE));
    assert_eq!(identity.evaluation_set_sha256, Sha256::digest(EVAL_SET));
    assert_eq!(
        identity.evaluation_results_sha256,
        Sha256::digest(EVAL_RESULTS)
    );
    assert!(service.model_loaded());
    assert_eq!(service.identity(), Some(identity));

    let reconciled = service.ledger_reconcile().expect("reconcile after load");
    assert_eq!(
        reconciled.root_charged.pinned,
        (WEIGHTS.len() + TOKENIZER.len()) as u64
    );
    assert_eq!(reconciled.root_reserved.pinned, 0);
    assert_eq!(reconciled.root_charged.cpu, 0);
    assert_eq!(reconciled.root_charged.cache, 0);
    assert!(reconciled.recovery_preserved);

    let evaluation = service
        .evaluate_fixed_set(&mut || false)
        .expect("fixed eval");
    assert_eq!(evaluation.cases, 5);
    assert_eq!(evaluation.passed, 5);
    assert!(evaluation.all_passed);
    assert!(evaluation.manifest_matched);
    assert_eq!(evaluation.results_sha256, Sha256::digest(EVAL_RESULTS));

    // Streaming emits every model token sequentially through the callback.
    let mut streamed = Vec::new();
    let stream = service
        .generate_stream(&memory, &grant, 7, &mut || false, &mut |event| {
            streamed.push((event.index, event.token_id, event.text.to_vec()));
            StreamControl::Continue
        })
        .expect("stream");
    assert_eq!(stream.status, StreamStatus::Completed);
    assert_eq!(stream.tokens_emitted, 10);
    assert_eq!(streamed.len(), 10);
    assert_eq!(streamed[0].0, 0);
    assert_eq!(streamed[9].0, 9);
    assert!(!stream.cached);
    assert!(stream.cache_stored);
    assert_eq!(stream.cpu_charged, 11);
    assert_eq!(service.cache_entries_used(), 1);

    let report = service
        .generate_offline_report(&memory, &grant, 7, &mut || false)
        .expect("offline report");
    assert_eq!(report.source_count, 1);
    assert_eq!(report.source_ids[0], grant.fact_ids()[0]);
    assert_eq!(
        report.source_value_digests[0],
        memory
            .get_fact(1, grant.fact_ids()[0])
            .expect("source fact")
            .value_digest
    );
    assert!(
        report.cached,
        "same domain and source must hit domain cache"
    );
    assert_eq!(
        report.output_str(),
        "report : local cpu summary sources alpha only granted verified"
    );
    assert!(!report.output_str().contains("beta"));
    assert!(!report.output_str().contains("secret"));
    assert!(!report.output_str().contains("delta"));
    assert_ne!(report.source_ids[0], secret);
    assert_ne!(report.source_ids[0], other_workspace);
    assert_eq!(report.tokens_emitted, 10);
    assert_eq!(report.evaluation.passed, 5);
    assert_eq!(report.output_sha256, stream.output_sha256);

    let mut rendered = [0u8; 1024];
    let rendered_len = report.render(&mut rendered).expect("render report");
    let rendered_text = core::str::from_utf8(&rendered[..rendered_len]).expect("utf8 report");
    assert!(rendered_text.contains("model_id=auxos-local-cpu-fixture-v1"));
    assert!(rendered_text.contains("tokenizer_id=auxos-local-tokenizer-v1"));
    assert!(rendered_text.contains("runtime_id=auxos-local-cpu-runtime-v1"));
    assert!(rendered_text.contains("license_id=auxos-local-fixture-license-v1"));
    assert!(rendered_text.contains("evaluation_set_id=auxos-local-fixed-eval-v1"));
    assert!(rendered_text.contains("domain=7"));
    assert!(rendered_text.contains("sources=1"));
    assert!(rendered_text.contains("eval_cases=5"));
    assert!(rendered_text.contains("eval_passed=5"));
    assert!(rendered_text.contains("eval_manifest_matched=1"));
    assert!(
        rendered_text.contains("report : local cpu summary sources alpha only granted verified")
    );
    assert!(!rendered_text.contains("beta secret"));
    assert!(!rendered_text.contains("delta"));

    // Same grant in a different privacy domain misses the cache and creates a separate entry.
    let other_domain = service
        .generate_offline_report(&memory, &grant, 8, &mut || false)
        .expect("other domain report");
    assert!(!other_domain.cached);
    assert_eq!(other_domain.output_sha256, report.output_sha256);
    assert_eq!(service.cache_entries_used(), 2);
    let reconciled = service.ledger_reconcile().expect("reconcile after cache");
    assert_eq!(reconciled.root_charged.cache, CACHE_ENTRY_BYTES * 2);
    assert_eq!(reconciled.root_charged.cpu, 22);
    assert!(reconciled.recovery_preserved);

    // Manual tools remain able to produce a non-model report while the model is loaded.
    let mut manual_buffer = [0u8; 256];
    let manual = service
        .manual_report(&memory, &grant, &mut manual_buffer)
        .expect("manual report");
    assert_eq!(manual.source_count, 1);
    assert!(manual_buffer[..].starts_with(b"manual_summary\n"));

    service.unload_model().expect("unload");
    assert!(!service.model_loaded());
    assert_eq!(service.cache_entries_used(), 0);
    let reconciled = service.ledger_reconcile().expect("reconcile after unload");
    assert_eq!(reconciled.root_charged.pinned, 0);
    assert_eq!(reconciled.root_charged.cache, 0);
    assert_eq!(reconciled.root_charged.cpu, 22);
    assert!(reconciled.recovery_preserved);
}

#[test]
fn failed_model_loads_preserve_manual_tools_and_stream_cancel_releases_resources() {
    let (memory, grant, _, _) = memory_and_grant();
    let (total, recovery) = limits();

    // Cancellation after capacity reservation releases the pinned reservation.
    let mut cancelled = LocalModelService::new(total, recovery).expect("service");
    let result = cancelled.load_signed_model(
        MANIFEST,
        WEIGHTS,
        TOKENIZER,
        LICENSE,
        EVAL_SET,
        &TEST_KEY,
        &mut || true,
    );
    assert_eq!(result, Err(LocalModelError::Cancelled));
    assert!(!cancelled.model_loaded());
    let reconciled = cancelled.ledger_reconcile().expect("reconcile cancel load");
    assert_eq!(reconciled.root_charged.pinned, 0);
    assert_eq!(reconciled.root_reserved.pinned, 0);
    assert!(reconciled.recovery_preserved);
    let mut manual_buffer = [0u8; 256];
    assert!(
        cancelled
            .manual_report(&memory, &grant, &mut manual_buffer)
            .expect("manual after cancel load")
            .source_count
            == 1
    );

    // Signature tamper fails before reserving capacity.
    let mut tampered_manifest = MANIFEST.to_vec();
    if let Some(position) = tampered_manifest
        .windows(7)
        .position(|window| window == b"fixture")
    {
        tampered_manifest[position] = b'F';
    }
    let mut bad_sig = LocalModelService::new(total, recovery).expect("service");
    assert_eq!(
        bad_sig.load_signed_model(
            &tampered_manifest,
            WEIGHTS,
            TOKENIZER,
            LICENSE,
            EVAL_SET,
            &TEST_KEY,
            &mut || false,
        ),
        Err(LocalModelError::SignatureInvalid)
    );
    let reconciled = bad_sig.ledger_reconcile().expect("reconcile bad sig");
    assert_eq!(reconciled.root_charged, Amounts::zero());
    assert_eq!(reconciled.root_reserved, Amounts::zero());
    assert!(
        bad_sig
            .manual_report(&memory, &grant, &mut manual_buffer)
            .expect("manual after bad signature")
            .source_count
            == 1
    );

    // Tampered weight bytes fail hash check and release reserved pinned capacity.
    let mut tampered_weights = WEIGHTS.to_vec();
    if let Some(last) = tampered_weights.last_mut() {
        *last ^= 1;
    }
    let mut bad_weights = LocalModelService::new(total, recovery).expect("service");
    assert_eq!(
        bad_weights.load_signed_model(
            MANIFEST,
            &tampered_weights,
            TOKENIZER,
            LICENSE,
            EVAL_SET,
            &TEST_KEY,
            &mut || false,
        ),
        Err(LocalModelError::ArtifactHashMismatch("weights"))
    );
    let reconciled = bad_weights
        .ledger_reconcile()
        .expect("reconcile bad weights");
    assert_eq!(reconciled.root_charged, Amounts::zero());
    assert_eq!(reconciled.root_reserved, Amounts::zero());
    assert!(
        bad_weights
            .manual_report(&memory, &grant, &mut manual_buffer)
            .expect("manual after bad weights")
            .source_count
            == 1
    );

    // Tampered license and evaluation set also fail closed without leaking reservation.
    let mut tampered_license = LICENSE.to_vec();
    if let Some(first) = tampered_license.first_mut() {
        *first ^= 1;
    }
    let mut bad_license = LocalModelService::new(total, recovery).expect("service");
    assert_eq!(
        bad_license.load_signed_model(
            MANIFEST,
            WEIGHTS,
            TOKENIZER,
            &tampered_license,
            EVAL_SET,
            &TEST_KEY,
            &mut || false,
        ),
        Err(LocalModelError::ArtifactHashMismatch("license"))
    );
    assert_eq!(
        bad_license
            .ledger_reconcile()
            .expect("reconcile")
            .root_charged,
        Amounts::zero()
    );
    let mut tampered_eval = EVAL_SET.to_vec();
    if let Some(last) = tampered_eval.last_mut() {
        *last ^= 1;
    }
    let mut bad_eval = LocalModelService::new(total, recovery).expect("service");
    assert_eq!(
        bad_eval.load_signed_model(
            MANIFEST,
            WEIGHTS,
            TOKENIZER,
            LICENSE,
            &tampered_eval,
            &TEST_KEY,
            &mut || false,
        ),
        Err(LocalModelError::ArtifactHashMismatch("evaluation_set"))
    );
    assert_eq!(
        bad_eval
            .ledger_reconcile()
            .expect("reconcile")
            .root_reserved,
        Amounts::zero()
    );

    // Insufficient pinned budget fails load before parsing while manual tools remain usable.
    let mut tight = LocalModelService::new(Amounts::new(10, 10, 100, 10), Amounts::zero())
        .expect("tight service");
    assert_eq!(
        tight.load_signed_model(
            MANIFEST,
            WEIGHTS,
            TOKENIZER,
            LICENSE,
            EVAL_SET,
            &TEST_KEY,
            &mut || false,
        ),
        Err(LocalModelError::BudgetExceeded)
    );
    assert_eq!(
        tight
            .manual_report(&memory, &grant, &mut manual_buffer)
            .expect("manual after budget fail")
            .source_count,
        1
    );
    assert!(
        tight
            .ledger_reconcile()
            .expect("reconcile tight")
            .recovery_preserved
    );

    // Streaming cancellation releases unused CPU reservation and does not cache partial output.
    let mut service = LocalModelService::new(total, recovery).expect("service");
    let identity = load_fixture(&mut service);
    assert_eq!(identity.model_id.as_str(), "auxos-local-cpu-fixture-v1");
    let mut events = 0u32;
    let outcome = service
        .generate_stream(&memory, &grant, 9, &mut || false, &mut |_event| {
            events += 1;
            if events == 3 {
                StreamControl::Cancel
            } else {
                StreamControl::Continue
            }
        })
        .expect("cancelled stream");
    assert_eq!(outcome.status, StreamStatus::Cancelled);
    assert_eq!(outcome.tokens_emitted, 3);
    assert_eq!(outcome.cpu_charged, 3);
    assert!(!outcome.cached);
    assert!(!outcome.cache_stored);
    assert_eq!(service.cache_entries_used(), 0);
    let reconciled = service.ledger_reconcile().expect("reconcile stream cancel");
    assert_eq!(reconciled.root_charged.cpu, 3);
    assert_eq!(reconciled.root_reserved.cpu, 0);
    assert_eq!(reconciled.root_charged.cache, 0);
    assert!(reconciled.recovery_preserved);
    let _ = service
        .manual_report(&memory, &grant, &mut manual_buffer)
        .expect("manual after stream cancel");

    // Cancelling before the first step releases the entire CPU reservation.
    let outcome = service
        .generate_stream(&memory, &grant, 10, &mut || true, &mut |_event| {
            StreamControl::Continue
        })
        .expect("early cancel");
    assert_eq!(outcome.status, StreamStatus::Cancelled);
    assert_eq!(outcome.tokens_emitted, 0);
    assert_eq!(outcome.cpu_charged, 0);
    let reconciled = service.ledger_reconcile().expect("reconcile early cancel");
    assert_eq!(reconciled.root_charged.cpu, 3);
    assert_eq!(reconciled.root_reserved.cpu, 0);

    service.unload_model().expect("unload");
    let reconciled = service.ledger_reconcile().expect("reconcile unload");
    assert_eq!(reconciled.root_charged.pinned, 0);
    assert_eq!(reconciled.root_charged.cache, 0);
    assert_eq!(reconciled.root_charged.cpu, 3);
    assert_eq!(reconciled.root_reserved, Amounts::zero());
    assert!(reconciled.recovery_preserved);
    assert_eq!(
        service
            .manual_report(&memory, &grant, &mut manual_buffer)
            .expect("manual after unload")
            .source_count,
        1
    );
    println!(
        "LOCAL_DRILL status=pass signed_manifest=1 model_identity=1 tokenizer_identity=1 runtime_identity=1 license_identity=1 evaluation_set=5/5 streaming=1 cancellation_releases=1 domain_caches=2 offline_report=1 granted_sources_only=1 failed_load_manual_tools=1 budget_reconcile=1"
    );
}
