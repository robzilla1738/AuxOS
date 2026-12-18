# ADR-0024: Signed Local CPU Model Fixture, Streaming/Cancellation, Domain Caches, Fixed Evaluation, and Manual Fallback

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `LOCAL` (Release 2)
- **Owners**: Runtime Models & Local Inference

## Problem

LOCAL requires serving a signed local CPU model with streaming, cancellation, model and
tokenizer identity, domain-specific caches, and a fixed evaluation set. It must generate an
offline report from granted sources, release resources on cancellation, and leave manual tools
operational when model loading fails.

## Decision

1. **Signed deterministic local CPU fixture (`runtime/models`)**:
   - `tools/build_model_fixture.py` deterministically generates a quantized 16-token CPU
     transition model (`model_weights.bin`, i16 matrix), tokenizer (`tokenizer.bin`), license,
     5-case fixed evaluation set/results, and canonical `manifest.txt` signed with HMAC-SHA256
     using an explicit test-only fixture key (not production).
   - Manifest pins schema, model/tokenizer/runtime/license/evaluation-set IDs, SHA-256 hashes
     of weights/tokenizer/runtime identity/license/evaluation set/evaluation results, signature
     scheme, and signature. `load_signed_model` verifies the canonical signed body, HMAC
     constant-time, runtime identity, all artifact hashes, tokenizer structure, vocab match,
     and fixed evaluation results before accepting weights.
   - This is honestly documented as a bounded fixture model for protocol/identity/budget/
     cancellation verification, not production transformer weights; real-engine migration is
     the ADR migration trigger.
2. **Budgeted model lifecycle and cancellation**:
   - `LocalModelService` owns an `auxos-accounting-service::Ledger` with protected recovery
     reserve. Before loading/parsing artifacts it reserves `weights.len()+tokenizer.len()` in
     `Pinned`; any cancellation, signature/hash failure, parse error, or evaluation mismatch
     releases the reservation; successful load converts it to pinned charge.
   - `unload_model` releases pinned capacity and all cache charges. `generate_stream`
     reserves bounded CPU ticks, consumes one per model step, releases unused reservation on
     completion/cancel, and does not cache partial cancelled results.
3. **Streaming, identities, and domain-scoped caches**:
   - Model/tokenizer/runtime/license/evaluation-set identities are exposed as bounded
     `IdentityText`/hashes in `ModelIdentity` and repeated in every offline report.
   - Streaming emits sequential `TokenEvent`s to a sink; either the sink controls cancel or an
     external cancellation closure is checked between steps.
   - Completed outputs are cached in a bounded table keyed by `(privacy domain, granted source
     input digest)`; cache lookups replay tokens only within the same domain and each entry is
     charged `CACHE_ENTRY_BYTES` to the `Cache` bucket via the ledger.
4. **Fixed evaluation set and offline granted-source reports**:
   - `evaluate_fixed_set` runs all 5 fixed prompts, compares exact expected token sequences,
     serializes canonical `AUXRES01` results, and checks SHA-256 against signed manifest
     `evaluation_results_sha256` (5/5).
   - `generate_offline_report` accepts an explicit `SourceGrant` workspace + fact IDs, fetches
     only those facts through `MemoryService`, extracts source feature counts and value
     digests, runs streaming generation, verifies fixed evaluation, and renders canonical
     deterministic report bytes with identities, sources/digests, output/hash, cache state,
     and evaluation fields. Ungranted facts/cross-workspace IDs are never read.
5. **Manual fallback**:
   - `manual_report` reads granted memory facts and emits a deterministic manual summary
     without requiring a loaded model; all failed-load/cancel/unload tests assert it remains
     operational and ledger reconciliation stays consistent with recovery preserved.

## Rejected Alternatives

- **Unsigned or unverified weights/tokenizer/license/eval artifacts**: Rejected; manifests pin
  every identity and hash and signature verification fails closed before reservation.
- **Loading before reserving capacity**: Rejected; pinned capacity is reserved before artifact
  parsing and released on any load cancellation/failure.
- **Global unconscoped cache**: Rejected; caches are keyed by privacy domain plus source input
  digest so separate domains never reuse each other's entries.
- **Model-only reporting path with no fallback**: Rejected; failed load or cancellation must
  leave manual tools operational; `manual_report` is independent of model state.
- **Claiming production model quality/weights**: Rejected; fixture model is a deterministic
  quantized transition model and ADR/README state its limited scope and migration plan.

## Invariant

- Manifest signature, runtime identity, and all artifact hashes must match; any tamper fails
  closed and releases reserved pinned capacity.
- Successful load charges exactly `weights.len()+tokenizer.len()` pinned bytes; unload returns
  pinned/cache charges to zero; generation CPU reservations never leak and cancel only leaves
  consumed step charges with zero residual reservation.
- The fixed evaluation set stays 5/5 with canonical results digest equal to the signed
  manifest; reports include only explicitly granted workspace fact IDs/digests.
- Domain caches separate entries by domain and stay ledger-reconciled; manual tools remain
  operational after every failure/cancel/unload path.

## Verification Method

- `./build/verify.py verify-local --out-dir target/verify-out/LOCAL`:
  - `build_model_fixture.py --check` (deterministic artifact regeneration byte-compare).
  - `cargo fmt --check`, clippy `-D warnings` for `auxos-local-models`, `cargo test -p
    auxos-local-models --offline --locked -- --nocapture`.
  - `tests/local_contract.rs` checks signed load/identity/hashes/eval 5/5/streaming/offline
    report and granted-source exclusion, same-domain cache hit/cross-domain cache miss with
    ledger cache/CPU charges, cancellation-during-load reservation release, bad signature,
    tampered weights/license/eval hash failures, insufficient pinned budget, streaming cancel
    releasing unused reservation/no partial cache, unload release, manual tools after every
    failure, ledger reconciliation, and marker `LOCAL_DRILL status=pass signed_manifest=1
    model_identity=1 tokenizer_identity=1 runtime_identity=1 license_identity=1
    evaluation_set=5/5 streaming=1 cancellation_releases=1 domain_caches=2 offline_report=1
    granted_sources_only=1 failed_load_manual_tools=1 budget_reconcile=1`.
  - `verify-r0` includes LOCAL with other verifiers.

## Migration Trigger

Revisit when a pinned real CPU transformer/mixture-of-experts inference engine and asymmetric
manifest signing keys (from `services/identity` / release signing) are available: preserve the
service manifest/identity/stream/cancel/cache/budget/grant-report/manual-fallback interfaces,
swap the fixture model loader/inference kernel behind `LoadedModel`/`next_token`, keep the
fixed evaluation set mechanism with trained-model quality results, and re-run cancellation and
budget reconciliation tests.
