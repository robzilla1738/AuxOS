# AuxOS Release 2 — Signed Local CPU Model Service (`runtime/models`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity service
implementing task **LOCAL**: a signed local CPU fixture model with manifest identity and hash
verification, streaming generation with cooperative cancellation, privacy-domain caches,
a fixed evaluation set, offline reports restricted to granted memory sources, budget charges
through `services/accounting`, and manual tools that remain operational when model loading
fails.

## Fixture Model & Artifacts

The checked-in fixture under `fixtures/` is a deterministic quantized CPU transition model
(`model_weights.bin`, 16-token vocabulary, i16 transition matrix), a tokenizer
(`tokenizer.bin`), license (`license.txt`), fixed evaluation set/results
(`evaluation_set.bin`, `evaluation_results.bin`), and a canonical signed manifest
(`manifest.txt`). `tools/build_model_fixture.py --check` regenerates and byte-compares every
artifact. The manifest is signed with an explicit **test-only** HMAC-SHA256 key in the fixture
generator and pins SHA-256 identities for weights, tokenizer, runtime, license, evaluation
set, and evaluation results. This is a bounded fixture model for protocol/identity/budget/
cancellation verification, not production model weights; migration to real CPU transformer
weights/asymmetric signatures is recorded in ADR-0024.

## Behavior

- **Signed manifest + identities**: `load_signed_model` verifies canonical manifest lines,
  HMAC-SHA256 signature, runtime id/hash, weights/tokenizer/license/evaluation-set SHA-256,
  tokenizer structure, and fixed evaluation results before accepting the model.
- **Budgeted loading and cancellation**: model bytes are reserved from the `Pinned` bucket
  before artifact parsing; load cancellation or any hash/parse/evaluation failure releases the
  reservation. `unload_model` frees pinned capacity and all cache entries and reconciles.
- **Streaming + cancellation**: `generate_stream` streams token events, reserves CPU ticks for
  the bounded output, charges per model step, and releases remaining CPU reservation on
  cancellation or completion. Cancelled streams do not cache partial output.
- **Domain caches**: completed outputs are cached by `(privacy domain, granted source input
  digest)` in a bounded cache charged to the `Cache` bucket; identical inputs in different
  domains do not share entries; cache entries are released on unload.
- **Fixed evaluation set**: `evaluate_fixed_set` runs all 5 fixed prompts, checks exact
  expected token outputs, canonicalizes results (`AUXRES01`), and compares their SHA-256 to
  the signed manifest digest (`5/5`).
- **Offline report from granted sources**: `generate_offline_report` reads only fact IDs in
  an explicit `SourceGrant` workspace grant from `MemoryService`, carries source value digests
  into the report, runs the model, and renders a deterministic report containing model/
  tokenizer/runtime/license/evaluation identities, sources, output/output hash, cache status,
  and evaluation results. Ungranted facts and other workspaces are never included.
- **Manual tools**: `manual_report` does not depend on a loaded model and remains usable after
  bad signatures, tampered artifacts, insufficient budget, cancellation, or unload.

## Verification

```sh
./build/verify.py verify-local --out-dir target/verify-out/LOCAL
python3 -B runtime/models/tools/build_model_fixture.py --check
cargo +stable clippy -p auxos-local-models --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-local-models --offline --locked -- --nocapture
```

Prints:

```
LOCAL_DRILL status=pass signed_manifest=1 model_identity=1 tokenizer_identity=1 runtime_identity=1 license_identity=1 evaluation_set=5/5 streaming=1 cancellation_releases=1 domain_caches=2 offline_report=1 granted_sources_only=1 failed_load_manual_tools=1 budget_reconcile=1
```

## Temporary Scaffolding / Removal Plan

The CPU model is a tiny deterministic quantized transition fixture sufficient for LOCAL's
identity, streaming/cancellation, cache, evaluation, grant-only report, and budget contracts;
it is not a general transformer runtime or trained production model. Once a pinned real CPU
inference engine and asymmetric manifest signing keys are available, retain the
`LocalModelService` manifest/identity/stream/cache/budget/manual-tool interfaces, swap the
model loader/inference core behind them, and rerun the fixed evaluation set and contract tests.
