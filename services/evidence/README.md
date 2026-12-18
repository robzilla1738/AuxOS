# AuxOS Release 2 — Scoped Tamper-Evident Evidence (`services/evidence`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, fixed-capacity,
allocation-free evidence service implementing task **AUDIT**: capture scoped tamper-evident
decisions, model versions, result references, measured charges, and external fixture effects
with redaction, retention, and signed scoped export. The crate has no dependencies (not even
other workspace crates) and implements SHA-256 and HMAC-SHA256 internally.

## API

- **Setup**: `EvidenceLog::new(key)` uses `RetentionPolicy::default()` and
  `RedactionPolicy::default()`. `EvidenceLog::with_policies(key, retention, redaction)` validates
  the redaction policy. The 32-byte key is an HMAC-SHA256 test key for checkpoints, purge
  receipts, and export seals; it is never printed by `Debug`.
- **Scopes and lineage**: `Scope::new(workspace, task)` requires a nonzero workspace.
  `Lineage { grant, operator, fixture }` associates records with authorization and external
  fixture identifiers. `Decision` and `ExternalEffect` payloads require nonzero grant and
  operator (and fixture for external effects); other payloads may carry optional lineage.
- **Capture**: `append(RecordMeta, RecordPayload)` appends a chained record with monotonic
  ticks and returns its `seq` (starting at 1). Payloads cover `Decision`, `ModelVersion`,
  `ResultRef`, `Charge` (resource, measured amount, limit), `ExternalEffect`, and `Redacted`.
  `append_redacted(meta, DataClass, raw_bytes)` runs `redact(policy, class, raw)` and stores
  only the redacted value. Caller-supplied `RecordPayload::Purged` is rejected; direct
  `RecordPayload::Redacted` values must satisfy both the universal redaction invariants and
  the log's configured `RedactionPolicy` (public prefix limit and digest/length flags).
- **Redaction rules**: `DataClass::Secret` and `DataClass::Payload` are always stored redacted:
  no raw bytes, a zero text field, `redacted=true`, and (per policy) the SHA-256 digest and
  byte length. `DataClass::Public` keeps a bounded, sanitized printable ASCII prefix
  (`public_text_limit <= 32`, non-printable bytes replaced with `?`) plus optional digest/length.
  `RedactionPolicy::default()` includes digests and lengths, limit 24. Raw secret and payload
  bytes are never stored, rendered, exported, or shown in `Debug`.
- **Hash chain and anchors**: Every record stores `content_digest = hash_payload(payload)`,
  `prev_hash`, and `record_hash = compute_record_hash(record)` (domain-separated SHA-256 over
  seq, tick, scope, lineage, retention, deadline, content digest, prev hash). Every
  `ANCHOR_INTERVAL = 4` records an automatic `Checkpoint` is created over the Merkle root of
  all record hashes so far; `create_checkpoint(tick)` seals an explicit anchored tail.
  Checkpoints are signed with HMAC-SHA256 under the test key. `verify()` /
  `verify_history(records, checkpoints, key)` verify contiguous sequence numbers, previous-hash
  links, record hashes, payload content digests, redacted-value invariants, purge receipts,
  checkpoint range/order, head hash, Merkle root, and checkpoint MAC, returning an
  `IntegrityReport` with `anchored_records` and `unanchored_records`.
- **Scoped queries**: `QueryFilter::new(scope, now)` returns only records for that exact
  `(workspace, task)` scope, with optional fixture, grant, operator, and tag filters, and
  `include_expired` / `include_purged` switches. `ScopedRecords` is a bounded index view with
  `len`, `get`, and `iter`. Expired records are hidden by default; purged tombstones are hidden
  unless `include_purged` is set.
- **Fixture tracing**: `trace_fixture(fixture, now)` follows all retained, unpurged records for
  a fixture and returns `FixtureTrace` containing the fixture digest, owning `grant` and
  `operator`, latest decision verdict, model version, result reference, external effect
  outcome/digest, accumulated measured charges, and record count. Conflicting grant/operator
  lineage returns `ConflictingLineage`; missing grant/operator returns `MissingLineage`.
- **Retention and purge**: Records carry a `RetentionClass` (`Session`, `Standard`, `Extended`,
  `LegalHold`) and a checked-add `retain_until` deadline computed from `RetentionPolicy`
  (`LegalHold` uses `NO_EXPIRY`). `purge_expired(now)` replaces expired non-hold payloads with
  `Purged { original, purged_at }` while keeping `content_digest`, `record_hash`, and anchors
  intact, writes a keyed `purge_receipt = HMAC(key, domain || record_hash || original ||
  purged_at)`, and reports counts. A forged or altered tombstone fails verification.
- **Default logs**: `Display for EvidenceLog` and `render_redacted(now, &mut [u8])` emit active
  retained records with digests/lineage and `[redacted:secret]` / `[redacted:payload]`
  markers; no raw sensitive fields exist to leak.
- **Scoped signed export**: `export_scoped(scope, now)` serializes only that scope's active
  retained records in canonical binary form into an `ExportBundle` (`AUXEV001` header, version
  1, scope, export tick, record count, Merkle root of exported record hashes, records) sealed
  with HMAC-SHA256 over the bytes. `ExportBundle::verify(key)` / `verify_export(bundle, key)`
  checks MAC, header consistency with bundle metadata, record framing, and recomputed record
  Merkle root. Tampering bytes, metadata, root, or key returns an explicit error.

## Invariants

1. Record sequence numbers are contiguous from 1; `prev_hash` of sequence 1 is zero and each
   subsequent `prev_hash` equals the previous `record_hash`; every `record_hash` recomputes
   from immutable metadata and `content_digest`.
2. Active record payloads must match `content_digest`; redacted secret/payload values cannot
   contain text bytes; `Purged` payloads must have a valid HMAC purge receipt, and non-purged
   records must carry a zero receipt.
3. Every checkpoint covers a nonzero prefix of the visible history with strictly increasing
   counts, matching head record hash/seq, recomputed Merkle root, and a valid HMAC under the
   log key. Records after the last checkpoint are reported as `unanchored_records` (a bounded
   tail up to the next automatic/explicit anchor); records missing within an anchored prefix
   are detected by sequence/chain checks, checkpoint range, head/root mismatch, or MAC failure.
4. Record and checkpoint ticks are non-decreasing (including across checkpoint verification);
   retention deadlines use checked addition; purge never mutates immutable chain hashes;
   charge accumulation uses checked addition.
5. Secret and payload raw inputs are converted to `RedactedValue` before storage and never
   enter record fields, default rendering, `Debug` output, or exported bytes. Export bundles
   never contain expired, purged, or out-of-scope records.
6. Capacity is fixed and deterministic (`MAX_RECORDS = 32`, `MAX_CHECKPOINTS = 16`,
   `MAX_EXPORT_RECORDS = 16`, `MAX_EXPORT_BYTES = 8192`); limit errors leave state unchanged.

## Verification

```sh
cargo +stable fmt -p auxos-evidence-service --check
cargo +stable clippy -p auxos-evidence-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-evidence-service --offline --locked -- --nocapture
```

(No `verify-audit` subcommand is added to `build/verify.py` by this service-only change; the
cargo commands above are the verification contract until the task verifier is wired in.)

The contract drill prints:

```
AUDIT_DRILL status=pass traced_fixture=1 grant_operator=1 fixture_records=9 anchored_records=9 checkpoints=3 tamper_detected=1 missing_record_detected=1 rehashed_delete_detected=1 reorder_detected=1 secret_redacted=1 payload_redacted=1 scoped_export=8 scope_b_records=1 export_mac_verified=1 retention_purged=1 purge_receipt_verified=1
```

Tests cover SHA-256/HMAC reference vectors, fixture-to-grant/operator tracing, scoped query
isolation and filters, payload/metadata tamper detection, record deletion and reordering, an
attacker who renumbers and rehashes the chain without the key, anchored tail truncation,
checkpoint MAC/wrong-key rejection, raw secret/payload exclusion from default render, Debug,
and export bytes, redaction policy/invariant enforcement, retention expiry, legal-hold
preservation, purge receipt verification/forgery rejection, retention overflow, export
scope/sealing/tamper/wrong-key handling, and bounded capacity limits.

## Software Scope and Limitations

This is a deterministic bounded software model with an in-memory fixed-capacity log and a
caller-supplied HMAC test key. It provides real SHA-256/HMAC/Merkle computation over bounded
records; it is not a durable storage service, a hardware root of trust, or a production key
custody boundary. HMAC authenticity depends on the test key remaining secret; a holder of the
key can re-sign history. Deletion or modification of the unanchored tail after the last
checkpoint is reported via `unanchored_records` rather than cryptographically prevented;
callers should anchor the tail before export or persistence. Exports omit expired and purged
records by design, so they are scoped evidence views rather than full-history archives. No
external crates, allocation, threads, persistence, wall clock, or network calls are used.

## Temporary Scaffolding / Removal Plan

The fixed arrays, host drill tests, and in-memory log are Release 2 scaffolding around the
evidence policy contract. When `services/evidence` is wired to the supervised storage/service
infrastructure, retain the record encoding, hash-chain, Merkle checkpoint, HMAC purge receipt,
redaction, retention, and scoped export invariants while replacing the in-memory arrays with
durable service-owned storage and a hardware-backed or per-service sealed key; move periodic
anchoring and remote attestation of checkpoints into the supervisor/identity boundary. The
contract drill remains as the host regression oracle for tamper/missing-record detection,
lineage tracing, redaction, retention, and export verification.
