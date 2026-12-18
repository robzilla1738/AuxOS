# ADR-0029: Scoped Tamper-Evident Evidence — Hash Chain, Anchors, Redaction, Retention, and Signed Export

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `AUDIT` (Release 2)
- **Owners**: Evidence & Assurance Engineering

## Problem

AUDIT requires capturing scoped decisions, model versions, result references, measured
charges, and external fixture effects as tamper-evident history with provenance, redaction,
retention, and signed exports. Raw secrets and payloads must never leak into storage,
rendering, debug output, or exports; tampering, deletion, reordering, and forged tombstones
must be detectable; capacity and timing must be deterministic and bounded. The service has
no durable backing store or hardware key custody, so the tamper-evident policy model must
be verified offline and its scope limitations stated.

## Decision

1. **Scoped hash-chained log (`services/evidence`)**:
   - `EvidenceLog::new`/`with_policies` use a 32-byte HMAC-SHA256 test key (never printed by
     `Debug`) and redaction/retention policies. `Scope::new(workspace, task)` requires a
     non-zero workspace; `Lineage` associates grant, operator, and fixture identifiers.
     `append` chains records with monotonic ticks, contiguous sequence numbers from 1,
     `content_digest`, `prev_hash`, and `record_hash` computed with domain-separated SHA-256
     over immutable metadata. Payloads cover decisions, model versions, result refs,
     charges, external effects, and redacted values; caller-supplied `Purged` payloads are
     rejected.
   - Every `ANCHOR_INTERVAL = 4` records an automatic Merkle-root checkpoint; explicit
     `create_checkpoint(tick)` seals an anchored tail. Checkpoints carry HMAC-SHA256 MACs.
     `verify`/`verify_history` verify contiguous sequences, previous-hash links, record
     hashes, content digests, redacted invariants, purge receipts, checkpoint ordering,
     head hash, Merkle root, and MAC, reporting anchored vs unanchored counts.
2. **Redaction, retention, purge, and scoped export**:
   - `append_redacted` applies `RedactionPolicy` before storage. `Secret` and `Payload`
     classes are always stored with no raw text, `redacted=true`, and optional digest/length;
     `Public` keeps a bounded sanitized printable prefix. `Debug`, default rendering, and
     export paths never receive raw secret/payload bytes.
   - Records carry `RetentionClass` and checked-add `retain_until`. `purge_expired` replaces
     expired non-legal-hold payloads with `Purged { original, purged_at }` while preserving
     immutable chain hashes and anchors, writes a keyed HMAC purge receipt, and rejects
     forged/altered tombstones during verification.
   - `QueryFilter`/`ScopedRecords` isolate exact `(workspace, task)` scopes with fixture/
     grant/operator/tag filters and opt-in expired/purged visibility. `trace_fixture`
     follows retained unpurged fixture records and fails on conflicting or missing lineage.
   - `export_scoped` serializes only active retained records of one scope into canonical
     `AUXEV001` export bytes (header, version, scope, export tick, count, Merkle root,
     records) sealed with HMAC-SHA256; `verify_export` checks MAC, header/metadata
     consistency, framing, and recomputed Merkle root. Expired/purged/out-of-scope records
     never enter exports.
3. **Bounded software scope and limitations**:
   - In-memory fixed-capacity log (`MAX_RECORDS = 32`, `MAX_CHECKPOINTS = 16`,
     `MAX_EXPORT_RECORDS = 16`, `MAX_EXPORT_BYTES = 8192`), no external crates, no
     persistence, wall clock, threads, or network calls. Internal SHA-256/HMAC-SHA256 use a
     caller-supplied test key; this is not durable storage, a hardware root of trust, or
     production key custody.
   - Modification/deletion in the unanchored tail after the last checkpoint is reported via
     `unanchored_records`, not cryptographically prevented; callers should anchor before
     export/persistence. Exports are scoped active views, not full-history archives.

## Rejected Alternatives

- **Logging raw secrets/payloads and redacting only at render time**: Rejected; raw inputs
  are converted to redacted values before storage and cannot enter fields, debug output,
  rendering, or exports.
- **Unanchored linear hashes without checkpoints**: Rejected; periodic/explicit Merkle
  checkpoints with keyed MACs detect truncation/reordering/tampering within anchored prefixes.
- **Deleting expired records in place**: Rejected; purge preserves immutable chain hashes and
  anchors and requires a keyed, verifiable receipt.
- **Unscoped or unsealed exports**: Rejected; exports are exact-scope, exclude
  expired/purged records, and are HMAC-sealed with verified header/Merkle consistency.
- **Claiming durable/root-of-trust guarantees from the test key/in-memory log**: Rejected;
  software scope and unanchored-tail/custody limits are explicit.

## Invariant

- Sequence numbers are contiguous from 1; every previous-hash link, record hash, payload
  content digest, redacted-value invariant, purge receipt, checkpoint range/head/Merkle root,
  and MAC verifies; tamper/deletion/reorder/forgery fail closed.
- Secret and payload raw bytes never enter stored fields, default rendering, `Debug`, or
  exports; exports never include out-of-scope, expired, or purged records.
- Ticks are non-decreasing, deadlines and charge accumulation use checked arithmetic, and
  capacity-limit errors leave state unchanged.

## Verification Method

- `cargo +stable fmt -p auxos-evidence-service --check`,
  `cargo +stable clippy -p auxos-evidence-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-evidence-service --offline --locked -- --nocapture`
  exercise the contract drill printing
  `AUDIT_DRILL status=pass traced_fixture=1 grant_operator=1 fixture_records=9 anchored_records=9 checkpoints=3 tamper_detected=1 missing_record_detected=1 rehashed_delete_detected=1 reorder_detected=1 secret_redacted=1 payload_redacted=1 scoped_export=8 scope_b_records=1 export_mac_verified=1 retention_purged=1 purge_receipt_verified=1`.
- `./build/verify.py verify-audit --out-dir target/verify-out/AUDIT` runs the pin-gated
  AUDIT verification suite (integration wiring in the root verifier; the service README
  notes the service-only change did not itself edit `build/verify.py`).
- No durability, hardware root-of-trust, or production custody pass is claimed.

## Migration Trigger

When supervised durable service storage and hardware-backed/per-service sealed keys are
available: replace the in-memory arrays with durable service-owned storage and move
periodic anchoring and remote attestation into the supervisor/identity boundary while
retaining record encoding, hash chain, Merkle checkpoints, HMAC purge receipts, redaction,
retention, scoped export, and tamper-detection invariants. Keep the contract drill as the
host regression oracle.
