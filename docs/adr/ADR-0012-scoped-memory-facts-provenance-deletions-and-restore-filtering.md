# ADR-0012: Scoped Durable Memory, Provenance/Correction History, Deletion Records, and Restore Filtering

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `MEM` (Release 2)
- **Owners**: Memory & User Data

## Problem

AuxOS must keep temporary context, saved preferences, project facts, and private notes
separate and workspace-scoped. Durable facts need source/author/provenance, expiry,
correction history, and derived retrieval indexes. Deletion must block retrieval
immediately, invalidate derived indexes, retain permanent deletion records, and filter
restored backups so deleted facts never become visible again while retained inaccessible
copies are reported separately.

## Decision

1. **Fixed-capacity facts with explicit scope and visible save rule**:
   - `MemoryScope` combines `FactKind` (`TemporaryContext`, `SavedPreference`,
     `ProjectFact`, `PrivateNote`) with an explicit visible `SaveRule`
     (`SessionOnly`, `ExplicitSave`, `WorkspacePolicy`, `OwnerConfirmed`); only matching
     pairs are accepted (`InvalidSaveRule`).
   - Facts carry stable monotonic `FactId`, `WorkspaceId`, key/value (bounded fixed
     arrays), provenance (`author`, `source`, 32-byte `source_digest`), SHA-256
     `value_digest`, created/updated/deleted ticks, expiry (`NO_EXPIRY` or absolute tick),
     revision, and up to two `CorrectionRecord`s (new revision, previous value digest,
     changed tick, editing author). `TemporaryContext` requires a finite future expiry.
2. **Workspace-scoped retrieval and derived token index**:
   - Every fact, index entry, lookup, correction, deletion, and retrieval is qualified by
     nonzero `WorkspaceId`; cross-workspace access returns `FactNotFound`/no results.
   - A bounded token-hash inverted index (`MAX_INDEX_ENTRIES=64`,
     `MAX_TOKENS_PER_FACT=16`, lowercase ASCII-alphanumeric tokens up to 32 bytes)
     supports all-token queries, optional `FactKind` filter, deterministic stable-ID
     order, and `BufferTooSmall` reporting. `rebuild_index()` reconstructs it
     deterministically from live facts.
3. **Editable facts, provenance, and monotonic expiry**:
   - `correct_fact` updates value/provenance/expiry/digest, appends correction history,
     removes old index entries and indexes new value tokens, and rejects full history
     (`HistoryLimitReached`), deleted facts (`FactDeleted`), expired facts
     (`FactExpired`), and cross-workspace IDs (`FactNotFound`).
   - `advance_clock` performs checked monotonic tick addition (`ClockOverflow`);
     retrieval/fetch/correction exclude or reject facts at/past expiry.
4. **Permanent deletion records and immediate invalidation**:
   - `delete_fact` removes index entries immediately, zeroes active fact content, marks
     the slot deleted (retrieval/correction return `FactDeleted`), and appends a
     `DeletionRecord{fact_id, workspace, kind, key_digest, deleted_at_tick}`. Deletion log
     capacity failure (`DeletionLimitReached`) fails before mutating so no unrecorded
     deletion is possible. `DeletionReport` exposes `retrieval_blocked` and invalidated
     index entry count.
5. **Backup/restore over `services/storage` with deletion filtering**:
   - `backup_to_storage` serializes each live non-deleted fact into a fixed 358-byte
     schema-versioned record (`AUXMEM01`, schema `1`) and writes it as one STORE object
     (`mem-0..mem-3`) into an empty branch; 4 facts use at most 12 chunks (the storage
     bound). STORE supplies encrypted chunks, checksummed manifests, crash-safe A/B
     publication, and portable export/clean-target restore.
   - `restore_from_storage` reads/validates every backup object (magic/schema/flags/
     lengths/zero tails/value digest/tick/revision/history consistency/tokenizability),
     reapplies the trusted `deletion_log` before exposing data, filters expired facts,
     copies tombstones into the restored service, preserves stable IDs above all seen and
     deleted IDs, rebuilds the derived index, rejects unknown schemas
     (`UnsupportedBackupSchema`), malformed records (`CorruptBackup`), oversized logs
     (`DeletionLogFull`), and returns `RestoreReport` with separate `restored_facts`,
     `filtered_deleted`, `filtered_expired`, and `retained_inaccessible_copies` counts.

## Rejected Alternatives

- **Workspace filtering only in queries**: Rejected; every index lookup, mutation, and
  deletion is workspace-qualified so a forged or cross-workspace ID cannot leak facts.
- **Hard-deleting without tombstones**: Rejected; backups/restores could resurrect deleted
  facts; permanent deletion records are reapplied before exposure.
- **Restoring deleted/expired backup facts but hiding them only in retrieval**: Rejected;
  filtered facts are not loaded into restored active state, index entries are rebuilt only
  for accessible facts, and retained backup copies are reported separately.
- **Storing backup facts as one opaque blob across STORE objects**: Rejected; one
  fixed-size schema-versioned fact per STORE object keeps restore validation per-fact,
  fits the storage bounds exactly, and preserves deletion filtering granularity.
- **Unversioned or non-canonical backup records**: Rejected; magic/schema/canonical zero
  tails/digests/ticks/history are validated before a fact is exposed.
- **Policy changes from retrieved memory**: Rejected; this service stores/retrieves facts
  only; plans/policy remain separate.

## Invariant

- No retrieval, fetch, correction, or index match crosses workspace boundaries.
- Deleted facts are never returned by retrieval/fetch/correction and are always blocked
  on restore from any backup containing them; expired facts are never exposed.
- Every restored accessible fact has a valid canonical record, valid value digest, rebuilt
  index entries, and a stable ID that cannot collide with any seen or deleted fact ID.
- Filtered backup copies remain counted separately from restored accessible facts.

## Verification Method

- `./build/verify.py verify-mem --out-dir target/verify-out/MEM`:
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`,
    and `cargo test -p auxos-memory-service --offline --locked -- --nocapture`.
  - `tests/memory_contract.rs` covers two workspaces, all four kinds/save rules,
    provenance, two corrections/history limit, expiry, index invalidation/rebuild,
    deletion tombstones/cross-workspace isolation, backup to STORE (4 facts = 12 chunks),
    export to a clean second STORE target, restore filtering with separate
    deleted/expired/retained counts, stable-ID non-reuse, corrupt/unsupported backup
    records, deletion-log bounds, and marker `MEM_DRILL status=pass ...`.
- `./build/verify.py verify-r0` includes MEM with the other task verifiers.

## Migration Trigger

Revisit this ADR when:
- Release 3+ hosted embeddings/derived indexes or active fact persistence are integrated;
  keep deletion/restore filtering and schema versioning while replacing the token index and
  in-memory active table behind the service contract.
- Memory needs larger values/facts, cross-workspace sharing grants, or collaborative
  correction provenance; add explicit schema versions, access checks, and migration
  fixtures rather than widening fixed fields silently.
- Backup snapshots/offline replicas/exports outside local control need lifecycle expiry
  tracking; extend the report/retention metadata while preserving separate retained
  inaccessible copy accounting.
