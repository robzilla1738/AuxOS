# AuxOS Release 2 — Scoped Durable Memory (`services/memory`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity memory service
implementing task **MEM**: scoped retrieval, editable facts with provenance and correction
history, expiry, derived retrieval indexes, permanent deletion records, and backup/restore
filtering over `services/storage`'s encrypted/authenticated backup branches.

## Memory Kinds and Visible Save Rules

Each fact carries a `MemoryScope` combining `FactKind` and an explicit, returned
`SaveRule`:

| `FactKind` | Required visible `SaveRule` | Notes |
| --- | --- | --- |
| `TemporaryContext` | `SessionOnly` | Requires a finite expiry; no-expiry is rejected. |
| `SavedPreference` | `ExplicitSave` | Durable preference with source/author/scope. |
| `ProjectFact` | `WorkspacePolicy` | Workspace-scoped project fact. |
| `PrivateNote` | `OwnerConfirmed` | Owner-confirmed private note. |

Mismatched scope/save-rule pairs return `InvalidSaveRule`. Facts also carry
`source`, `author`, `source_digest` (provenance), `value_digest`, created/updated ticks,
expiry (`NO_EXPIRY` or absolute tick), revisions, and bounded correction history (up to
two corrections) recording each new revision, previous value digest, changed tick, and
editing author.

## Behavior

- **Workspaces and scoped retrieval**: facts are keyed by `WorkspaceId` (nonzero). Every
  lookup, correction, deletion, retrieval query, and index entry is workspace-qualified;
  cross-workspace operations return `FactNotFound`/no results. Retrieval optionally filters
  by `FactKind`, matches ASCII-alphanumeric query tokens (all query tokens must match via
  the derived index), excludes expired facts at the current monotonic tick, and returns
  deterministic stable-ID order.
- **Editable facts and provenance**: `correct_fact` updates value, provenance, expiry, and
  digest, appends a `CorrectionRecord` capturing the replaced value digest/author/tick,
  invalidates old index tokens, indexes new tokens, and enforces the bounded history limit
  (`HistoryLimitReached`). Facts record maximum key/value/author/source/provenance lengths
  with explicit errors.
- **Expiry and monotonic clock**: `advance_clock` is checked-add monotonic (`ClockOverflow`
  on wrap); expired facts are hidden from retrieval, return `FactExpired` from `get_fact`
  and correction, and cannot be resurrected. Expiry must be in the future at write time.
- **Derived index**: a bounded token-hash inverted index (`MAX_INDEX_ENTRIES=64`,
  `MAX_TOKENS_PER_FACT=16`) backs retrieval. Correction invalidates the fact's old index
  entries and indexes the new value; deletion removes all entries immediately;
  `rebuild_index()` deterministically reconstructs the index from live facts.
- **Deletion records**: `delete_fact` immediately zeros active fact content, removes index
  entries, blocks `get_fact`/retrieval/correction (`FactDeleted`), appends a permanent
  `DeletionRecord` (fact ID, workspace, kind, SHA-256 key digest, deleted tick), and returns
  a `DeletionReport` with `retrieval_blocked=true` and invalidated index entry count.
- **Backup/restore via `services/storage`**: `backup_to_storage` writes one 358-byte
  schema-versioned (`AUXMEM01`, schema `1`) encrypted fact record per live fact as STORE
  objects (`mem-0..mem-3`) in an empty branch; four facts use exactly the storage capacity
  (4 objects × 3 chunks = 12 chunks). Export/restore uses STORE's authenticated chunk format
  and crash-safe manifests. `restore_from_storage` validates every record
  (magic/schema/flags/canonical lengths/zero tails/value digest/tick/history consistency),
  reapplies a caller-supplied trusted deletion log before exposing facts, filters expired
  facts, copies tombstones into the restored service, preserves stable IDs without reuse
  across seen/deleted IDs, rebuilds the derived index, and returns a `RestoreReport`.
  Retained copies in the backup branch are reported separately as
  `filtered_deleted`, `filtered_expired`, and `retained_inaccessible_copies` rather than
  loaded into accessible memory; unknown schemas return `UnsupportedBackupSchema` and
  malformed records return `CorruptBackup`.

## Verification

```sh
./build/verify.py verify-mem --out-dir target/verify-out/MEM
cargo +stable clippy -p auxos-memory-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-memory-service --offline --locked -- --nocapture
```

Prints:

```
MEM_DRILL status=pass workspaces=2 facts_created=4 corrections=2 deleted=1 expired=1 backup_objects=4 restored_facts=2 filtered_deleted=1 filtered_expired=1 retained_inaccessible_copies=2 deletion_records=1 index_rebuild=1 workspace_isolation=1
```

Tests exercise scoped retrieval across two workspaces, all four kinds/save rules,
provenance/correction history, two corrections, expiry, index invalidation/revalidation,
deletion tombstones, backup into STORE, export to a clean second STORE target, restore
filtering of the post-backup deletion and temporary expiry with separate retained-copy
counts, stable-ID non-reuse, and backup schema/corruption/deletion-log bounds.

## Temporary Scaffolding / Removal Plan

The fixed caps and in-memory STORE backup test harness are bounded Release 2 scaffolding;
no test-only code exists in production paths. On `MEM` follow-up/Release 3 integration with
hosted embedding indexes and durable service persistence, keep the deletion-log restore
filtering contract and schema versioning while replacing the token-hash index with the
reviewed embedding/index service and storing the active fact table through the supervised
storage service. Deletion must continue to invalidate derived indexes and reapply tombstones
before exposing any restored, snapshot, offline-replica, or exported copy.
