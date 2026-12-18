# AuxOS Release 1 — Encrypted Domain-Local Storage (`services/storage`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity encrypted
domain-local storage built over `services/block`'s copy-on-write checksummed block service
(implementing task **STORE**).

## Behavior

- **Durable manifest/state**: `STATE_ENTRY_ID = 1` holds a checksummed, versioned binary
  state record (`AUXST001`, schema `1`, length, payload, SHA-256 trailer). Every mutation
  publishes a complete new root through `BlockService::publish_entry` and its two flush
  boundaries; interrupted merges mount either the previous or next complete root, never a
  torn state, and recovery can continue committing.
- **Encrypted domain-local chunks**: each chunk is SHA-256 content-addressed and encrypted
  with a per-domain key derived by HKDF-SHA256 from the caller's 32-byte master key and the
  domain ID. Encryption is ChaCha20 + HMAC-SHA256 Encrypt-then-MAC with AAD binding domain
  and chunk ID, a unique nonce derived by HMAC-SHA256 over domain/chunk ID/per-domain
  counter, constant-time tag verification, and plaintext hash re-verification on read.
  Chunks are deduplicated only inside their own domain; cross-domain branches or object IDs
  return `DomainMismatch`. Wrong master keys fail closed with `DecryptionFailed`.
- **Stable IDs and atomic rename**: object IDs come from a monotonic persisted counter
  (`1..`), never change on rename, are preserved across clone/snapshot/restore and
  export/restore, and names resolve uniquely per branch. Rename atomically updates the
  branch manifest while keeping content/chunk references untouched.
- **Branches, clone, snapshot, restore, merge**: `create_branch`, `clone_branch`,
  `snapshot_branch`, `restore_snapshot`, and `merge_branch` operate on bounded fixed tables
  (`MAX_DOMAINS=3`, `MAX_CHUNKS=12`, `MAX_BRANCHES=4`, `MAX_SNAPSHOTS=4`, `MAX_OBJECTS=4`,
  `MAX_OBJECT_CHUNKS=3`, `MAX_CHUNK_BYTES=128`, `MAX_NAME_BYTES=16`). Clones preserve
  stable IDs while isolating later edits; merges add new objects and reject conflicting
  names/IDs/chunks with `MergeConflict` without mutating either branch.
- **Export/restore**: `export_branch` produces a self-contained checksummed blob with
  header/magic (`AUXEXP01`), schema version, source domain/branch, current nonce counter,
  manifest, and required encrypted chunk records. `restore_into_clean` validates schema,
  length, checksum, manifest invariants, chunk uniqueness/references, and authenticated
  chunks with the master key before publishing into an empty formatted target; it rejects
  non-empty targets (`TargetNotEmpty`), unsupported export schemas
  (`UnsupportedExportSchema`), corrupt blobs (`CorruptExport`), and wrong keys
  (`DecryptionFailed`).
- **Schema compatibility**: unknown state schemas return `UnsupportedSchema`; unknown
  export schemas return `UnsupportedExportSchema`; malformed/corrupt state records
  (magic, checksum, duplicate/invalid domains/chunks/branches/snapshots/objects,
  inconsistent next ID, out-of-bound references) return `CorruptStore`.
- **Persistence**: state is reloaded from the block root on `open`; stored IDs/content and
  counters continue across reopen.

## Verification

```sh
./build/verify.py verify-store --out-dir target/verify-out/STORE
cargo +stable clippy -p auxos-storage-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-storage-service --offline --locked -- --nocapture
```

Prints:

```
STORE_DRILL status=pass crash_plans=4 crash_cases=4 export_restore=1 stable_ids=1 atomic_rename=1 branch_clone=1 snapshot_restore=1 domain_isolation=1 schema_validation=1 encrypted_chunks=1
```

The drill runs across four interrupted-merge flush boundaries
(`BeforeFlush(1)`, `AfterFlush(1)`, `BeforeFlush(2)`, `AfterFlush(2)`), verifying the
previous root is mounted for the first three crash points and the next complete root for
the committed second flush, plus continued post-recovery commits.

## Temporary Scaffolding / Removal Plan

The fixed table caps and `SimDisk` crash harness live in tests; no test-only code is
compiled into the production library. On hardware-backed block/IO bring-up (`IO`,
`STORE` follow-up), keep the same state/export schema contract and known-answer crypto
paths while wiring `BlockDevice` to the supervised NVMe driver and sealing per-domain keys
with hardware-backed key storage from `KEYS`. When external reviewed crypto libraries are
blessed, replace the primitive dependency behind `auxos_identity_service::crypto` without
changing the storage wire schemas.
