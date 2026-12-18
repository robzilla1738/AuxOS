# ADR-0011: Encrypted Domain-Local Storage, Copy-on-Write Durability, and Portable Export

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `STORE` (Release 1)
- **Owners**: Storage & Persistence

## Problem

AuxOS needs durable, domain-isolated encrypted storage on top of the recoverable block
service. It must preserve stable object IDs across rename/branch/clone/snapshot/restore,
survive interrupted merges without mounting torn state, support export to and restore from a
clean second target, and enforce schema compatibility and per-domain visibility with
reviewed primitives and bounded `no_std` state.

## Decision

1. **Single checksummed state entry over `BlockService`**:
   - `StorageService` stores all metadata in `STATE_ENTRY_ID = 1` as a versioned record
     (`AUXST001`, schema `1`, length, payload, SHA-256 trailer) and publishes every mutation
     by replacing that entry through `BlockService::publish_entry`'s A/B copy-on-write
     bank/root sequence with two flush boundaries.
   - Metadata contains bounded domains (`MAX_DOMAINS=3`), chunks (`MAX_CHUNKS=12`),
     branches (`MAX_BRANCHES=4`), snapshots (`MAX_SNAPSHOTS=4`), fixed-size manifests
     (`MAX_OBJECTS=4`, `MAX_OBJECT_CHUNKS=3`), and a monotonic `next_object_id`.
   - `open` reads and strictly validates the state; magic/checksum/structure/next-ID/ref
     violations map to `CorruptStore`, unknown state schema to `UnsupportedSchema`.
2. **Per-domain authenticated encryption**:
   - A per-domain key is derived with HKDF-SHA256 (`hkdf_extract` on a fixed storage salt
     and `hkdf_expand` with domain ID + `"domain-key"`) from the caller's 32-byte master
     key. Chunk encryption is ChaCha20 + HMAC-SHA256 Encrypt-then-MAC from
     `auxos_identity_service::crypto` with a 32-byte tag and constant-time compare.
   - Chunks are content-addressed by SHA-256, deduplicated within a domain, and encrypted
     with AAD binding domain and chunk ID. Nonces are 12-byte HMAC-SHA256 outputs over
     domain ID, chunk ID, and the persisted per-domain counter, avoiding nonce reuse even
     if counters align across restored/cloned stores while preserving a simple counter
     schema. Every read re-verifies the AEAD tag and plaintext SHA-256 before returning
     bytes; wrong keys/tampered ciphertext fail with `DecryptionFailed`.
   - Branches carry a domain ID; reads, renames, merges, snapshots, and restores reject
     cross-domain access with `DomainMismatch`. Chunk lookup is scoped by domain so
     identical plaintext in another domain is encrypted separately.
3. **Stable IDs, atomic rename, and manifests**:
   - `put_object` allocates monotonic IDs; `rename_object` changes only the name/name-length
     in the branch manifest; clone/snapshot/restore/export/restore preserve object IDs.
   - Manifest validation enforces unique non-zero object IDs, unique non-empty names
     (`MAX_NAME_BYTES=16`), bounded chunk counts, canonical zero tails, and referenced
     chunk existence in the same domain.
4. **Branches, snapshots, merges, and clean restore**:
   - `clone_branch` copies the manifest and isolates later mutations; `snapshot_branch`
     records a manifest with source branch; `restore_snapshot` restores within the snapshot's
     domain. `merge_branch` adds non-conflicting incoming objects and rejects conflicting
     IDs/names/chunks with `MergeConflict` before any commit.
   - `export_branch` emits `AUXEXP01`/schema `1`: domain, branch, nonce counter, manifest,
     required unique chunk records, and trailing SHA-256 checksum. `restore_into_clean`
     validates schema/length/checksum/manifest/chunk authentication under the master key
     and rejects any non-empty target (`TargetNotEmpty`).
5. **Schema compatibility policy**:
   - State and export schema versions are explicit constants (`STATE_SCHEMA_VERSION`,
     `EXPORT_SCHEMA_VERSION`), checked before payload acceptance; unknown values return
     `UnsupportedSchema`/`UnsupportedExportSchema` rather than guessing or silently
     migrating. Future migrations must add an explicit decoder path and keep prior fixtures.

## Rejected Alternatives

- **Plaintext chunks or metadata-only encryption**: Rejected; chunks are authenticated
  ciphertext under per-domain keys and never appear in plaintext on disk.
- **Store-wide key for all domains**: Rejected; per-domain HKDF keys plus domain AAD bind
  ciphertext to one domain and prevent cross-domain substitution.
- **Reusing a raw counter nonce across cloned/restored stores**: Rejected; including the
  content chunk ID in an HMAC-derived nonce prevents reuse when an exported snapshot is
  restored and both copies continue writing.
- **Mutable in-place state updates**: Rejected; every mutation publishes a new root via
  the block service's A/B banks and flush boundaries so interrupted merges cannot produce a
  torn root.
- **Allowing restore into arbitrary target**: Rejected; restore requires a clean target to
  avoid overwriting or merging into existing metadata; `TargetNotEmpty` is explicit.
- **Removing old state schemas by overwrite-only compatibility**: Rejected; schema
  versions are explicit and future migration is a deliberate, tested path.

## Invariant

- Any mount succeeds only if the selected root's state checksum and structural invariants
  hold; interrupted merges recover the previous or next complete root.
- No object is readable outside its branch's domain; decryption requires the correct master
  key, domain, nonce, AAD, and valid tag; object IDs are stable across rename, clone,
  snapshot, restore, export, and restore.
- A successful `restore_into_clean` leaves a target containing exactly the restored
  domain/branch state with stable IDs and verifiable chunks; failed validation leaves the
  clean target unmodified.

## Verification Method

- `./build/verify.py verify-store --out-dir target/verify-out/STORE`:
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`,
    and `cargo test -p auxos-storage-service --offline --locked -- --nocapture`.
  - Integration drill `tests/storage_recovery.rs` covers branch/clone/rename/snapshot/
    restore/domain visibility/reopen, four interrupted-merge flush boundaries, clean export
    restore, non-empty target rejection, wrong-key/tampered-ciphertext rejection, state and
    export schema compatibility/corruption checks, stable IDs, and absence of plaintext
    chunk bytes on disk; asserts marker `STORE_DRILL status=pass ...`.
- `./build/verify.py verify-r0` includes STORE with the other verifiers.

## Migration Trigger

Revisit this ADR when:
- `IO`/`STORE` follow-up integrates native NVMe/block devices and hardware-sealed key
  storage (`KEYS`), replacing the virtual `BlockDevice` and caller-supplied master key
  while keeping the state/export schemas and crypto conformance tests.
- A new state/export schema is needed (e.g., larger objects, garbage collection, live
  encryption rotation); add an explicit schema version decoder/migration and keep old
  fixtures/tests.
- External reviewed crypto libraries are blessed; swap the primitive calls behind the
  existing conformance tests and keep the wire formats versioned.
