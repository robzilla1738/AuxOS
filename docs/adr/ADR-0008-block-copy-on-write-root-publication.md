# ADR-0008: Read-Only Boot Volume, Copy-on-Write Scratch Blocks, and Recoverable Root Publication

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `BLOCK` (Release 0)
- **Owners**: Storage Service Architecture

## Problem

Release 0 needs a read-only boot volume, a writable scratch area, checksummed manifests,
and a root publication protocol that survives interruption at every flush boundary. A
crash before or during commit must leave either the previous or the next complete root
mountable, never a torn root; every acknowledged write must survive; and corrupt media
must be reported explicitly rather than silently mounted or returned as data.

## Decision

1. **Fixed-capacity checksummed format (`services/block`)**:
   - The crate is `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), no_std)]` with no
     heap, using `auxos-boot-handoff::sha256::Sha256` for all digests.
   - 512-byte sectors; two root slots (sector 0/1); two banks of 32 sectors each (2
     manifest sectors + 30 data sectors), total 66 sectors. A root header (`AUXRT001`,
     version 1, bank, sequence, manifest SHA-256, header checksum) points to a 1024-byte
     manifest (`AUXOSMAN`) listing up to 8 entries `{id, offset_sectors, length,
     sha256}` packed into the bank's data area.
   - `mount_root` validates root header checksum, slot/bank consistency, manifest
     SHA-256, manifest structure/uniqueness/bounds, and every entry payload SHA-256. It
     selects the highest-sequence valid root; if no slot is valid it returns
     `CorruptMedia` (or `Unformatted` when neither slot has magic).
2. **Copy-on-write A/B publication**:
   - `publish_entry` copies all existing entries (verifying their old checksums before
     copying) plus the new or updated entry into the inactive bank, writes the manifest,
     flushes (boundary 1: data+manifest durable), writes the inactive root slot, flushes
     (boundary 2: root durable), and only then updates in-memory state and returns a
     `WriteReceipt`. The active bank and root slot remain untouched until boundary 2.
   - Consequently every acknowledged write is in a committed root; a crash before or at
     boundary 2 leaves the previous committed root valid, while a crash after boundary 2
     leaves the next complete root valid and mountable. The next publication reuses the
     older bank only after the newer root is committed, so the last acknowledged root is
     never overwritten in place.
3. **Read-only boot volume**:
   - `BootVolume<D>` uses the same mount/read/verify format but exposes no mutating
     operation; its `BlockDevice` implementation rejects `write_sector` with
     `BlockError::ReadOnly` and keeps `flush` a no-op.
4. **Explicit failure behavior**:
   - `BlockService::read_entry` re-verifies payload SHA-256 after mount and returns
     `CorruptMedia`; `verify_media` validates every entry; bounded snapshots return
     `TooManyEntries`/`NoSpace`; missing IDs return `NotFound`; short buffers return
     `BufferTooSmall`; device bounds return `OutOfRange`; short/unformatted media returns
     `OutOfRange`/`Unformatted`.
5. **Crash-boundary verification**:
   - `tests/block_recovery.rs` defines a test-only simulated disk with durable/working
     sector images and injectable `BeforeFlush`/`AfterFlush` crash plans at flush counts
     1 and 2. It interrupts both new-entry and update publishes at all four crash plans,
     remounts from the durable image, requires a complete previous or next root with
     retained acknowledged entries, verifies corrupt root/manifest/data paths and valid
     previous-root fallback, and continues publishing after recovery.

## Rejected Alternatives

- **Single root sector updated in place**: Rejected; a torn root write would make the
  whole volume unmountable. Two root slots referencing separate banks keep a complete
  previous root valid until the new root commits.
- **Journaling payload updates over live data sectors**: Rejected for Release 0 because
  it requires a larger log/replay engine; fixed-snapshot copy-on-write banks fit the
  release bounds and make every flush boundary directly testable.
- **Detecting corruption lazily only on read**: Rejected; `mount_root` validates the
  root, manifest, and all entry payload checksums so a corrupt newest root falls back to
  the previous complete root, and returns `CorruptMedia` when neither is trustworthy.
- **Trusting sector magic alone as validity**: Rejected; magic can survive torn writes.
  Header checksums, manifest SHA-256, and payload SHA-256 must all validate.
- **Allowing writes through the boot volume API and enforcing policy elsewhere**:
  Rejected; the read-only boot wrapper returns `ReadOnly` at the block-device boundary.

## Invariant

- A `WriteReceipt` is returned only after both durability flushes succeed; acknowledged
  entries are members of a checksummed committed manifest and remain readable after any
  interruption at any later flush boundary.
- At every crash boundary, at least one of the two root slots either remains the previous
  complete root or becomes the next complete root; partial/torn roots never mount.
- Every mounted entry has valid root header checksum, matching manifest SHA-256, valid
  unique manifest entries within bank bounds, and matching payload SHA-256.
- The boot volume never mutates a sector (`ReadOnly`); corrupt media never returns stale
  or arbitrary bytes as a successful read.

## Verification Method

- `./build/verify.py verify-block --out-dir target/verify-out/BLOCK`
  - `cargo fmt`/`clippy -D warnings` for `auxos-block-service`.
  - `cargo test -p auxos-block-service -- --nocapture` runs 3 tests including the crash
    drill, printing and asserting
    `BLOCK_RECOVERY_DRILL status=pass flush_boundaries_tested=2 crash_plans=4
    crash_cases=8 acknowledged_writes_retained=16`.
  - Verifier asserts the drill summary line in the captured test log.
- `./build/verify.py verify-r0` reruns BLOCK with the Release 0 gate set.

## Migration Trigger

Revisit this ADR when:
- `STORE` (Release 1) needs domain-local encrypted chunks, branching/snapshots, and
  larger manifests beyond 8 entries/15 KiB; this format becomes the root metadata layer
  beneath chunk storage.
- `IO`/`UPDATE` introduce real NVMe devices, signed A/B boot images, and firmware
  flush/barrier guarantees; replace simulated disk flush semantics with device-verified
  cache flushes and power-cut testing.
- `RECOVER` (Release 1) expands the interruption suite from flush boundaries to 10,000
  seeded persistence/merge/update interruptions and physical power-cut rigs.
