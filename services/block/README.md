# AuxOS Release 0 — Virtual Block Service (`services/block`)

`#![forbid(unsafe_code)]` `no_std` fixed-capacity implementation of task **BLOCK**
(Release 0): a read-only boot volume, a writable copy-on-write scratch block service,
checksummed SHA-256 manifests, and recoverable A/B root publication.

## On-Volume Format

- Sector size: 512 bytes.
- Layout: root slot 0 (bank 0), root slot 1 (bank 1), bank 0 (`MANIFEST_SECTORS=2` +
  `DATA_SECTORS=30`), bank 1 (same) = 66 sectors (one page of sectors per bank).
- Root header (512 bytes): magic `AUXRT001`, version 1, bank, sequence, manifest sector
  count (2), entry count, SHA-256 of the 1024-byte manifest, reserved zero bytes, and a
  trailing SHA-256 header checksum over bytes `0..480`.
- Manifest (1024 bytes / 2 sectors): magic `AUXOSMAN`, version 1, entry count, sequence,
  total data sectors, and up to `MAX_ENTRIES=8` entries `{id, offset_sectors, length,
  sha256}`. Every entry payload is SHA-256 addressed.
- Copy-on-write publication always writes the inactive bank, flushes boundary 1 (data +
  manifest), writes the inactive root slot, flushes boundary 2 (root commit), and only
  then returns a `WriteReceipt`. The active bank and root slot are never touched before
  the new root is durable; a returned receipt therefore acknowledges only durable data.

## API

| Item | Behavior |
| --- | --- |
| `BlockDevice` | `sector_count`, `read_sector`, `write_sector`, `flush` durability boundary. |
| `format_scratch` | Writes an empty sequence-1 manifest/root in bank 1 and flushes. |
| `mount_root` | Validates both root slots (header checksum, bank/slot match, manifest SHA-256, entry checksums/data SHA-256), selects the highest valid sequence, returns `CorruptMedia` explicitly if no slot is valid (or `Unformatted` if neither slot has root magic). |
| `BlockService::open` | Mounts scratch and binds service state; stale/partial roots from interrupted publishes fall back to the other complete root. |
| `BlockService::publish_entry` | Copies prior entries and new/updated entry into inactive bank, two flush boundaries, returns receipt after commit; bounded entries/bytes (`TooManyEntries`/`NoSpace`). |
| `BlockService::read_entry` | Reads an entry and re-verifies payload SHA-256; reports `CorruptMedia`, `NotFound`, `BufferTooSmall`. |
| `BlockService::verify_media` | Re-validates all mounted entry checksums. |
| `BootVolume::open` | Read-only view over the same checksummed format; reads/verifies entries, `BlockDevice::write_sector` always returns `ReadOnly`. |

## Verification Commands

```sh
# Unified pin-gated BLOCK verifier (fmt, clippy -D warnings, tests with crash drill)
./build/verify.py verify-block --out-dir target/verify-out/BLOCK

# Focused package checks
cargo +stable clippy -p auxos-block-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-block-service --offline --locked -- --nocapture
```

The crash drill test reports:

```
BLOCK_RECOVERY_DRILL status=pass flush_boundaries_tested=2 crash_plans=4 crash_cases=8 acknowledged_writes_retained=16
```

Coverage: every flush boundary (data/manifest flush and root/commit flush) is interrupted
both before completion and immediately after completion for both new-entry and update
publishes; recovered mounts always select a complete previous or next root, retain all
acknowledged entries, surface corrupt media explicitly (corrupt root, manifest, data,
both slots), and accept subsequent publications after recovery. Boot-volume read-only
enforcement and entry-count/capacity/buffer error paths are also checked.

## Temporary Scaffolding / Removal Plan

`SimDisk` lives only in `tests/block_recovery.rs`; production code is device-generic and
contains no fault-injection hooks. When `IO`/`UPDATE`/`STORE` provide real NVMe and
signed volume services, keep this crate's format and crash harness as the service model,
replace the virtual device with the supervised native block driver, and bind requests to
IPC endpoints and capability handles. The simulated disk and wall-clock-independent
fixtures remain permanent host regression tests.
