# AuxOS Release 1 — Verified Update, A/B Activation, and Offline Recovery (`services/update`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` fixed-capacity update service
implementing task **UPDATE** on top of `services/block`'s copy-on-write checksummed
manifest/root service and `services/identity`'s reviewed SHA-256 / HMAC-SHA256 / HKDF
primitives. Zero external crates; no production `unwrap`, `expect`, `panic`, or unsafe code.

## Software Scope (Read First)

This crate implements and verifies the **update policy, signed metadata, immutable A/B slot
bookkeeping, freshness/rollback/schema rules, and offline recovery logic in host software**
against a block-device trait and deterministic simulated disks.

- **Not verified here:** actual boot firmware activation on IO/hardware, UEFI/secure-boot
  measured boot, physical A/B partitions, flash power-cut behavior, NVMe driver integration,
  hardware root-of-trust key storage, or production release signing. Actual boot firmware
  activation on IO/hardware remains blocked on those dependencies (see below).
- **Signature model in this release:** metadata/component authenticity uses HMAC-SHA256
  (`AUXOS-UPDATE-METADATA-V1`) with a persisted keyring. Because HMAC is symmetric, the
  verification key on the device is test-signing material only. This exercises signature
  verification, key IDs, rotation, revocation, and freshness semantics; it is **not** a
  production asymmetric offline-signing scheme. Replace it with reviewed asymmetric
  signature verification before real devices are trusted.
- **Test-only fixture:** `fixtures/test_update_keys.json` is classified
  `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`. It contains deterministic offline test keys
  and must never be used for release signing or real devices.

## Behavior and Invariants

- **Signed release metadata**: `ReleaseMetadata` carries monotonic `version`,
  `metadata_serial`, `issued_at`, `expires_at`, `key_id`, `boot_abi`, schema fields
  (`schema_version`, `min_schema`, `max_schema`), and up to `MAX_COMPONENTS = 2` component
  descriptors with length and SHA-256 digest. Canonical fixed-width encoding
  (`METADATA_BYTES = 160`) is signed domain-separated under `AUXOS-UPDATE-METADATA-V1`.
  `sign_release` is the signer-side test/release helper; `stage_release` and
  `read_verified_component` verify.
- **Freshness**: install paths (`stage_release`, `activate_staged`) require
  `issued_at <= now < expires_at`, key state `Active`, `now` inside the key validity interval,
  `issued_at` inside the key interval, and a strictly increasing `metadata_serial` above the
  persisted freshness floor (enforced when staging; `activate_staged` verifies the staged
  serial still equals that persisted floor). Expired metadata returns `MetadataExpired`; future metadata
  returns `MetadataFromFuture`; reused/lower serials return `StaleMetadata`. Exact re-staging
  of the same signed metadata after an interrupted payload write resumes idempotently.
- **Immutable A/B slots**: slots `A` and `B` each have a monotonic `generation`, signed
  metadata/signature, timestamps, and status (`Empty`, `Staged`, `Active`, `Previous`).
  Staging always targets the slot that is not Active, publishes staging state first, then
  writes component payload entries (`10..=11` for A, `20..=21` for B). The active slot's
  metadata and payload entries are never overwritten while Active. Activation re-verifies
  signature, freshness, schema compatibility, and every component digest, then flips the
  Active/Previous pointers in a single checksummed state entry publish.
- **Verified boot**: `verified_boot` checks the Active slot's metadata policy, signature under
  non-revoked key rules, schema checkpoint compatibility, and payload digests. It returns
  `BootActive`, or `BootFallback` to a trusted, compatible Previous slot when Active fails, or
  `Recovery` with the failure reason. Boot verification of already-installed slots enforces
  signature/key trust (Active or Retired keys, never Revoked) and payload integrity but does
  not depend on metadata expiry or network access, so offline boot/recovery is possible.
- **Rollback rules and schema checkpoints**: `highest_activated_version` is a durable
  anti-rollback floor; staging/activating any version `<= floor` returns `RollbackRejected`.
  The only path to a lower version is `rollback_to_previous`, which requires the Previous slot
  to be lower-versioned than Active, signature/payload-valid under boot key rules, and
  compatible with the durable `SchemaCheckpoint`. `commit_schema_checkpoint` monotonically
  advances the data schema under the verified Active release (bounded by its declared
  `schema_version`, `min_schema`, `max_schema`); lower values return `CheckpointRegression`.
  Rollback to a slot whose `[min_schema, max_schema]` excludes the current checkpoint returns
  `IncompatibleRollback`. After a rollback, the previous slot is the higher-versioned slot, so
  a second rollback is rejected as `RollbackRejected`.
- **Signing-key rotation and revocation**: `rotate_signing_key(now, new_key, retire_at)`
  validates the new Active key, rejects duplicate IDs and full keyrings (`KeyringFull`),
  marks all prior Active keys `Retired` and clamps their `valid_until` to `retire_at`, and adds
  the new Active key in one atomic state publish. Retired keys still verify already-installed
  slots for boot/rollback but cannot authorize new installs (`SigningKeyRetired`). Revoked
  keys fail boot and installs (`SigningKeyRevoked`). Key records store redacted `Debug`.
- **Rejected versions never become active**: metadata/signature/freshness/serial/rollback/
  schema/payload failures occur before staging state or activation pointer changes. A staged
  update whose payload is corrupted or whose metadata expires before activation fails
  `activate_staged` and leaves Active unchanged; `offline_recover` discards unactivated
  staging.
- **Offline recovery**: `offline_recover` requires no clock/network. It discards unactivated
  `Staged` state, verifies Active, and if Active fails because of a revoked/untrusted signer,
  schema mismatch, or corrupt payload, attempts fallback to a verified schema-compatible
  `Previous` slot and persists the fallback. For `CorruptPayload`, it first clears the failed
  slot's payload entries (corrupt entries first, each as an empty checksummed entry) before
  publishing the fallback state, so a corrupt entry is not copied during the block service's
  copy-on-write publish; corrupt staged entries are cleared the same way before discarding
  staging. Because block publication verifies every copied entry, simultaneous corruption of
  multiple component entries cannot be batch-cleared and fails closed with
  `Device(CorruptMedia)`. Without a trusted fallback it returns `RecoveryRequired` and does
  not boot the rejected slot.
- **State/durability format**: `STATE_ENTRY_ID = 1` holds magic `AUXUPD01`, state schema `1`,
  payload length, fixed-width state payload (slots, keyring, floors, checkpoint), and a
  SHA-256 trailer. Unknown state schemas return `UnsupportedStateSchema`; corruption returns
  `CorruptState`. Slot payloads are separate checksummed block entries; block-layer publication
  uses its two flush boundaries, so a crash at any flush yields either the previous complete
  root or the next complete root, never a torn Active state.

### API Summary

| Item | Purpose |
| --- | --- |
| `UpdateService::format(device, &[KeyRecord])` | Format a fresh volume and publish empty state with initial keys (at least one Active). |
| `UpdateService::open(device)` | Mount block root, verify state envelope/checksum, validate state invariants. |
| `stage_release(&SignedRelease, &[&[u8]], now)` | Verify metadata/payloads and stage into inactive slot; idempotent resume for same signed metadata. |
| `activate_staged(now)` | Re-verify staged release/freshness/schema/payloads and atomically flip Active/Previous. |
| `rollback_to_previous(now)` | Compatible, lower-versioned rollback to trusted Previous slot. |
| `commit_schema_checkpoint(new_schema)` | Persist a monotonic schema checkpoint under verified Active release. |
| `rotate_signing_key(now, KeyRecord, retire_at)` | Add new Active key and retire prior Active keys. |
| `revoke_signing_key(key_id)` | Permanently mark a key Revoked. |
| `verified_boot()` | Return `BootDecision` (`BootActive`, `BootFallback`, `Recovery`). |
| `offline_recover()` | Discard staging / verify / fallback / clear corrupt entries without network. |
| `read_verified_component(slot, idx, out)` | Signature-verified component payload read. |
| `sign_release(secret, metadata)` / `verify_release_payloads` | Deterministic signer-side/test helper and payload digest verification. |
| Getters | `active_slot/version/metadata`, `previous_slot/version`, `staged_slot`, `slot_status`, `checkpoint`, `highest_*`, `key_count`, `key_state`. |

## Offline Fixture and Test-Key Scope

`fixtures/test_update_keys.json` carries keys `1..=3` (`0x11`, `0x22`, `0x33` byte fills) with
classification `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`; `verify_fixtures.py` validates the
label, key count/IDs, 64-hex-char length, non-zero and distinct secrets. Tests 4 and 5 are
generated in test constants solely to exercise keyring capacity; they are also test-only.

## Verification

```sh
rustfmt --edition 2024 services/update/src/lib.rs services/update/src/codec.rs services/update/tests/update_drill.rs
python3 -B services/update/verify_fixtures.py
cargo +stable clippy -p auxos-update-service --all-targets --offline -- -D warnings
cargo +stable test -p auxos-update-service --offline -- --nocapture
cargo +stable fmt -p auxos-update-service -- --check
```

The fixture check prints:

```
UPDATE_FIXTURE_CHECK status=pass classification=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION keys=3
```

The deterministic drill prints:

```
UPDATE_DRILL status=pass qualification=software_fixture physical_update=blocked crash_plans=16 crash_cases=16 activation_boundaries=4 stale_metadata=1 corrupt_payload=1 offline_recovery=1 key_rotation=1 compatible_rollback=1 rejected_rollback=1 rejected_version_never_active=1 fixture=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION
```

Coverage: full stage+activate crash matrix over all 8 flush boundaries (16 plans: before/after
each flush), explicit activation-only boundary mapping (old Active survives before the second
flush; new Active commits after the second flush), stale/expired/future metadata, corrupt
payload at staging and activation (first and second component entries), interrupted payload
write resume after reopen, offline fallback after active payload corruption (including second
component) and revoked active signer with persisted recovery and follow-up updates, key
rotation/retirement/revocation and keyring capacity with negative rotation validation,
compatible rollback before schema migration, backward-compatible rollback after migration,
rejected incompatible rollback, rejected downgrade, and rejected versions never
becoming active. `SimDisk` and crash plans live only in `tests/update_drill.rs`.

## Hardware / Physical Blockers

The following remain explicitly **not verified** in this workspace:

- Real boot firmware chain (UEFI/BIOS/secure boot) reading slot metadata, selecting A/B, and
  measuring the verified image. Physical A/B partition layout and bootloader activation
  handoff on hardware IO are unverified.
- Hardware power-cut rig validation at storage/device write boundaries (simulated flush
  boundaries only here); physical NAND/NVMe flush semantics, torn-sector behavior, and
  controller caches.
- Hardware-backed key storage / TPM / secure element for keyring sealing and trusted entropy;
  production asymmetric offline signing keys and certificate/root-key ceremony.
- Supervised native block driver integration, real device IO errors, and platform-specific
  rollback/recovery UI.
- Network transfer/supply-chain infrastructure for metadata delivery; offline fixtures only.

## Temporary Scaffolding / Removal Plan

- `SimDisk`, crash plans, corruption helpers, and test-key constants/fixture are test-only and
  are not compiled into the production library. On `IO`/`RECOVER` hardware bring-up, keep the
  deterministic `SimDisk` suite as a host regression harness and wire a real supervised
  `BlockDevice` for the device/VM path; replace simulated power-cut plans with the physical
  recovered-slot runner.
- Replace the symmetric HMAC-SHA256 test-key signing primitive with reviewed asymmetric
  signature verification and an offline root trust chain; remove the shared-secret keyring
  assumption and `fixtures/test_update_keys.json` from all shipped images. Keep canonical
  metadata encoding, key IDs/rotation states, freshness, rollback, schema checkpoint, and
  state envelope contracts stable or versioned.
- Bind `UpdateService` requests to capability-scoped IPC endpoints and hardware-backed key
  storage from `KEYS`/`IO`, and place actual firmware activation behind the protected boot
  chain. The `format` helper's destructive provisioning must remain an installer/recovery
  path, never an online service call.
- No privileged mocks, placeholder returns, or fault-injection hooks exist in production
  code; remove this README's software-scope caveats only after the hardware/firmware,
  asymmetric-signing, power-cut, and independent-review gates pass.
