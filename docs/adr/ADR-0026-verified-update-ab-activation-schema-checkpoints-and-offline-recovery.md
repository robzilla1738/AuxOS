# ADR-0026: Verified Update Service, A/B Activation, Schema Checkpoints, and Offline Recovery

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `UPDATE` (Release 1)
- **Owners**: Platform Update & Storage Services

## Problem

UPDATE requires verifiable release metadata, signature and freshness enforcement, atomic
A/B slot staging and activation, anti-rollback and schema compatibility rules, signing-key
rotation/revocation, and boot/recovery selection that works offline without a clock or
network. Physical boot firmware, hardware key storage, and power-cut hardware are not
available in this environment, so the policy and durability contracts must be proven
against deterministic software fixtures with blockers stated explicitly.

## Decision

1. **Signed metadata, freshness, and immutable A/B slots (`services/update`)**:
   - `ReleaseMetadata` carries monotonic version, metadata serial, issued/expiry
     timestamps, key id, boot ABI, schema bounds, and up to two component descriptors with
     lengths and SHA-256 digests, canonically encoded and HMAC-SHA256 signed with domain
     separation.
   - Staging/activation require valid signatures, active non-revoked keys, current key
     validity, freshness (`issued_at <= now < expires_at`, serial above the persisted
     floor), and payload digest checks. Slots `A` and `B` carry monotonic generations and
     status; staging targets the inactive slot, publishes staging state first, writes
     component payload entries without overwriting the active slot, and activation flips
     Active/Previous in one checksummed state publish.
   - Rejected metadata, rollback, schema, or payload failures occur before staging or
     activation changes, so rejected versions never become active. Exact re-staging of the
     same signed metadata after an interrupted payload write resumes idempotently.
2. **Verified boot, rollback, and schema checkpoints**:
   - `verified_boot` checks the active slot policy, key trust, schema compatibility, and
     payload digests, returning `BootActive`, `BootFallback` to a trusted compatible
     previous slot, or explicit `Recovery`. Already-installed slots verify signature/key
     trust (active or retired keys, never revoked) and payload integrity without requiring
     metadata expiry or network access.
   - `highest_activated_version` is a durable rollback floor; lower/equal installs are
     rejected. Only `rollback_to_previous` may move to a lower verified, trusted slot
     compatible with the durable `SchemaCheckpoint`; checkpoints advance monotonically
     under the verified active release and incompatible rollbacks fail closed.
   - `rotate_signing_key` atomically retires prior active keys and adds a new active key;
     retired keys can verify boot/rollback but not authorize new installs, and revoked keys
     fail closed. Key/debug output is redacted.
3. **Offline recovery**:
   - `offline_recover` needs no clock or network: discards unactivated staged state,
     verifies active, and on revoked/untrusted signer, schema mismatch, or corrupt payload
     falls back to a verified schema-compatible previous slot, clearing corrupted payload
     entries before publishing fallback so copy-on-write publication cannot copy corruption.
     Without a trusted fallback it returns `RecoveryRequired` rather than booting a rejected
     slot.
   - Durable state is a schema-versioned checksummed envelope at state entry 1 with
     separate checksummed payload entries; unknown state schemas and corruption fail
     explicitly. Crash tests cover all flush boundaries.
4. **Fixture keys and physical blockers**:
   - `fixtures/test_update_keys.json` is classified
     `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION` and checks key count, ids, and non-zero
     distinct secrets. HMAC-SHA256 with a persisted symmetric keyring is a test-signing
     model, not production asymmetric offline signing.
   - **Physical blockers**: no real boot firmware/UEFI secure-boot chain measuring or
     selecting A/B slots; no physical A/B partition layout, bootloader handoff, NAND/NVMe
     flush/torn-sector behavior, or power-cut rig; no TPM/secure-element key sealing,
     trusted entropy, hardware key storage, production asymmetric offline keys, or
     certificate/root-key ceremony; no supervised native block driver or network metadata
     delivery. Hardware/firmware/power-cut/independent-review gates remain open.

## Rejected Alternatives

- **Unsigned or freshness-free metadata**: Rejected; signature, active key state, time
  windows, serial floor, and payload digests are rechecked at stage and activation.
- **Writing the active slot during staging**: Rejected; immutable slots and single-publish
  Active/Previous swap preserve the previous bootable root across crash boundaries.
- **Allowing arbitrary downgrade/rollback**: Rejected; durable version floor and schema
  checkpoints gate rollback, with a specific trusted compatible `rollback_to_previous` path.
- **Booting a rejected active slot when recovery is possible**: Rejected; verified boot
  falls back to a verified compatible previous slot, and `offline_recover` cleans corrupt
  entries before publishing fallback.
- **Treating HMAC test keys or SimDisk crash plans as production signing/hardware**: Rejected;
  fixtures are labeled test-only and hardware blockers are documented.

## Invariant

- Signature, key trust/state, freshness, serial ordering, schema bounds, rollback floor,
  and every component payload digest are verified before accepting a stage or activation;
  failures leave the active slot and publication state unchanged.
- At any crash flush boundary the block root is either the complete previous root or the
  complete next root, never a torn active state; activation changes Active/Previous in one
  checksummed state publish.
- Offline recovery requires no clock/network, discards staging, clears corrupt entries
  before fallback publication, and returns `RecoveryRequired` when no trusted compatible
  fallback exists.

## Verification Method

- `python3 -B services/update/verify_fixtures.py` validates the test-key fixture
  classification and shape, printing
  `UPDATE_FIXTURE_CHECK status=pass classification=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION keys=3`.
- `cargo +stable fmt -p auxos-update-service --check`,
  `cargo +stable clippy -p auxos-update-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-update-service --offline --locked -- --nocapture`
  exercise the deterministic drill printing
  `UPDATE_DRILL status=pass qualification=software_fixture physical_update=blocked crash_plans=16 crash_cases=16 activation_boundaries=4 stale_metadata=1 corrupt_payload=1 offline_recovery=1 key_rotation=1 compatible_rollback=1 rejected_rollback=1 rejected_version_never_active=1 fixture=TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`.
- `./build/verify.py verify-update --out-dir target/verify-out/UPDATE` runs the pin-gated
  UPDATE verification suite (integration wiring in the root verifier).
- Hardware/firmware/power-cut and asymmetric-signing qualification remains blocked and
  unclaimed.

## Migration Trigger

When IO hardware and a verified boot chain exist: keep canonical metadata/schema/rollback/
state-envelope contracts and the deterministic `SimDisk` crash suite as host regressions,
replace HMAC test keys and fixtures with reviewed asymmetric offline verification and an
offline root trust chain under hardware/TPM key custody, and wire a supervised block device
plus firmware A/B activation behind the protected boot chain. Validate physical power cuts
across real flush boundaries and record hardware evidence only after those gates and
independent review pass.
