# AuxOS Release 1 — Recovery Verification Suite (`verify/recovery`)

Deterministic, offline, Python 3 stdlib + Rust suite implementing roadmap task **RECOVER**
(Release 1): reproducible persistence, merge, export/restore, and A/B update interruption
drills across flush/activation boundaries.

## Scope

- **9,000 seeded power-loss scenarios against the real Rust services** via
  `rust_drill.rs`, compiled on demand in a temporary Cargo package with offline path
  dependencies to `services/block`, `services/storage`, and `services/memory`:
  - 4,000 `services/block` new-entry and in-place update publishes (including zero-length
    and multi-sector payloads).
  - 3,000 `services/storage` interrupted branch merges and interrupted
    `restore_into_clean` export restores.
  - 2,000 `services/memory` multi-object backup interruptions followed by
    deletion/expiry-filtered `restore_from_storage`.
- **1,000 seeded activation/rollback scenarios against a software A/B update model**
  (`model.py`): image staging, boot-metadata commit, boot confirmation, rollback, rollback
  floor, and follow-up updates. `services/update` exists in the workspace but is not
  integrated into this seeded Rust drill, so this is explicitly
  **`update_model=software_only services_update=not_integrated`**.
- Every scenario injects power loss **before, during, or after** flush/activation
  boundaries, with unflushed sectors either dropped, fully applied, or partially torn.
  Every scenario checks:
  - all previously acknowledged writes/objects/facts are retained;
  - the mounted root/state/image is the complete previous or next state (no partial root);
  - at least one complete bootable root/slot exists (no unbootable slot pair);
  - a follow-up commit/update succeeds after recovery.
- **Existing Rust regression suites** run offline for `auxos-block-service`,
  `auxos-storage-service`, and `auxos-memory-service` (8 tests, including the existing
  `BLOCK_RECOVERY_DRILL`, `STORE_DRILL`, and `MEM_DRILL` markers).
- **Explicit corrupt-media and rejection suite**: 19 corrupt-media/fallback cases and 6
  rejected-update cases verify that corrupt roots, manifests, data, storage state,
  exports, update images/metadata, wrong keys, non-empty targets, and stale/bad-signed/
  below-floor updates return explicit errors or complete fallbacks and never silently
  mount corrupt state or activate rejected versions.
- **8 physical power-interruption critical cases are recorded as BLOCKED**. There is no
  physical hardware in this environment, and this suite never claims a physical pass.

## Reproduction Commands

```sh
# Authoritative seeded drill (default: 10,000 scenarios, deterministic seed)
python3 -B verify/recovery/drill.py

# Optional smaller/deterministic verification run with a temp report
python3 -B verify/recovery/drill.py --scenarios 100 --seed 0x1234 \
  --report /tmp/auxos-recovery-report.json

# Unit + end-to-end tests
python3 -B -m unittest discover -s verify/recovery/tests -v

# Existing Rust service regressions directly
cargo +stable test -p auxos-block-service -p auxos-storage-service \
  -p auxos-memory-service --offline --locked -- --nocapture
```

The drill writes Cargo targets and the temporary Rust harness package under system temp
directories; it does not write generated artifacts into the repository. `--skip-rust` is
available for debugging Python model only, and reports
`RECOVER_DRILL status=incomplete_rust_skipped` rather than a pass.

## Summary Markers

The authoritative run prints deterministic single-line markers, including:

```text
RECOVER_RUST_DRILL status=pass scenarios=9000 ...
RECOVER_RUST_REGRESSION status=pass tests=8 block=pass storage=pass memory=pass update=not_integrated
RECOVER_CORRUPT_MEDIA status=pass cases=19 explicit=19 silent_mounts=0 fallback_complete=5 failures=0
RECOVER_UPDATE_REJECTION status=pass cases=6 rejected=6 activated=0 failures=0
RECOVER_PHYSICAL status=blocked physical_power_interruption=blocked cases=8 passed=0 blocked=8 reason=no_physical_hardware
RECOVER_DRILL status=pass_seeded_software scenarios=10000 seed=5928218492531986993 ... lost_acknowledged_writes=0 partial_roots=0 unbootable_slot_pairs=0 ... physical_power_interruption=blocked physical_critical_cases=8 physical_critical_cases_passed=0 physical_critical_cases_blocked=8 ... transcript_sha256=<deterministic digest>
```

The `RECOVER_DRILL` line always carries `physical_power_interruption=blocked` and
`physical_critical_cases_passed=0`; a passing seeded-software status is not a physical
power-interruption pass. Re-running with the same seed and scenario count produces the
same `transcript_sha256`.

## Physical Power-Interruption Critical Cases (BLOCKED)

All 8 physical cases are `BLOCKED` with `cases_passed=0`:

| Case | Critical scenario | Exact blocker |
| --- | --- | --- |
| `PHYS-PWR-01` | AC/battery loss during attached NVMe write-cache flush | No physical AuxOS target or relay-switched power-cut rig |
| `PHYS-PWR-02` | Power loss at storage data/manifest and root commit flushes | No physical NVMe device; only software `SimDisk` |
| `PHYS-PWR-03` | Power loss during storage merge/rename and recovery follow-up | No physical supervised block driver or device pass-through |
| `PHYS-PWR-04` | Power loss during multi-object memory backup/export restore | No physical storage hardware; only software model |
| `PHYS-PWR-05` | Power loss while staging, activating, and first-booting A/B slots | No physical boot firmware/board; `services/update` exists as software contracts but is not integrated into this physical drill |
| `PHYS-PWR-06` | Repeated hardware power-cut loop with media torn sector writes | No physical hardware power-cut loop or controller fault injection |
| `PHYS-COR-01` | Physical media bit rot on both root slots or update slot pair | No physical media fault-injection fixture |
| `PHYS-ROLL-01` | Hardware rollback/freshness enforcement across power interruption | No TPM/freshness counter or verified-boot hardware; UPDATE hardware/firmware integration absent |

These cases require a named physical target board, a supervised native NVMe/block driver,
verified boot/A/B firmware, real power-cut and media-fault rigs, and integration with the
real `services/update` contracts; those hardware dependencies do not exist in this
environment.

## Explicit Non-Claims / Limits

- This suite does **not** claim a physical power-interruption pass or a PASS for roadmap
  `UPDATE`; `services/update` is not integrated into this seeded drill, and physical
  verified boot/firmware A/B selection are not present. The A/B update checks are a
  software contract model only.
- The Rust 9,000 scenarios use the real block/storage/memory crates over a deterministic
  torn-write `SimDisk`, not real storage hardware or a kernel block driver.
- `model.py` uses stdlib hashing/HMAC tags to model checksummed state and fail-closed key
  checks; it is not production cryptography and does not replace the identity/storage
  Rust tests.
- Physical cases remain `blocked` until hardware and firmware dependencies land and
  independent evidence is recorded; this harness does not alter `planning/` state.

## Temporary Scaffolding / Removal Plan

This directory is a Release 1 verification harness and contains no production code.
When this drill integrates `services/update` and the supervised native block/NVMe driver,
verified boot, and a physical power-cut/media-fault rig land:

1. Replace the software-only A/B model scenarios with seeded scenarios against the real
   `services/update` contract (same flush/activation-boundary accounting and invariants).
2. Run the 8 physical critical cases on a named hardware target, record exact rig/hardware
   evidence under verification output, and replace each `blocked` entry with its measured
   result only after independent review.
3. Keep the deterministic Rust/Python crash-boundary drills as permanent host regression
   tests (temporary `SimDisk` remains test-only and out of production build graphs), and
   remove this README's blocked-scope warning once physical evidence exists.
