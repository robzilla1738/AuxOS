# ADR-0027: Recovery Verification Drill Suite and Explicit Physical Power-Interruption Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `RECOVER` (Release 1)
- **Owners**: Storage & Verification Engineering

## Problem

RECOVER requires reproducible persistence, merge, export/restore, and A/B update
interruption drills across flush and activation boundaries. Verification must exercise
the real Rust block, storage, and memory services under seeded torn-write power loss, cover
corrupt media and rejected updates, prove follow-up commits succeed after recovery, and
honestly separate software drills from physical power interruption, which cannot be
tested without hardware and firmware.

## Decision

1. **Seeded software power-loss drill (`verify/recovery/`)**:
   - `rust_drill.rs` compiles a temporary offline Cargo harness against the real
     `services/block`, `services/storage`, and `services/memory` crates and runs 9,000
     seeded scenarios: 4,000 block new-entry and in-place publish scenarios (including
     zero-length and multi-sector payloads), 3,000 storage interrupted branch-merge and
     interrupted `restore_into_clean` export-restore scenarios, and 2,000 memory
     multi-object backup interruptions followed by deletion/expiry-filtered restore.
   - Every scenario injects power loss before, during, or after flush boundaries, with
     unflushed sectors dropped, fully applied, or tombstoned/partially torn; checks that
     acknowledged writes/objects/facts survive, mounted state is complete previous or next
     state (no partial root), at least one bootable root exists, and a follow-up
     commit/update succeeds.
   - 1,000 additional seeded activation/rollback scenarios cover staging, boot-metadata
     commit, boot confirmation, rollback, rollback floor, and follow-up updates. This arm
     is an independent Python software A/B update model (`model.py`); the harness reports
     `update_model=software_only services_update=not_integrated` and does not stand in for
     `services/update`'s Rust contract suite.
2. **Regression, corruption, and rejection suites**:
   - Runs existing offline Rust regression suites for `auxos-block-service`,
     `auxos-storage-service`, and `auxos-memory-service` including their recovery drill
     markers.
   - Covers 19 corrupt-media/fallback cases and 6 rejected-update cases ensuring corrupt
     roots/manifests/data/state/exports/update images, wrong keys, non-empty targets, and
     stale/bad-signed/below-floor updates return explicit errors or complete fallbacks and
     never silently mount corrupt state or activate rejected versions.
3. **Physical cases explicitly BLOCKED**:
   - Eight physical power-interruption critical cases (`PHYS-PWR-01..06`,
     `PHYS-COR-01`, `PHYS-ROLL-01`) are reported as `BLOCKED` with
     `cases_passed=0` and explicit blockers: no physical AuxOS target/relay-switched
     power-cut rig, no physical NVMe device or supervised block driver, no physical
     storage/boot firmware/board, no verified boot/A/B firmware or TPM/freshness counter,
     no media fault-injection fixture, and no hardware power-cut loop.
   - Reports always carry `physical_power_interruption=blocked` and
     `physical_critical_cases_passed=0`; a passing seeded-software status is never a
     physical pass.
4. **Deterministic reproducibility**:
   - Default 10,000-scenario run uses a fixed seed and prints a deterministic
     `transcript_sha256` so reruns with the same seed and count match byte-for-byte.
     Temporary Cargo/harness outputs go under system temp directories, not tracked source.

## Rejected Alternatives

- **Simulating only one service layer**: Rejected; the drill exercises real block,
  storage, and memory crates for persistence/merge/export/restore and keeps the A/B update
  arm clearly labeled as a Python software model.
- **Injecting power loss only before or after whole operations**: Rejected; scenarios
  interrupt before, during, and after flush boundaries with dropped, applied, and partial
  torn writes.
- **Counting simulated scenarios as physical acceptance**: Rejected; physical cases remain
  blocked with zero passes until named hardware/firmware and rig evidence exist.
- **Silent corruption fallback**: Rejected; corrupt media and rejected updates are verified
  to fail explicitly or complete a full verified fallback with zero silent mounts.

## Invariant

- Seeded scenarios preserve all acknowledged writes and reach a complete previous/next
  root or state with at least one bootable root; no partial roots or unbootable slot pairs;
  follow-up commits/updates succeed.
- Corrupt-media and rejected-update cases produce explicit errors or complete verified
  fallbacks with zero silent mounts and zero rejected activations.
- Deterministic reruns yield identical transcript digests; physical cases never report a
  pass and always carry blocked/blocks metrics.

## Verification Method

- `python3 -B verify/recovery/drill.py` runs the default 10,000-scenario drill and prints
  `RECOVER_RUST_DRILL`, `RECOVER_RUST_REGRESSION`, `RECOVER_CORRUPT_MEDIA`,
  `RECOVER_UPDATE_REJECTION`, `RECOVER_PHYSICAL status=blocked ... cases=8 passed=0
  blocked=8`, and `RECOVER_DRILL status=pass_seeded_software ... physical_power_interruption=blocked`.
- `python3 -B -m unittest discover -s verify/recovery/tests -v` runs the harness unit and
  end-to-end tests.
- `cargo +stable test -p auxos-block-service -p auxos-storage-service -p auxos-memory-service --offline --locked -- --nocapture`
  runs the underlying Rust regression suites.
- `./build/verify.py verify-recover --out-dir target/verify-out/RECOVER` runs the pin-gated
  RECOVER verification suite (integration wiring in the root verifier).
- All eight physical power-interruption cases remain blocked and unverified.

## Migration Trigger

When named physical hardware, a supervised native NVMe/block driver, verified boot/A/B
firmware, and a relay-switched power-cut/media-fault rig are available: keep the seeded
Rust/Python crash-boundary drills as host regressions, replace the software-only A/B model
arm with seeded scenarios against the real `services/update` contract, execute each of the
eight physical critical cases on qualified hardware, and record measured evidence before
removing the blocked entries. Do not record a physical pass from software simulation.
