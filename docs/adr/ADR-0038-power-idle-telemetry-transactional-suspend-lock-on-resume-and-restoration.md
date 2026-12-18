# ADR-0038: Power Management — Idle States, Telemetry, Transactional Suspend/Wake, Lock-on-Resume, and Restoration

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `POWER` (Release 3)
- **Owners**: Platform Power Management

## Problem

POWER requires idle-state transitions, validated battery/thermal telemetry, transactional
suspend/wake, lock-on-resume with hardware-trusted input, grant invalidation across power
epochs, restoration/verification of device mappings, input devices, and storage mounts, and
preservation of acknowledged edits. Physical suspend/wake and real sensors/IOMMU/drivers do
not exist here, so the protocol/state machine must be verified deterministically in software
with physical acceptance explicitly blocked.

## Decision

1. **Bounded power service, telemetry, and idle states (`platform/power`)**:
   - `PowerService` uses fixed-capacity tables for devices (16), mounts (8), sessions (8),
     grants (32), and edits (64), with `PowerState::{Running, Suspended}` and monotonic
     `power_epoch`.
   - `PowerConfig` drives `Active`/`DisplayOff`/`DeepIdle` transitions via `tick(now)`,
     flags auto-suspend, rejects clock regression (`MonotonicRegression`), and resets idle
     state on activity/input. `update_battery`/`update_thermal` validate ranges and reject
     invalid snapshots without mutation; `power_mode` derives Balanced/PowerSaver/
     ThermalThrottle/CriticalBattery from thresholds.
   - `DeviceSpec`/`DeviceMapping` register devices at generation 1 with domain/bus address
     and class; input routes only through mapped input devices. `MountCheckpoint` journal
     edits keyed by `(mount, key)` with monotonic sequence and deterministic content digest.
2. **Transactional suspend and wake**:
   - `suspend` locks sessions and revokes all active grants before failure-prone platform
     calls. It flushes every mount, calls `PowerPlatform::quiesce_device` with expected
     domain/bus address and mapping generation, transitions to `Suspended`, and handles
     failures by restoring previously quiesced devices or entering fail-closed suspended
     state if rollback fails.
   - `wake` restores every device at generation `old + 1` and verifies the platform
     response matches the spec (`MappingMismatch` on drift); verifies mount checkpoints
     (recomputed service digest and platform durable checkpoint) before committing. Any
     failure rolls back restored devices and leaves the service suspended with edits/prior
     checkpoints intact and device views unmapped.
   - Successful wake increments `power_epoch`, leaves every active session locked
     (`WakeReport::sessions_locked`), and restores input devices/mappings. `unlock_session`
     requires `InputProvenance::HardwareTrusted`, live non-revoked session, and matching
     principal/credential generation; synthetic input and stale/rotated credentials fail
     closed. While suspended, writes, grant issuance, session creation, and unlock reject.
   - Grants carry the issuing power epoch; revocation is terminal and IDs are not reused.
     Suspend revokes all non-revoked grants; wake increments the epoch so old grants fail
     `GrantRevoked`/`GrantStale`, and `reconcile()` rejects any unrevoked old-epoch grant
     as `RevivedGrant`. New grants require an unlocked session in the new epoch.
   - `reconcile` enforces state-dependent mapping/mount consistency, locked sessions and
     zero active grants while suspended, no stale active grants, and session ownership of
     active grants.
3. **Software simulation scope and physical blockers**:
   - The 100-cycle mixed-load drill and failure injection (`TestPlatform` in tests only:
     flush failure, quiesce failure/rollback, rollback failure, restore failure, mount
     verification failure, corrupted checkpoint, mapping mismatch) verify software
     invariants and print `POWER_DRILL status=pass_simulated ... physical_suspend=blocked
     physical_hardware=absent`. Production library has no fault hooks or mocks.
   - **Physical blockers**: no physical machine/firmware for real ACPI S3/modern standby
     suspend/wake, wake-source routing, or the physical 100-cycle acceptance; no real
     EC/ACPI battery/thermal sensors or threshold calibration; no real IOMMU/DMA remapping
     or driver quiesce/restore for NVMe/USB/display/network; no real block persistence/
     mount journaling/corruption detection; no KEYS/BUDGET integration across power
     transitions. Physical suspend/wake acceptance is blocked and must not be marked passed.

## Rejected Alternatives

- **Revoking/locking after platform side effects**: Rejected; sessions lock and grants
  revoke before failure-prone calls so aborted suspend fails closed.
- **Auto-unlocking or accepting synthetic input after wake**: Rejected; successful wake
  leaves sessions locked and unlock requires hardware-trusted provenance plus live matching
  session/credential generation.
- **Reusing grants/ids across power epochs**: Rejected; grants bind issuing epoch,
  revocation is terminal, wake advances epoch, and reconciliation detects revived grants.
- **Ignoring restore/checkpoint verification or mutating state on failure**: Rejected;
  failed restore/verification rolls back devices, keeps machine suspended, and preserves
  edits/prior checkpoints for retry.
- **Treating the simulated 100-cycle drill as physical suspend/wake acceptance**: Rejected;
  drill is `pass_simulated` with `physical_suspend=blocked`.

## Invariant

- Suspended state has locked sessions, zero active grants, unmapped devices; suspend/wake
  fail closed with rollback and preserve prior edits/checkpoints on errors.
- Successful wake leaves all sessions locked, increments power epoch, revokes old grants,
  restores every device at generation+1 with matching domain/bus address and inputs, and
  verifies recomputed/platform mount checkpoints before commit.
- Telemetry is range-validated without mutation on error; ticks are monotonic; grants have
  monotonic non-reused ids and terminal revocation; reconciliation holds across state.

## Verification Method

- `cargo +stable fmt --check`,
  `cargo +stable clippy -p auxos-power-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-power-service --offline --locked -- --nocapture`
  exercise the 100-cycle mixed-load drill, all injected failure/rollback paths, lock-on-
  resume/synthetic rejection, credential rotation/revocation, revived-grant checks, mapping
  generation/address verification, mount checkpoint verification, telemetry validation, and
  bounds, printing
  `POWER_DRILL status=pass_simulated cycles=100 suspend_wakes=100 edits_acknowledged=1200 edits_preserved=1200 mappings_restored=400 input_restores=200 sessions_locked_on_resume=100 locked_sessions_observed=2 revoked_grants_rejected=200 revived_grants=0 lost_input_devices=0 corrupt_mounts=0 injected_failures=8 idle_timeouts=10 physical_suspend=blocked physical_hardware=absent`.
- `./build/verify.py verify-power --out-dir target/verify-out/POWER` runs the pin-gated
  POWER verification suite (integration wiring in the root verifier).
- Physical suspend/wake acceptance remains blocked and unverified.

## Migration Trigger

When native platform support exists: implement `PowerPlatform` over real IOMMU domains,
driver quiesce/resume, firmware sleep entry, wake interrupt routing, and NVMe/USB power
management while preserving transactional commit/rollback and generation verification;
replace the in-memory edit journal with durable storage mount/journal operations; feed
telemetry from real EC/ACPI sensors; bind unlock proofs to KEYS sessions/credential
generations and gate BUDGET charges across suspend. Only after running the physical
100-cycle mix-load acceptance with power-cut/device-reset/input checks on qualified hardware
may POWER acceptance be claimed; retain deterministic contract tests as conformance oracle.
