# AuxOS Release 3 — Power Management Service (`platform/power`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, fixed-capacity crate
implementing task **POWER**: idle states, battery/thermal telemetry, transactional
suspend/wake, lock-on-resume, grant invalidation, and restoration/verification of device
mappings, input devices, and storage mounts. No allocation, no external crates, and no
production `unwrap`/`expect`/`panic` or fault-injection hooks.

> **Physical suspend/wake acceptance is BLOCKED on hardware.** The tests here are
> deterministic software simulation (`status=pass_simulated`, `physical_suspend=blocked`).
> They do not exercise ACPI/firmware sleep, EC sensors, real IOMMU remapping, or physical
> device power loss; see [Physical Hardware Blockers](#physical-hardware-blockers).

## API

- **Service lifecycle** (`PowerService`): fixed-capacity arrays (`MAX_DEVICES = 16`,
  `MAX_MOUNTS = 8`, `MAX_SESSIONS = 8`, `MAX_GRANTS = 32`, `MAX_EDITS = 64`).
  `new(config, battery, thermal, boot_tick)` validates policy/telemetry before use.
  `state() -> PowerState::{Running, Suspended}`, `power_epoch()`, `stats()`, and
  `reconcile() -> Result<Reconciliation, PowerError>`.
- **Idle states** (`PowerConfig`, `IdleState::{Active, DisplayOff, DeepIdle}`):
  `tick(now)` advances monotonic idle state, sets `auto_suspend_due()` at the configured
  auto-suspend threshold, and rejects clock regression with `MonotonicRegression`.
  `note_activity(now)` and successful input reset idle state and auto-suspend.
- **Battery/thermal telemetry** (`BatteryTelemetry`, `ThermalTelemetry`, `ThermalLevel`,
  `PowerMode`): `update_battery`/`update_thermal` validate ranges and reject invalid data
  without changing the prior snapshot. `power_mode()` derives `Balanced`, `PowerSaver`,
  `ThermalThrottle`, or `CriticalBattery` from thresholds (`THERMAL_WARM_C = 55`,
  `THERMAL_HOT_C = 75`, `THERMAL_CRITICAL_C = 90`).
- **Devices and platform boundary** (`DeviceSpec`, `DeviceClass`, `DeviceMapping`,
  `DeviceView`, `PowerPlatform`): `add_device` registers a mapped device at generation 1;
  `device(id)`, `device_count()`, `input_device_count()`. Suspend/wake call the caller's
  `PowerPlatform::{quiesce_device, restore_device}` with the expected domain, bus address,
  and fresh mapping generation. Input devices are `DeviceClass::Input`; `send_input`
  routes hardware input only through a mapped input device.
- **Mounts and edits** (`MountId`, `MountCheckpoint`, `MountView`): `add_mount`,
  `write_edit(session, mount, key, value) -> seq`, `read_edit`, `flush_mount(mount,
  platform)`, `mount(id)`. Edits are stored in a bounded `(mount, key)` journal; the
  checkpoint is a sequence number plus deterministic content digest. Suspend flushes every
  mount; wake recomputes and verifies each checkpoint via `PowerPlatform::verify_mount`.
- **Sessions, grants, and wake** (`SessionView`, `UnlockRequest`, `GrantKind`,
  `GrantView`, `WakeRequest`, `WakeSource`, `InputProvenance`): `create_session`,
  `lock_session`, `revoke_session`, `rotate_credential`, `unlock_session`,
  `issue_grant`, `revoke_grant`, `validate_grant`. `suspend(now, reason, platform)` and
  `wake(request, now, platform)` return `SuspendReport`/`WakeReport`.

## Invariants

1. **Transactional suspend/wake.** `PowerState` is `Running` or `Suspended`. Sessions are
   locked and all active grants are revoked before any failure-prone platform call, so an
   aborted suspend still fails closed. Failed flush leaves the service running with locked
   sessions/revoked grants; failed device quiesce restores previously quiesced devices to
   their prior generation, or enters suspended fail-closed state if rollback fails.
2. **Lock-on-resume.** Every successful wake leaves every active session locked
   (`WakeReport::sessions_locked`). Unlock requires `InputProvenance::HardwareTrusted`, a
   live non-revoked session, and matching principal plus credential generation. Synthetic
   input and stale/rotated credentials fail closed. Writes, grant issuance, session
   creation, and unlock are rejected while `Suspended`.
3. **No revived grant.** Grants carry the issuing `power_epoch`; revocation is terminal.
   Suspend revokes every non-revoked grant. Successful wake increments `power_epoch`, so
   old grants fail `validate_grant` (`GrantRevoked`/`GrantStale`) and `reconcile()` rejects
   any unrevoked grant from an older epoch as `RevivedGrant`. New grants require an
   unlocked session in the new epoch. Grant IDs are monotonic and never reused; a revoked
   slot may be reclaimed only after capacity exhaustion, so an old ID fails closed as
   `UnknownGrant`.
4. **No lost input device / restored mappings.** Each successful wake restores every
   registered device with `generation = old + 1` at its exact configured domain and bus
   address; the platform response is checked against the spec and any mismatch returns
   `MappingMismatch`. Failed restore or mount verification rolls back all restored
   devices and leaves the machine suspended with all device views unmapped. Input devices
   must be mapped and unsuspended for `send_input`; wake reports
   `input_devices_restored`.
5. **No corrupt mount / preserved edits.** Acknowledged edits are retained in the fixed
   journal. Suspend flushes all mounts and records checkpoints; wake verifies both the
   service's recomputed sequence/digest and the platform's durable checkpoint before
   commit. A verification error or mismatch leaves the service suspended with edits and
   prior checkpoints intact for retry. Mount generation increments only on successful
   wake.
6. **Validated telemetry and monotonic time.** Out-of-range/inconsistent battery or thermal
   telemetry is rejected without mutating state. Clock ticks are monotonic; regressions
   return `MonotonicRegression` and do not advance state.
7. **Reconciliation.** `reconcile()` enforces state-dependent mapping/mount consistency,
   all-locked sessions and zero active grants while suspended, no stale active grants,
   and session ownership of active grants.

## Software Scope vs Physical Hardware Blockers

Implemented and tested deterministically in software:

- 100-cycle mixed-load suspend/wake drill (seeded edits on two mounts, grant issue/revoke,
  idle timeout transitions, battery/thermal variation, both input devices, and injected
  restore/verify wake failures with successful retry on the same cycle).
- Failure injection through the `PowerPlatform` boundary in tests only: suspend flush
  failure, device quiesce failure with rollback, rollback failure fail-closed, wake device
  restore failure, mount verify failure, corrupted durable checkpoint, and mapping
  mismatch; all leave edits/sessions/grants/devices consistent or safely suspended.
- Lock-on-resume, synthetic-input rejection, credential rotation/revocation, no-revived-
  grant checks, device mapping generation/domain/bus verification, mount checkpoint/digest
  verification, battery/thermal validation and power modes, idle state transitions, and
  fixed-capacity bound/error paths.

**Physical Hardware Blockers (acceptance not claimed):**

- Real suspend/wake (`ACPI S3`/modern standby or firmware-assisted suspend) and platform
  wake-source routing cannot be exercised here; no physical machine/firmware is present.
  The physical acceptance criterion "cycle suspend and wake 100 times under mixed load" is
  therefore **BLOCKED** and this crate must not be marked as passing physical acceptance.
- Real EC/ACPI battery and thermal sensors, battery charging state, and skin/SoC threshold
  calibration are absent; telemetry is a validated software snapshot.
- Real IOMMU/DMA remapping and driver quiesce/restore for NVMe, USB keyboard/pointer,
  display, and network devices are absent; `PowerPlatform` is a boundary waiting for the
  `IO`/driver implementation.
- Real block persistence/mount journaling and corruption detection are absent; mounts are
  the bounded in-memory edit journal plus checkpoint verified through `PowerPlatform`.
- Integration with `KEYS` sessions/credentials and `BUDGET` accounting (canceling or
  charging work across power transitions) is modeled at the protocol level, not wired to
  those services yet.

## Verification

With `platform/power` included in the workspace member list, run:

```sh
cargo +stable fmt --check
cargo +stable clippy -p auxos-power-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-power-service --offline --locked -- --nocapture
```

The contract suite prints the simulated drill summary:

```
POWER_DRILL status=pass_simulated cycles=100 suspend_wakes=100 edits_acknowledged=1200 edits_preserved=1200 mappings_restored=400 input_restores=200 sessions_locked_on_resume=100 locked_sessions_observed=2 revoked_grants_rejected=200 revived_grants=0 lost_input_devices=0 corrupt_mounts=0 injected_failures=8 idle_timeouts=10 physical_suspend=blocked physical_hardware=absent
```

The test target contains the only fault-injection implementation (`TestPlatform`); the
library exposes the `PowerPlatform` trait with no fault hooks or mocks in its production
build.

## Temporary Scaffolding / Removal Plan

This crate is a deterministic software state machine/protocol model for POWER. When the
native platform exists:

1. Implement `PowerPlatform` in the `IO`/kernel platform layer over real IOMMU domains,
   driver quiesce/resume, firmware sleep entry, wake interrupt routing, and NVMe/USB
   power management; keep the transactional commit/rollback contract and generation
   verification.
2. Replace the bounded edit journal/checkpoint digest with the storage service's durable
   mount/journal operations and corruption detection, preserving the flush-before-suspend
   and verify-before-resume barrier.
3. Feed battery/thermal telemetry from real EC/ACPI/firmware sensors and tune thresholds
   per board; keep fail-closed validation for absent/invalid readings.
4. Bind session unlock proofs to `KEYS` sessions/credential generations and gate
   `BUDGET` charges/cancellations across suspend; preserve lock-on-resume, grant epoch
   invalidation, and no-revived-grant invariants.
5. Run the physical 100-cycle suspend/wake mixed-load acceptance on qualified hardware
   (with power-cut/device-reset and input-device checks) before claiming POWER acceptance;
   retain these deterministic contract tests as the protocol conformance oracle.
