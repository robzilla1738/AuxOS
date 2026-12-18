use crate::error::PowerError;
use crate::platform::{
    DeviceMapping, DeviceSpec, DeviceView, MountCheckpoint, MountView, PowerPlatform,
};
use crate::security::{
    GrantKind, GrantView, InputProvenance, SessionView, UnlockRequest, WakeRequest, WakeSource,
};
use crate::telemetry::{
    BatteryTelemetry, IdleState, PowerConfig, PowerMode, PowerState, SuspendReason, ThermalLevel,
    ThermalTelemetry,
};
use crate::{DeviceId, GrantId, MountId, PrincipalId, SessionId};

/// Maximum registered devices.
pub const MAX_DEVICES: usize = 16;
/// Maximum mounted filesystems.
pub const MAX_MOUNTS: usize = 8;
/// Maximum sessions.
pub const MAX_SESSIONS: usize = 8;
/// Maximum retained grants (revoked slots may be reclaimed once capacity is exhausted).
pub const MAX_GRANTS: usize = 32;
/// Maximum distinct `(mount, key)` edit records.
pub const MAX_EDITS: usize = 64;

const DIGEST_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const DIGEST_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Debug, Clone, Copy)]
struct DeviceRecord {
    spec: DeviceSpec,
    mapped: bool,
    suspended: bool,
    generation: u32,
}

#[derive(Debug, Clone, Copy)]
struct MountRecord {
    id: MountId,
    suspended: bool,
    generation: u64,
    checkpoint: MountCheckpoint,
}

#[derive(Debug, Clone, Copy)]
struct EditRecord {
    mount: MountId,
    key: u32,
    value: u32,
    seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct SessionRecord {
    id: SessionId,
    principal: PrincipalId,
    credential_generation: u32,
    locked: bool,
    revoked: bool,
}

#[derive(Debug, Clone, Copy)]
struct GrantRecord {
    id: GrantId,
    session: SessionId,
    kind: GrantKind,
    epoch: u64,
    revoked: bool,
}

/// Result of a committed suspend transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspendReport {
    pub cycle: u64,
    pub reason: SuspendReason,
    pub devices_quiesced: u32,
    pub mounts_flushed: u32,
    pub grants_invalidated: u32,
    pub sessions_locked: u32,
    pub epoch: u64,
}

/// Result of a committed wake transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeReport {
    pub cycle: u64,
    pub source: WakeSource,
    pub epoch: u64,
    pub devices_restored: u32,
    pub input_devices_restored: u32,
    pub mounts_verified: u32,
    pub sessions_locked: u32,
}

/// Cumulative power service counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerStats {
    pub suspend_cycles: u64,
    pub wake_cycles: u64,
    pub failed_suspends: u64,
    pub failed_wakes: u64,
    pub grants_invalidated: u64,
    pub sessions_locked_on_resume: u64,
    pub device_restores: u64,
    pub input_device_restores: u64,
    pub mount_verifications: u64,
    pub edits_written: u64,
    pub input_events: u64,
    pub rollback_failures: u64,
}

/// Invariant report produced by [`PowerService::reconcile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconciliation {
    pub state: PowerState,
    pub power_epoch: u64,
    pub devices_total: u32,
    pub devices_mapped: u32,
    pub input_devices_mapped: u32,
    pub mounts_total: u32,
    pub mounts_durable: u32,
    pub active_grants: u32,
    pub locked_sessions: u32,
    pub unlocked_sessions: u32,
    pub stale_grants_active: u32,
}

/// Fixed-capacity power state machine with transactional suspend/wake transactions.
#[derive(Debug)]
pub struct PowerService {
    config: PowerConfig,
    state: PowerState,
    idle: IdleState,
    last_tick: u64,
    last_activity_tick: u64,
    auto_suspend_due: bool,
    battery: BatteryTelemetry,
    thermal: ThermalTelemetry,
    devices: [Option<DeviceRecord>; MAX_DEVICES],
    mounts: [Option<MountRecord>; MAX_MOUNTS],
    edits: [Option<EditRecord>; MAX_EDITS],
    sessions: [Option<SessionRecord>; MAX_SESSIONS],
    grants: [Option<GrantRecord>; MAX_GRANTS],
    next_session_id: SessionId,
    next_grant_id: GrantId,
    next_edit_seq: u64,
    power_epoch: u64,
    stats: PowerStats,
}

impl PowerService {
    /// Construct an active power service with validated policy and initial telemetry.
    pub fn new(
        config: PowerConfig,
        battery: BatteryTelemetry,
        thermal: ThermalTelemetry,
        boot_tick: u64,
    ) -> Result<Self, PowerError> {
        config.validate()?;
        battery.validate()?;
        thermal.validate()?;
        Ok(Self {
            config,
            state: PowerState::Running,
            idle: IdleState::Active,
            last_tick: boot_tick,
            last_activity_tick: boot_tick,
            auto_suspend_due: false,
            battery,
            thermal,
            devices: [None; MAX_DEVICES],
            mounts: [None; MAX_MOUNTS],
            edits: [None; MAX_EDITS],
            sessions: [None; MAX_SESSIONS],
            grants: [None; MAX_GRANTS],
            next_session_id: 1,
            next_grant_id: 1,
            next_edit_seq: 1,
            power_epoch: 1,
            stats: PowerStats {
                suspend_cycles: 0,
                wake_cycles: 0,
                failed_suspends: 0,
                failed_wakes: 0,
                grants_invalidated: 0,
                sessions_locked_on_resume: 0,
                device_restores: 0,
                input_device_restores: 0,
                mount_verifications: 0,
                edits_written: 0,
                input_events: 0,
                rollback_failures: 0,
            },
        })
    }

    /// Current top-level state.
    pub const fn state(&self) -> PowerState {
        self.state
    }

    /// Current idle level (reset to `Active` on activity and successful wake).
    pub const fn idle_state(&self) -> IdleState {
        self.idle
    }

    /// True once the configured auto-suspend idle threshold has elapsed.
    pub const fn auto_suspend_due(&self) -> bool {
        self.auto_suspend_due
    }

    /// Latest observed monotonic tick.
    pub const fn last_tick(&self) -> u64 {
        self.last_tick
    }

    /// Power epoch; incremented on each successful wake and embedded in new grants.
    pub const fn power_epoch(&self) -> u64 {
        self.power_epoch
    }

    /// Latest battery telemetry.
    pub const fn battery(&self) -> BatteryTelemetry {
        self.battery
    }

    /// Latest thermal telemetry.
    pub const fn thermal(&self) -> ThermalTelemetry {
        self.thermal
    }

    /// Derived thermal pressure.
    pub fn thermal_level(&self) -> ThermalLevel {
        self.thermal.level()
    }

    /// Derived power posture from latest battery and thermal telemetry.
    pub fn power_mode(&self) -> PowerMode {
        let battery_low = self.battery.present
            && !self.battery.charging
            && self.battery.percent <= self.config.low_battery_percent;
        let battery_critical = self.battery.present
            && !self.battery.charging
            && self.battery.percent <= self.config.critical_battery_percent;
        if battery_critical {
            PowerMode::CriticalBattery
        } else if matches!(
            self.thermal_level(),
            ThermalLevel::Hot | ThermalLevel::Critical
        ) {
            PowerMode::ThermalThrottle
        } else if battery_low {
            PowerMode::PowerSaver
        } else {
            PowerMode::Balanced
        }
    }

    /// Replace battery telemetry after validating ranges; invalid input is rejected
    /// without changing the previous snapshot.
    pub fn update_battery(&mut self, telemetry: BatteryTelemetry) -> Result<(), PowerError> {
        telemetry.validate()?;
        self.battery = telemetry;
        Ok(())
    }

    /// Replace thermal telemetry after validating ranges; invalid input is rejected
    /// without changing the previous snapshot.
    pub fn update_thermal(&mut self, telemetry: ThermalTelemetry) -> Result<(), PowerError> {
        telemetry.validate()?;
        self.thermal = telemetry;
        Ok(())
    }

    /// Register a device as mapped at generation 1.
    pub fn add_device(&mut self, spec: DeviceSpec) -> Result<(), PowerError> {
        self.require_running()?;
        spec.validate()?;
        let mut free = None;
        for (index, slot) in self.devices.iter().enumerate() {
            if let Some(record) = slot {
                if record.spec.id == spec.id {
                    return Err(PowerError::DuplicateDevice);
                }
            } else if free.is_none() {
                free = Some(index);
            }
        }
        let index = free.ok_or(PowerError::CapacityReached)?;
        self.devices[index] = Some(DeviceRecord {
            spec,
            mapped: true,
            suspended: false,
            generation: 1,
        });
        Ok(())
    }

    /// Look up a device view by ID.
    pub fn device(&self, id: DeviceId) -> Option<DeviceView> {
        self.device_record(id).map(|record| DeviceView {
            spec: record.spec,
            mapped: record.mapped,
            suspended: record.suspended,
            generation: record.generation,
        })
    }

    /// Number of registered devices.
    pub fn device_count(&self) -> usize {
        self.devices.iter().flatten().count()
    }

    /// Number of registered input devices.
    pub fn input_device_count(&self) -> usize {
        self.devices
            .iter()
            .flatten()
            .filter(|record| record.spec.is_input())
            .count()
    }

    /// Register a mounted filesystem with an empty durable checkpoint.
    pub fn add_mount(&mut self, id: MountId) -> Result<(), PowerError> {
        self.require_running()?;
        if id == 0 {
            return Err(PowerError::InvalidConfiguration);
        }
        let mut free = None;
        for (index, slot) in self.mounts.iter().enumerate() {
            if let Some(record) = slot {
                if record.id == id {
                    return Err(PowerError::DuplicateMount);
                }
            } else if free.is_none() {
                free = Some(index);
            }
        }
        let index = free.ok_or(PowerError::CapacityReached)?;
        self.mounts[index] = Some(MountRecord {
            id,
            suspended: false,
            generation: 1,
            checkpoint: MountCheckpoint {
                seq: 0,
                digest: DIGEST_OFFSET,
            },
        });
        Ok(())
    }

    /// Look up a mount view.
    pub fn mount(&self, id: MountId) -> Option<MountView> {
        let record = self.mount_record(id)?;
        let current = self.current_checkpoint(record.id);
        Some(MountView {
            id: record.id,
            suspended: record.suspended,
            generation: record.generation,
            current,
            checkpoint: record.checkpoint,
            durable: current == record.checkpoint,
        })
    }

    /// Number of registered mounts.
    pub fn mount_count(&self) -> usize {
        self.mounts.iter().flatten().count()
    }

    /// Acknowledge an edit from an unlocked session and return its monotonic sequence.
    pub fn write_edit(
        &mut self,
        session: SessionId,
        mount: MountId,
        key: u32,
        value: u32,
    ) -> Result<u64, PowerError> {
        self.require_running()?;
        let session_index = self
            .session_index(session)
            .ok_or(PowerError::UnknownSession)?;
        if let Some(record) = self.sessions[session_index] {
            if record.revoked {
                return Err(PowerError::SessionRevoked);
            }
            if record.locked {
                return Err(PowerError::SessionLocked);
            }
        }
        let mount_index = self.mount_index(mount).ok_or(PowerError::UnknownMount)?;
        if let Some(record) = self.mounts[mount_index]
            && record.suspended
        {
            return Err(PowerError::Suspended);
        }
        let mut target = None;
        for (index, slot) in self.edits.iter().enumerate() {
            match slot {
                Some(record) if record.mount == mount && record.key == key => {
                    target = Some(index);
                    break;
                }
                None if target.is_none() => target = Some(index),
                _ => {}
            }
        }
        let Some(index) = target else {
            return Err(PowerError::EditCapacityReached);
        };
        let seq = self.next_edit_seq;
        self.next_edit_seq = seq.checked_add(1).ok_or(PowerError::SequenceOverflow)?;
        self.edits[index] = Some(EditRecord {
            mount,
            key,
            value,
            seq,
        });
        self.stats.edits_written += 1;
        Ok(seq)
    }

    /// Read the latest acknowledged edit value, if present.
    pub fn read_edit(&self, mount: MountId, key: u32) -> Option<u32> {
        self.edits
            .iter()
            .flatten()
            .find(|record| record.mount == mount && record.key == key)
            .map(|record| record.value)
    }

    /// Number of retained edit records.
    pub fn edit_count(&self) -> usize {
        self.edits.iter().flatten().count()
    }

    /// Persist all acknowledged edits on one mount through the platform.
    pub fn flush_mount<P: PowerPlatform>(
        &mut self,
        mount: MountId,
        platform: &mut P,
    ) -> Result<MountCheckpoint, PowerError> {
        self.require_running()?;
        let index = self.mount_index(mount).ok_or(PowerError::UnknownMount)?;
        let checkpoint = self.current_checkpoint(mount);
        platform.flush_mount(mount, checkpoint)?;
        if let Some(record) = &mut self.mounts[index] {
            record.checkpoint = checkpoint;
        }
        Ok(checkpoint)
    }

    /// Create an unlocked session representing a completed login.
    pub fn create_session(
        &mut self,
        principal: PrincipalId,
        credential_generation: u32,
    ) -> Result<SessionId, PowerError> {
        self.require_running()?;
        if principal == 0 || credential_generation == 0 {
            return Err(PowerError::InvalidConfiguration);
        }
        let free = self
            .sessions
            .iter()
            .position(Option::is_none)
            .ok_or(PowerError::CapacityReached)?;
        let id = self.next_session_id;
        self.next_session_id = id.checked_add(1).ok_or(PowerError::IdentifierExhausted)?;
        self.sessions[free] = Some(SessionRecord {
            id,
            principal,
            credential_generation,
            locked: false,
            revoked: false,
        });
        Ok(id)
    }

    /// Look up a session view.
    pub fn session(&self, id: SessionId) -> Option<SessionView> {
        self.session_record(id).map(|record| SessionView {
            id: record.id,
            principal: record.principal,
            credential_generation: record.credential_generation,
            locked: record.locked,
            revoked: record.revoked,
        })
    }

    /// Number of active sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.iter().flatten().count()
    }

    /// Number of active locked sessions.
    pub fn locked_session_count(&self) -> usize {
        self.sessions
            .iter()
            .flatten()
            .filter(|record| record.locked)
            .count()
    }

    /// Lock one session and invalidate its grants.
    pub fn lock_session(&mut self, id: SessionId) -> Result<(), PowerError> {
        let index = self.session_index(id).ok_or(PowerError::UnknownSession)?;
        if let Some(record) = &mut self.sessions[index] {
            record.locked = true;
        }
        self.invalidate_session_grants(id);
        Ok(())
    }

    /// Permanently revoke one session; it can no longer be unlocked.
    pub fn revoke_session(&mut self, id: SessionId) -> Result<(), PowerError> {
        let index = self.session_index(id).ok_or(PowerError::UnknownSession)?;
        if let Some(record) = &mut self.sessions[index] {
            record.locked = true;
            record.revoked = true;
        }
        self.invalidate_session_grants(id);
        Ok(())
    }

    /// Rotate a session's credential generation, lock it, and invalidate its grants.
    pub fn rotate_credential(
        &mut self,
        id: SessionId,
        new_generation: u32,
    ) -> Result<(), PowerError> {
        if new_generation == 0 {
            return Err(PowerError::InvalidConfiguration);
        }
        let index = self.session_index(id).ok_or(PowerError::UnknownSession)?;
        if let Some(record) = self.sessions[index]
            && record.revoked
        {
            return Err(PowerError::SessionRevoked);
        }
        if let Some(record) = &mut self.sessions[index] {
            record.credential_generation = new_generation;
            record.locked = true;
        }
        self.invalidate_session_grants(id);
        Ok(())
    }

    /// Unlock a locked session with hardware-trusted input and matching credentials.
    pub fn unlock_session(&mut self, request: UnlockRequest) -> Result<(), PowerError> {
        self.require_running()?;
        if request.provenance != InputProvenance::HardwareTrusted {
            return Err(PowerError::UntrustedInput);
        }
        let index = self
            .session_index(request.session)
            .ok_or(PowerError::UnknownSession)?;
        let Some(record) = self.sessions[index] else {
            return Err(PowerError::UnknownSession);
        };
        if record.revoked {
            return Err(PowerError::SessionRevoked);
        }
        if record.principal != request.principal
            || record.credential_generation != request.credential_generation
        {
            return Err(PowerError::InvalidCredential);
        }
        if !record.locked {
            return Err(PowerError::SessionNotLocked);
        }
        if let Some(session) = &mut self.sessions[index] {
            session.locked = false;
        }
        Ok(())
    }

    /// Issue a grant bound to an unlocked session and the current power epoch.
    pub fn issue_grant(
        &mut self,
        session: SessionId,
        kind: GrantKind,
    ) -> Result<GrantId, PowerError> {
        self.require_running()?;
        let index = self
            .session_index(session)
            .ok_or(PowerError::UnknownSession)?;
        let Some(record) = self.sessions[index] else {
            return Err(PowerError::UnknownSession);
        };
        if record.revoked {
            return Err(PowerError::SessionRevoked);
        }
        if record.locked {
            return Err(PowerError::SessionLocked);
        }
        let slot = self.grant_slot().ok_or(PowerError::CapacityReached)?;
        let id = self.next_grant_id;
        self.next_grant_id = id.checked_add(1).ok_or(PowerError::IdentifierExhausted)?;
        self.grants[slot] = Some(GrantRecord {
            id,
            session,
            kind,
            epoch: self.power_epoch,
            revoked: false,
        });
        Ok(id)
    }

    /// Revoke a grant (idempotent). Revocation is terminal for that grant ID.
    pub fn revoke_grant(&mut self, id: GrantId) -> Result<(), PowerError> {
        let index = self.grant_index(id).ok_or(PowerError::UnknownGrant)?;
        if let Some(record) = &mut self.grants[index]
            && !record.revoked
        {
            record.revoked = true;
            self.stats.grants_invalidated += 1;
        }
        Ok(())
    }

    /// Validate that a grant is unrevoked, issued in the current power epoch, and owned
    /// by a live unlocked session.
    pub fn validate_grant(&self, id: GrantId) -> Result<GrantView, PowerError> {
        let record = self.grant_record(id).ok_or(PowerError::UnknownGrant)?;
        if record.revoked {
            return Err(PowerError::GrantRevoked);
        }
        if record.epoch != self.power_epoch {
            return Err(PowerError::GrantStale);
        }
        let session = self
            .session_record(record.session)
            .ok_or(PowerError::UnknownSession)?;
        if session.revoked {
            return Err(PowerError::SessionRevoked);
        }
        if session.locked {
            return Err(PowerError::SessionLocked);
        }
        Ok(GrantView {
            id: record.id,
            session: record.session,
            kind: record.kind,
            epoch: record.epoch,
            revoked: false,
            active: true,
        })
    }

    /// Count grants that are unrevoked and bound to the current epoch.
    pub fn active_grant_count(&self) -> usize {
        self.grants
            .iter()
            .flatten()
            .filter(|record| !record.revoked && record.epoch == self.power_epoch)
            .count()
    }

    /// Route hardware input through a mapped input device, refreshing the idle timer.
    pub fn send_input(&mut self, device: DeviceId, now: u64) -> Result<(), PowerError> {
        self.require_running()?;
        if now < self.last_tick {
            return Err(PowerError::MonotonicRegression);
        }
        let record = self
            .device_record(device)
            .ok_or(PowerError::UnknownDevice)?;
        if !record.spec.is_input() {
            return Err(PowerError::NotInputDevice);
        }
        if !record.mapped || record.suspended {
            return Err(PowerError::InputUnavailable);
        }
        self.last_tick = now;
        self.last_activity_tick = now;
        self.auto_suspend_due = false;
        self.idle = IdleState::Active;
        self.stats.input_events += 1;
        Ok(())
    }

    /// Note user activity at `now`, leaving idle states and clearing auto-suspend.
    pub fn note_activity(&mut self, now: u64) -> Result<(), PowerError> {
        self.require_running()?;
        if now < self.last_tick {
            return Err(PowerError::MonotonicRegression);
        }
        self.last_tick = now;
        self.last_activity_tick = now;
        self.auto_suspend_due = false;
        self.idle = IdleState::Active;
        Ok(())
    }

    /// Advance the monotonic clock and update idle states and auto-suspend eligibility.
    pub fn tick(&mut self, now: u64) -> Result<(), PowerError> {
        if now < self.last_tick {
            return Err(PowerError::MonotonicRegression);
        }
        self.last_tick = now;
        if self.state == PowerState::Running {
            let idle_ticks = now.saturating_sub(self.last_activity_tick);
            self.idle = if idle_ticks >= self.config.deep_idle_ticks {
                IdleState::DeepIdle
            } else if idle_ticks >= self.config.display_off_ticks {
                IdleState::DisplayOff
            } else {
                IdleState::Active
            };
            if let Some(threshold) = self.config.auto_suspend_ticks
                && idle_ticks >= threshold
            {
                self.auto_suspend_due = true;
            }
        }
        Ok(())
    }

    /// Quiesce mounts and devices, revoke grants, lock sessions, and enter suspend.
    ///
    /// Sessions are locked and grants revoked before any failure-prone platform call, so
    /// an aborted suspend still fails closed. Platform operations are staged and rolled
    /// back on failure; a rollback failure enters suspended fail-closed state.
    pub fn suspend<P: PowerPlatform>(
        &mut self,
        now: u64,
        reason: SuspendReason,
        platform: &mut P,
    ) -> Result<SuspendReport, PowerError> {
        if now < self.last_tick {
            return Err(PowerError::MonotonicRegression);
        }
        if self.state != PowerState::Running {
            return Err(PowerError::AlreadySuspended);
        }

        for session in self.sessions.iter_mut().flatten() {
            session.locked = true;
        }
        let grants_invalidated = self.invalidate_all_grants();

        let mut mounts_flushed = 0u32;
        for index in 0..MAX_MOUNTS {
            let Some(mount) = self.mounts[index] else {
                continue;
            };
            let checkpoint = self.current_checkpoint(mount.id);
            match platform.flush_mount(mount.id, checkpoint) {
                Ok(()) => {
                    if let Some(record) = &mut self.mounts[index] {
                        record.checkpoint = checkpoint;
                    }
                    mounts_flushed += 1;
                }
                Err(error) => {
                    self.stats.failed_suspends += 1;
                    return Err(PowerError::Platform(error));
                }
            }
        }

        let mut quiesced = [false; MAX_DEVICES];
        let mut devices_quiesced = 0u32;
        for index in 0..MAX_DEVICES {
            let Some(record) = self.devices[index] else {
                continue;
            };
            match platform.quiesce_device(&record.spec) {
                Ok(()) => {
                    quiesced[index] = true;
                    devices_quiesced += 1;
                }
                Err(error) => {
                    if self.rollback_quiesced_devices(platform, &quiesced) {
                        self.stats.failed_suspends += 1;
                    } else {
                        self.enter_suspended_fail_closed(now);
                    }
                    return Err(PowerError::Platform(error));
                }
            }
        }

        for record in self.devices.iter_mut().flatten() {
            record.mapped = false;
            record.suspended = true;
        }
        for record in self.mounts.iter_mut().flatten() {
            record.suspended = true;
        }
        self.state = PowerState::Suspended;
        self.stats.suspend_cycles += 1;
        self.last_tick = now;
        self.last_activity_tick = now;
        self.auto_suspend_due = false;
        self.idle = IdleState::DeepIdle;
        let sessions_locked = self.locked_session_count() as u32;
        Ok(SuspendReport {
            cycle: self.stats.suspend_cycles,
            reason,
            devices_quiesced,
            mounts_flushed,
            grants_invalidated,
            sessions_locked,
            epoch: self.power_epoch,
        })
    }

    /// Restore device mappings, verify mounts, and resume with every session still locked.
    ///
    /// All platform restores and mount verifications are staged before commit. A failure
    /// rolls back restored devices and leaves the machine suspended.
    pub fn wake<P: PowerPlatform>(
        &mut self,
        request: WakeRequest,
        now: u64,
        platform: &mut P,
    ) -> Result<WakeReport, PowerError> {
        if now < self.last_tick {
            return Err(PowerError::MonotonicRegression);
        }
        if self.state != PowerState::Suspended {
            return Err(PowerError::NotSuspended);
        }
        if request.provenance != InputProvenance::HardwareTrusted {
            self.stats.failed_wakes += 1;
            return Err(PowerError::UntrustedWake);
        }
        if matches!(request.source, WakeSource::Keyboard | WakeSource::Pointer)
            && self.input_device_count() == 0
        {
            self.stats.failed_wakes += 1;
            return Err(PowerError::InputUnavailable);
        }
        let Some(new_epoch) = self.power_epoch.checked_add(1) else {
            self.stats.failed_wakes += 1;
            return Err(PowerError::EpochOverflow);
        };
        for mount in self.mounts.iter().flatten() {
            if mount.generation == u64::MAX {
                self.stats.failed_wakes += 1;
                return Err(PowerError::GenerationOverflow);
            }
        }

        let mut restored = [false; MAX_DEVICES];
        let mut mappings = [DeviceMapping {
            domain: 0,
            bus_address: 0,
            generation: 0,
        }; MAX_DEVICES];
        let mut devices_restored = 0u32;
        let mut input_devices_restored = 0u32;
        for index in 0..MAX_DEVICES {
            let Some(record) = self.devices[index] else {
                continue;
            };
            let Some(target_generation) = record.generation.checked_add(1) else {
                self.rollback_restored_devices(platform, &restored);
                self.stats.failed_wakes += 1;
                return Err(PowerError::GenerationOverflow);
            };
            match platform.restore_device(&record.spec, target_generation) {
                Ok(mapping) => {
                    if mapping.domain != record.spec.domain
                        || mapping.bus_address != record.spec.bus_address
                        || mapping.generation != target_generation
                    {
                        restored[index] = true;
                        self.rollback_restored_devices(platform, &restored);
                        self.stats.failed_wakes += 1;
                        return Err(PowerError::MappingMismatch(record.spec.id));
                    }
                    restored[index] = true;
                    mappings[index] = mapping;
                    devices_restored += 1;
                    if record.spec.is_input() {
                        input_devices_restored += 1;
                    }
                }
                Err(error) => {
                    self.rollback_restored_devices(platform, &restored);
                    self.stats.failed_wakes += 1;
                    return Err(PowerError::Platform(error));
                }
            }
        }

        let mut mounts_verified = 0u32;
        for index in 0..MAX_MOUNTS {
            let Some(mount) = self.mounts[index] else {
                continue;
            };
            if self.current_checkpoint(mount.id) != mount.checkpoint {
                self.rollback_restored_devices(platform, &restored);
                self.stats.failed_wakes += 1;
                return Err(PowerError::MountCorrupt(mount.id));
            }
            match platform.verify_mount(mount.id, mount.checkpoint) {
                Ok(()) => mounts_verified += 1,
                Err(error) => {
                    self.rollback_restored_devices(platform, &restored);
                    self.stats.failed_wakes += 1;
                    return Err(PowerError::Platform(error));
                }
            }
        }

        for index in 0..MAX_DEVICES {
            if !restored[index] {
                continue;
            }
            if let Some(record) = &mut self.devices[index] {
                record.generation = mappings[index].generation;
                record.mapped = true;
                record.suspended = false;
            }
        }
        for record in self.mounts.iter_mut().flatten() {
            record.generation = record.generation.saturating_add(1);
            record.suspended = false;
        }
        self.state = PowerState::Running;
        self.power_epoch = new_epoch;
        self.stats.wake_cycles += 1;
        self.stats.device_restores += u64::from(devices_restored);
        self.stats.input_device_restores += u64::from(input_devices_restored);
        self.stats.mount_verifications += u64::from(mounts_verified);
        let sessions_locked = self.locked_session_count() as u32;
        self.stats.sessions_locked_on_resume += u64::from(sessions_locked);
        self.last_tick = now;
        self.last_activity_tick = now;
        self.auto_suspend_due = false;
        self.idle = IdleState::Active;
        Ok(WakeReport {
            cycle: self.stats.wake_cycles,
            source: request.source,
            epoch: self.power_epoch,
            devices_restored,
            input_devices_restored,
            mounts_verified,
            sessions_locked,
        })
    }

    /// Cumulative counters.
    pub const fn stats(&self) -> PowerStats {
        self.stats
    }

    /// Verify structural invariants for the current state.
    pub fn reconcile(&self) -> Result<Reconciliation, PowerError> {
        let mut devices_total = 0u32;
        let mut devices_mapped = 0u32;
        let mut input_devices_mapped = 0u32;
        for record in self.devices.iter().flatten() {
            devices_total += 1;
            match self.state {
                PowerState::Running => {
                    if !record.mapped || record.suspended || record.generation == 0 {
                        return Err(PowerError::DeviceStateInconsistent);
                    }
                    devices_mapped += 1;
                    if record.spec.is_input() {
                        input_devices_mapped += 1;
                    }
                }
                PowerState::Suspended => {
                    if record.mapped || !record.suspended {
                        return Err(PowerError::DeviceStateInconsistent);
                    }
                }
            }
        }

        let mut mounts_total = 0u32;
        let mut mounts_durable = 0u32;
        for record in self.mounts.iter().flatten() {
            mounts_total += 1;
            let current = self.current_checkpoint(record.id);
            match self.state {
                PowerState::Running => {
                    if record.suspended {
                        return Err(PowerError::MountStateInconsistent);
                    }
                    if current == record.checkpoint {
                        mounts_durable += 1;
                    }
                }
                PowerState::Suspended => {
                    if !record.suspended || current != record.checkpoint {
                        return Err(PowerError::MountStateInconsistent);
                    }
                    mounts_durable += 1;
                }
            }
        }

        let mut active_grants = 0u32;
        for record in self.grants.iter().flatten() {
            if record.revoked {
                continue;
            }
            if record.epoch != self.power_epoch || self.state == PowerState::Suspended {
                return Err(PowerError::RevivedGrant);
            }
            let Some(session) = self.session_record(record.session) else {
                return Err(PowerError::SessionStateInconsistent);
            };
            if session.revoked || session.locked {
                return Err(PowerError::SessionStateInconsistent);
            }
            active_grants += 1;
        }

        let mut locked_sessions = 0u32;
        let mut unlocked_sessions = 0u32;
        for record in self.sessions.iter().flatten() {
            if record.revoked && !record.locked {
                return Err(PowerError::SessionStateInconsistent);
            }
            if record.locked {
                locked_sessions += 1;
            } else {
                unlocked_sessions += 1;
            }
        }
        if self.state == PowerState::Suspended && unlocked_sessions != 0 {
            return Err(PowerError::SessionStateInconsistent);
        }

        Ok(Reconciliation {
            state: self.state,
            power_epoch: self.power_epoch,
            devices_total,
            devices_mapped,
            input_devices_mapped,
            mounts_total,
            mounts_durable,
            active_grants,
            locked_sessions,
            unlocked_sessions,
            stale_grants_active: 0,
        })
    }

    fn require_running(&self) -> Result<(), PowerError> {
        if self.state == PowerState::Running {
            Ok(())
        } else {
            Err(PowerError::Suspended)
        }
    }

    fn device_record(&self, id: DeviceId) -> Option<DeviceRecord> {
        self.devices
            .iter()
            .flatten()
            .find(|record| record.spec.id == id)
            .copied()
    }

    fn mount_index(&self, id: MountId) -> Option<usize> {
        self.mounts
            .iter()
            .position(|slot| matches!(slot, Some(record) if record.id == id))
    }

    fn mount_record(&self, id: MountId) -> Option<MountRecord> {
        self.mount_index(id).and_then(|index| self.mounts[index])
    }

    fn session_index(&self, id: SessionId) -> Option<usize> {
        self.sessions
            .iter()
            .position(|slot| matches!(slot, Some(record) if record.id == id))
    }

    fn session_record(&self, id: SessionId) -> Option<SessionRecord> {
        self.session_index(id)
            .and_then(|index| self.sessions[index])
    }

    fn grant_index(&self, id: GrantId) -> Option<usize> {
        self.grants
            .iter()
            .position(|slot| matches!(slot, Some(record) if record.id == id))
    }

    fn grant_record(&self, id: GrantId) -> Option<GrantRecord> {
        self.grant_index(id).and_then(|index| self.grants[index])
    }

    fn grant_slot(&self) -> Option<usize> {
        let mut reusable = None;
        for (index, slot) in self.grants.iter().enumerate() {
            match slot {
                None => return Some(index),
                Some(record) if record.revoked && reusable.is_none() => {
                    reusable = Some(index);
                }
                _ => {}
            }
        }
        reusable
    }

    fn invalidate_all_grants(&mut self) -> u32 {
        let mut invalidated = 0u32;
        for record in self.grants.iter_mut().flatten() {
            if !record.revoked {
                record.revoked = true;
                invalidated += 1;
            }
        }
        self.stats.grants_invalidated += u64::from(invalidated);
        invalidated
    }

    fn invalidate_session_grants(&mut self, session: SessionId) {
        let mut invalidated = 0u32;
        for record in self.grants.iter_mut().flatten() {
            if record.session == session && !record.revoked {
                record.revoked = true;
                invalidated += 1;
            }
        }
        self.stats.grants_invalidated += u64::from(invalidated);
    }

    fn current_checkpoint(&self, mount: MountId) -> MountCheckpoint {
        let mut seq = 0u64;
        let mut digest = DIGEST_OFFSET;
        for record in self.edits.iter().flatten() {
            if record.mount != mount {
                continue;
            }
            digest = fold_bytes(digest, &record.key.to_le_bytes());
            digest = fold_bytes(digest, &record.value.to_le_bytes());
            seq = seq.max(record.seq);
        }
        MountCheckpoint { seq, digest }
    }

    fn rollback_restored_devices<P: PowerPlatform>(
        &mut self,
        platform: &mut P,
        restored: &[bool; MAX_DEVICES],
    ) {
        for (index, was_restored) in restored.iter().enumerate() {
            if !was_restored {
                continue;
            }
            let Some(record) = self.devices[index] else {
                continue;
            };
            if platform.quiesce_device(&record.spec).is_err() {
                self.stats.rollback_failures += 1;
            }
        }
    }

    fn rollback_quiesced_devices<P: PowerPlatform>(
        &mut self,
        platform: &mut P,
        quiesced: &[bool; MAX_DEVICES],
    ) -> bool {
        let mut ok = true;
        for (index, was_quiesced) in quiesced.iter().enumerate() {
            if !was_quiesced {
                continue;
            }
            let Some(record) = self.devices[index] else {
                continue;
            };
            let restored = match platform.restore_device(&record.spec, record.generation) {
                Ok(mapping) => {
                    mapping.domain == record.spec.domain
                        && mapping.bus_address == record.spec.bus_address
                        && mapping.generation == record.generation
                }
                Err(_) => false,
            };
            if !restored {
                ok = false;
                self.stats.rollback_failures += 1;
            }
        }
        ok
    }

    fn enter_suspended_fail_closed(&mut self, now: u64) {
        for record in self.devices.iter_mut().flatten() {
            record.mapped = false;
            record.suspended = true;
        }
        for record in self.mounts.iter_mut().flatten() {
            record.suspended = true;
        }
        self.state = PowerState::Suspended;
        self.last_tick = now;
        self.last_activity_tick = now;
        self.auto_suspend_due = false;
        self.idle = IdleState::DeepIdle;
        self.stats.failed_suspends += 1;
    }
}

fn fold_bytes(mut digest: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        digest ^= u64::from(*byte);
        digest = digest.wrapping_mul(DIGEST_PRIME);
    }
    digest
}
