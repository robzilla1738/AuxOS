#![allow(unused_results)]

use std::collections::BTreeMap;

use auxos_power_service::{
    BatteryTelemetry, DeviceClass, DeviceMapping, DeviceSpec, DeviceView, GrantKind, IdleState,
    InputProvenance, MAX_DEVICES, MAX_EDITS, MAX_GRANTS, MAX_MOUNTS, MAX_SESSIONS, MountCheckpoint,
    MountId, MountView, PlatformError, PowerConfig, PowerError, PowerMode, PowerPlatform,
    PowerService, PowerState, SessionId, SuspendReason, ThermalLevel, ThermalTelemetry,
    UnlockRequest, WakeRequest, WakeSource,
};

const ALICE: u32 = 1;
const BOB: u32 = 2;
const KEYBOARD: u16 = 1;
const POINTER: u16 = 2;
const NVME: u16 = 3;
const DISPLAY: u16 = 4;
const MOUNT_A: MountId = 1;
const MOUNT_B: MountId = 2;

fn must_ok<T>(result: Result<T, PowerError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => unreachable!("expected ok, got {error}"),
    }
}

fn must_err<T>(result: Result<T, PowerError>) -> PowerError {
    match result {
        Ok(_) => unreachable!("expected error"),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(value) => value,
        None => unreachable!("expected some"),
    }
}

#[derive(Debug, Default)]
struct TestPlatform {
    fail_quiesce: Option<u16>,
    fail_restore: Option<u16>,
    fail_restore_persistent: Option<u16>,
    wrong_mapping: Option<u16>,
    fail_flush: Option<MountId>,
    fail_verify: Option<MountId>,
    quiesce_calls: Vec<u16>,
    restore_calls: Vec<(u16, u32)>,
    flush_calls: Vec<MountId>,
    verify_calls: Vec<MountId>,
    checkpoints: BTreeMap<MountId, MountCheckpoint>,
}

impl TestPlatform {
    fn new() -> Self {
        Self::default()
    }

    fn clear_failures(&mut self) {
        self.fail_quiesce = None;
        self.fail_restore = None;
        self.fail_restore_persistent = None;
        self.wrong_mapping = None;
        self.fail_flush = None;
        self.fail_verify = None;
    }

    fn corrupt_checkpoint(&mut self, mount: MountId) {
        if let Some(checkpoint) = self.checkpoints.get_mut(&mount) {
            checkpoint.digest ^= 1;
        }
    }

    fn repair_checkpoint(&mut self, mount: MountId, checkpoint: MountCheckpoint) {
        self.checkpoints.insert(mount, checkpoint);
    }
}

impl PowerPlatform for TestPlatform {
    fn quiesce_device(&mut self, spec: &DeviceSpec) -> Result<(), PlatformError> {
        self.quiesce_calls.push(spec.id);
        if self.fail_quiesce == Some(spec.id) {
            self.fail_quiesce = None;
            return Err(PlatformError::Busy);
        }
        Ok(())
    }

    fn restore_device(
        &mut self,
        spec: &DeviceSpec,
        generation: u32,
    ) -> Result<DeviceMapping, PlatformError> {
        self.restore_calls.push((spec.id, generation));
        if self.fail_restore == Some(spec.id) {
            self.fail_restore = None;
            return Err(PlatformError::Timeout);
        }
        if self.fail_restore_persistent == Some(spec.id) {
            return Err(PlatformError::Unavailable);
        }
        if self.wrong_mapping == Some(spec.id) {
            self.wrong_mapping = None;
            return Ok(DeviceMapping {
                domain: spec.domain + 1,
                bus_address: spec.bus_address,
                generation,
            });
        }
        Ok(DeviceMapping {
            domain: spec.domain,
            bus_address: spec.bus_address,
            generation,
        })
    }

    fn flush_mount(
        &mut self,
        mount: MountId,
        checkpoint: MountCheckpoint,
    ) -> Result<(), PlatformError> {
        self.flush_calls.push(mount);
        if self.fail_flush == Some(mount) {
            self.fail_flush = None;
            return Err(PlatformError::Corrupt);
        }
        self.checkpoints.insert(mount, checkpoint);
        Ok(())
    }

    fn verify_mount(
        &mut self,
        mount: MountId,
        checkpoint: MountCheckpoint,
    ) -> Result<(), PlatformError> {
        self.verify_calls.push(mount);
        if self.fail_verify == Some(mount) {
            self.fail_verify = None;
            return Err(PlatformError::Corrupt);
        }
        match self.checkpoints.get(&mount) {
            Some(stored) if *stored == checkpoint => Ok(()),
            _ => Err(PlatformError::Corrupt),
        }
    }
}

fn config() -> PowerConfig {
    must_ok(PowerConfig::new(10, 20, Some(30), 20, 5))
}

fn full_battery() -> BatteryTelemetry {
    BatteryTelemetry {
        present: true,
        percent: 80,
        charging: false,
        temperature_c: 25,
    }
}

fn nominal_thermal() -> ThermalTelemetry {
    ThermalTelemetry::new(45, 35, 30)
}

fn new_service() -> PowerService {
    must_ok(PowerService::new(
        config(),
        full_battery(),
        nominal_thermal(),
        100,
    ))
}

fn device_spec(id: u16, class: DeviceClass, domain: u16, bus_address: u16) -> DeviceSpec {
    must_ok(DeviceSpec::new(id, class, domain, bus_address))
}

fn add_standard_devices(service: &mut PowerService) {
    must_ok(service.add_device(device_spec(KEYBOARD, DeviceClass::Input, 1, 0x10)));
    must_ok(service.add_device(device_spec(POINTER, DeviceClass::Input, 1, 0x11)));
    must_ok(service.add_device(device_spec(NVME, DeviceClass::Storage, 2, 0x20)));
    must_ok(service.add_device(device_spec(DISPLAY, DeviceClass::Display, 3, 0x30)));
}

fn standard_service() -> (PowerService, TestPlatform) {
    let mut service = new_service();
    add_standard_devices(&mut service);
    must_ok(service.add_mount(MOUNT_A));
    must_ok(service.add_mount(MOUNT_B));
    (service, TestPlatform::new())
}

fn unlock_request(
    session: SessionId,
    principal: u32,
    credential_generation: u32,
    provenance: InputProvenance,
) -> UnlockRequest {
    UnlockRequest {
        session,
        principal,
        credential_generation,
        provenance,
    }
}

fn hardware_unlock(
    session: SessionId,
    principal: u32,
    credential_generation: u32,
) -> UnlockRequest {
    unlock_request(
        session,
        principal,
        credential_generation,
        InputProvenance::HardwareTrusted,
    )
}

fn expected_power_mode(battery: BatteryTelemetry, thermal: ThermalTelemetry) -> PowerMode {
    let critical = battery.present && !battery.charging && battery.percent <= 5;
    let low = battery.present && !battery.charging && battery.percent <= 20;
    if critical {
        PowerMode::CriticalBattery
    } else if matches!(thermal.level(), ThermalLevel::Hot | ThermalLevel::Critical) {
        PowerMode::ThermalThrottle
    } else if low {
        PowerMode::PowerSaver
    } else {
        PowerMode::Balanced
    }
}

#[test]
fn telemetry_validation_and_idle_states() {
    let mut service = new_service();
    assert_eq!(service.state(), PowerState::Running);
    assert_eq!(service.idle_state(), IdleState::Active);
    assert_eq!(service.power_mode(), PowerMode::Balanced);
    assert_eq!(service.thermal_level(), ThermalLevel::Nominal);

    let invalid_batteries = [
        BatteryTelemetry {
            present: true,
            percent: 101,
            charging: false,
            temperature_c: 25,
        },
        BatteryTelemetry {
            present: true,
            percent: 50,
            charging: false,
            temperature_c: 86,
        },
        BatteryTelemetry {
            present: false,
            percent: 10,
            charging: false,
            temperature_c: 25,
        },
        BatteryTelemetry {
            present: false,
            percent: 0,
            charging: true,
            temperature_c: 25,
        },
    ];
    for invalid in invalid_batteries {
        assert_eq!(
            must_err(service.update_battery(invalid)),
            PowerError::InvalidTelemetry
        );
        assert_eq!(service.battery(), full_battery());
    }

    let invalid_thermals = [
        ThermalTelemetry::new(126, 35, 30),
        ThermalTelemetry::new(45, -41, 30),
        ThermalTelemetry::new(45, 35, -1),
        ThermalTelemetry::new(45, 35, 101),
    ];
    for invalid in invalid_thermals {
        assert_eq!(
            must_err(service.update_thermal(invalid)),
            PowerError::InvalidTelemetry
        );
        assert_eq!(service.thermal(), nominal_thermal());
    }

    let low = BatteryTelemetry {
        present: true,
        percent: 18,
        charging: false,
        temperature_c: 25,
    };
    must_ok(service.update_battery(low));
    assert_eq!(service.power_mode(), PowerMode::PowerSaver);

    let critical = BatteryTelemetry {
        present: true,
        percent: 5,
        charging: false,
        temperature_c: 25,
    };
    must_ok(service.update_battery(critical));
    assert_eq!(service.power_mode(), PowerMode::CriticalBattery);

    let charging = BatteryTelemetry {
        present: true,
        percent: 5,
        charging: true,
        temperature_c: 25,
    };
    must_ok(service.update_battery(charging));
    assert_eq!(service.power_mode(), PowerMode::Balanced);

    must_ok(service.update_thermal(ThermalTelemetry::new(55, 35, 30)));
    assert_eq!(service.thermal_level(), ThermalLevel::Warm);
    assert_eq!(service.power_mode(), PowerMode::Balanced);
    must_ok(service.update_thermal(ThermalTelemetry::new(76, 35, 30)));
    assert_eq!(service.thermal_level(), ThermalLevel::Hot);
    assert_eq!(service.power_mode(), PowerMode::ThermalThrottle);
    must_ok(service.update_thermal(ThermalTelemetry::new(91, 35, 30)));
    assert_eq!(service.thermal_level(), ThermalLevel::Critical);
    assert_eq!(service.power_mode(), PowerMode::ThermalThrottle);
    must_ok(service.update_battery(critical));
    assert_eq!(service.power_mode(), PowerMode::CriticalBattery);
    must_ok(service.update_battery(BatteryTelemetry::absent()));
    must_ok(service.update_thermal(nominal_thermal()));
    assert_eq!(service.power_mode(), PowerMode::Balanced);

    must_ok(service.tick(109));
    assert_eq!(service.idle_state(), IdleState::Active);
    assert!(!service.auto_suspend_due());
    must_ok(service.tick(110));
    assert_eq!(service.idle_state(), IdleState::DisplayOff);
    assert!(!service.auto_suspend_due());
    must_ok(service.tick(120));
    assert_eq!(service.idle_state(), IdleState::DeepIdle);
    assert!(!service.auto_suspend_due());
    must_ok(service.tick(130));
    assert_eq!(service.idle_state(), IdleState::DeepIdle);
    assert!(service.auto_suspend_due());
    must_ok(service.note_activity(131));
    assert_eq!(service.idle_state(), IdleState::Active);
    assert!(!service.auto_suspend_due());
    assert_eq!(must_err(service.tick(130)), PowerError::MonotonicRegression);
    assert_eq!(
        must_err(service.note_activity(130)),
        PowerError::MonotonicRegression
    );

    let invalid_configs = [
        must_err(PowerConfig::new(0, 20, None, 20, 5)),
        must_err(PowerConfig::new(10, 10, None, 20, 5)),
        must_err(PowerConfig::new(10, 20, Some(20), 20, 5)),
        must_err(PowerConfig::new(10, 20, None, 0, 0)),
        must_err(PowerConfig::new(10, 20, None, 101, 5)),
        must_err(PowerConfig::new(10, 20, None, 20, 20)),
    ];
    assert!(
        invalid_configs
            .iter()
            .all(|error| *error == PowerError::InvalidConfiguration)
    );
    let raw_invalid = PowerConfig {
        display_off_ticks: 0,
        deep_idle_ticks: 20,
        auto_suspend_ticks: None,
        low_battery_percent: 20,
        critical_battery_percent: 5,
    };
    assert_eq!(
        must_err(PowerService::new(
            raw_invalid,
            full_battery(),
            nominal_thermal(),
            100
        )),
        PowerError::InvalidConfiguration
    );
    assert_eq!(
        must_err(PowerService::new(
            config(),
            BatteryTelemetry {
                present: true,
                percent: 200,
                charging: false,
                temperature_c: 25,
            },
            nominal_thermal(),
            100
        )),
        PowerError::InvalidTelemetry
    );
}

#[test]
fn suspend_wake_lock_grants_mappings_and_edits() {
    let (mut service, mut platform) = standard_service();
    let alice = must_ok(service.create_session(ALICE, 1));
    let bob = must_ok(service.create_session(BOB, 1));
    assert_eq!(service.session_count(), 2);
    assert_eq!(service.locked_session_count(), 0);

    assert_eq!(must_ok(service.write_edit(alice, MOUNT_A, 1, 100)), 1);
    assert_eq!(must_ok(service.write_edit(alice, MOUNT_A, 1, 101)), 2);
    assert_eq!(must_ok(service.write_edit(alice, MOUNT_A, 2, 200)), 3);
    assert_eq!(must_ok(service.write_edit(bob, MOUNT_B, 1, 300)), 4);
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(101));
    assert_eq!(service.read_edit(MOUNT_A, 2), Some(200));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(300));
    assert_eq!(service.read_edit(MOUNT_B, 2), None);
    assert!(!must_some(service.mount(MOUNT_A)).durable);
    assert!(!must_some(service.mount(MOUNT_B)).durable);

    let checkpoint = must_ok(service.flush_mount(MOUNT_A, &mut platform));
    assert_eq!(checkpoint.seq, 3);
    assert!(must_some(service.mount(MOUNT_A)).durable);
    assert!(!must_some(service.mount(MOUNT_B)).durable);
    assert_eq!(platform.flush_calls, vec![MOUNT_A]);

    let alice_grant = must_ok(service.issue_grant(alice, GrantKind::Device(DeviceClass::Storage)));
    let bob_grant = must_ok(service.issue_grant(bob, GrantKind::DataRelease));
    assert_eq!(
        must_ok(service.validate_grant(alice_grant)).epoch,
        service.power_epoch()
    );
    must_ok(service.revoke_grant(bob_grant));
    assert_eq!(
        must_err(service.validate_grant(bob_grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(service.active_grant_count(), 1);
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::PowerButton),
            101,
            &mut platform
        )),
        PowerError::NotSuspended
    );

    let suspend = must_ok(service.suspend(105, SuspendReason::UserRequest, &mut platform));
    assert_eq!(suspend.cycle, 1);
    assert_eq!(suspend.reason, SuspendReason::UserRequest);
    assert_eq!(suspend.devices_quiesced, 4);
    assert_eq!(suspend.mounts_flushed, 2);
    assert_eq!(suspend.grants_invalidated, 1);
    assert_eq!(suspend.sessions_locked, 2);
    assert_eq!(suspend.epoch, 1);
    assert_eq!(service.state(), PowerState::Suspended);
    let suspended = must_ok(service.reconcile());
    assert_eq!(suspended.state, PowerState::Suspended);
    assert_eq!(suspended.devices_mapped, 0);
    assert_eq!(suspended.mounts_durable, 2);
    assert_eq!(suspended.locked_sessions, 2);
    assert_eq!(suspended.unlocked_sessions, 0);
    assert_eq!(suspended.active_grants, 0);
    assert_eq!(suspended.stale_grants_active, 0);
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(!view.mapped);
        assert!(view.suspended);
        assert_eq!(view.generation, 1);
    }
    assert!(must_some(service.mount(MOUNT_A)).suspended);
    assert!(must_some(service.mount(MOUNT_B)).suspended);

    assert_eq!(
        must_err(service.write_edit(alice, MOUNT_A, 1, 999)),
        PowerError::Suspended
    );
    assert_eq!(
        must_err(service.flush_mount(MOUNT_A, &mut platform)),
        PowerError::Suspended
    );
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(alice, ALICE, 1))),
        PowerError::Suspended
    );
    assert_eq!(
        must_err(service.issue_grant(alice, GrantKind::DataRelease)),
        PowerError::Suspended
    );
    assert_eq!(
        must_err(service.create_session(3, 1)),
        PowerError::Suspended
    );
    assert_eq!(
        must_err(service.send_input(KEYBOARD, 110)),
        PowerError::Suspended
    );
    assert_eq!(must_err(service.note_activity(110)), PowerError::Suspended);
    assert_eq!(
        must_err(service.suspend(110, SuspendReason::UserRequest, &mut platform)),
        PowerError::AlreadySuspended
    );
    must_ok(service.tick(110));
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(
        must_err(service.wake(
            WakeRequest::synthetic(WakeSource::Keyboard),
            111,
            &mut platform
        )),
        PowerError::UntrustedWake
    );
    assert_eq!(service.state(), PowerState::Suspended);

    let wake = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::Keyboard),
        120,
        &mut platform,
    ));
    assert_eq!(wake.cycle, 1);
    assert_eq!(wake.source, WakeSource::Keyboard);
    assert_eq!(wake.epoch, 2);
    assert_eq!(wake.devices_restored, 4);
    assert_eq!(wake.input_devices_restored, 2);
    assert_eq!(wake.mounts_verified, 2);
    assert_eq!(wake.sessions_locked, 2);
    assert_eq!(service.state(), PowerState::Running);
    assert_eq!(service.power_epoch(), 2);
    assert_eq!(service.locked_session_count(), 2);
    assert_eq!(service.idle_state(), IdleState::Active);
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(view.mapped);
        assert!(!view.suspended);
        assert_eq!(view.generation, 2);
    }
    for mount in [MOUNT_A, MOUNT_B] {
        let view = must_some(service.mount(mount));
        assert!(!view.suspended);
        assert!(view.durable);
        assert_eq!(view.generation, 2);
    }
    must_ok(service.send_input(KEYBOARD, 121));
    must_ok(service.send_input(POINTER, 122));

    assert_eq!(
        must_err(service.validate_grant(alice_grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(
        must_err(service.validate_grant(bob_grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(service.active_grant_count(), 0);
    assert_eq!(
        must_err(service.issue_grant(alice, GrantKind::DataRelease)),
        PowerError::SessionLocked
    );
    assert_eq!(
        must_err(service.unlock_session(unlock_request(
            alice,
            ALICE,
            1,
            InputProvenance::SyntheticScripted
        ))),
        PowerError::UntrustedInput
    );
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(alice, BOB, 1))),
        PowerError::InvalidCredential
    );
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(alice, ALICE, 2))),
        PowerError::InvalidCredential
    );
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(99, ALICE, 1))),
        PowerError::UnknownSession
    );
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    assert_eq!(service.locked_session_count(), 1);
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(alice, ALICE, 1))),
        PowerError::SessionNotLocked
    );
    let new_grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
    let active = must_ok(service.validate_grant(new_grant));
    assert_eq!(active.epoch, 2);
    assert!(active.active);
    assert_eq!(
        must_err(service.validate_grant(alice_grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(101));
    assert_eq!(service.read_edit(MOUNT_A, 2), Some(200));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(300));
    assert_eq!(must_ok(service.write_edit(alice, MOUNT_A, 3, 400)), 5);

    must_ok(service.lock_session(alice));
    assert_eq!(
        must_err(service.validate_grant(new_grant)),
        PowerError::GrantRevoked
    );
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));

    must_ok(service.revoke_session(bob));
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(bob, BOB, 1))),
        PowerError::SessionRevoked
    );
    assert_eq!(
        must_err(service.write_edit(bob, MOUNT_A, 9, 9)),
        PowerError::SessionRevoked
    );
    assert_eq!(
        must_err(service.issue_grant(bob, GrantKind::DataRelease)),
        PowerError::SessionRevoked
    );
    assert_eq!(
        must_err(service.lock_session(99)),
        PowerError::UnknownSession
    );
    assert_eq!(
        must_err(service.revoke_session(99)),
        PowerError::UnknownSession
    );

    let rotating_grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
    must_ok(service.rotate_credential(alice, 2));
    assert_eq!(
        must_err(service.validate_grant(rotating_grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(
        must_err(service.unlock_session(hardware_unlock(alice, ALICE, 1))),
        PowerError::InvalidCredential
    );
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 2)));
    assert_eq!(
        must_err(service.rotate_credential(alice, 0)),
        PowerError::InvalidConfiguration
    );
    assert_eq!(
        must_err(service.rotate_credential(bob, 2)),
        PowerError::SessionRevoked
    );

    let stats = service.stats();
    assert_eq!(stats.suspend_cycles, 1);
    assert_eq!(stats.wake_cycles, 1);
    assert_eq!(stats.device_restores, 4);
    assert_eq!(stats.input_device_restores, 2);
    assert_eq!(stats.mount_verifications, 2);
    assert_eq!(stats.sessions_locked_on_resume, 2);
    assert_eq!(stats.failed_wakes, 1);
    assert_eq!(stats.input_events, 2);
    let final_state = must_ok(service.reconcile());
    assert_eq!(final_state.state, PowerState::Running);
    assert_eq!(final_state.devices_mapped, 4);
    assert_eq!(final_state.input_devices_mapped, 2);
}

#[test]
fn suspend_failures_roll_back_or_fail_closed() {
    let (mut service, mut platform) = standard_service();
    let alice = must_ok(service.create_session(ALICE, 1));
    must_ok(service.write_edit(alice, MOUNT_A, 1, 10));
    must_ok(service.write_edit(alice, MOUNT_B, 1, 20));
    let grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));

    platform.fail_flush = Some(MOUNT_B);
    assert_eq!(
        must_err(service.suspend(105, SuspendReason::UserRequest, &mut platform)),
        PowerError::Platform(PlatformError::Corrupt)
    );
    assert_eq!(service.state(), PowerState::Running);
    assert_eq!(service.locked_session_count(), 1);
    assert_eq!(service.stats().failed_suspends, 1);
    assert_eq!(
        must_err(service.validate_grant(grant)),
        PowerError::GrantRevoked
    );
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(10));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(20));
    assert!(must_some(service.mount(MOUNT_A)).durable);
    assert!(!must_some(service.mount(MOUNT_B)).durable);
    assert!(platform.quiesce_calls.is_empty());
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(view.mapped);
        assert_eq!(view.generation, 1);
    }
    must_ok(service.reconcile());
    assert_eq!(
        must_err(service.write_edit(alice, MOUNT_A, 2, 30)),
        PowerError::SessionLocked
    );
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    let grant_after_failure = must_ok(service.issue_grant(alice, GrantKind::DataRelease));

    platform.fail_quiesce = Some(NVME);
    assert_eq!(
        must_err(service.suspend(110, SuspendReason::LidClosed, &mut platform)),
        PowerError::Platform(PlatformError::Busy)
    );
    assert_eq!(service.state(), PowerState::Running);
    assert_eq!(service.stats().failed_suspends, 2);
    assert_eq!(
        must_err(service.validate_grant(grant_after_failure)),
        PowerError::GrantRevoked
    );
    assert_eq!(
        platform.restore_calls,
        vec![(KEYBOARD, 1), (POINTER, 1)],
        "quiesced devices must be restored with their prior generation"
    );
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(view.mapped);
        assert!(!view.suspended);
        assert_eq!(view.generation, 1);
    }
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(10));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(20));
    must_ok(service.reconcile());
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    let grant_after_retry = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
    let report = must_ok(service.suspend(115, SuspendReason::UserRequest, &mut platform));
    assert_eq!(report.grants_invalidated, 1);
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(
        must_err(service.validate_grant(grant_after_retry)),
        PowerError::GrantRevoked
    );
    let wake = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::PowerButton),
        120,
        &mut platform,
    ));
    assert_eq!(wake.devices_restored, 4);
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(10));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(20));

    let (mut fail_closed, mut fail_platform) = standard_service();
    let session = must_ok(fail_closed.create_session(ALICE, 1));
    must_ok(fail_closed.write_edit(session, MOUNT_A, 1, 7));
    fail_platform.fail_quiesce = Some(POINTER);
    fail_platform.fail_restore_persistent = Some(KEYBOARD);
    assert_eq!(
        must_err(fail_closed.suspend(105, SuspendReason::UserRequest, &mut fail_platform)),
        PowerError::Platform(PlatformError::Busy)
    );
    assert_eq!(fail_closed.state(), PowerState::Suspended);
    assert_eq!(fail_closed.stats().failed_suspends, 1);
    assert_eq!(fail_closed.stats().rollback_failures, 1);
    let closed = must_ok(fail_closed.reconcile());
    assert_eq!(closed.state, PowerState::Suspended);
    assert_eq!(closed.devices_mapped, 0);
    assert_eq!(closed.locked_sessions, 1);
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(fail_closed.device(id));
        assert!(!view.mapped);
        assert!(view.suspended);
    }
    fail_platform.clear_failures();
    let recovered = must_ok(fail_closed.wake(
        WakeRequest::trusted(WakeSource::PowerButton),
        120,
        &mut fail_platform,
    ));
    assert_eq!(recovered.devices_restored, 4);
    assert_eq!(fail_closed.state(), PowerState::Running);
    assert_eq!(fail_closed.read_edit(MOUNT_A, 1), Some(7));
    assert_eq!(fail_closed.locked_session_count(), 1);
    must_ok(fail_closed.reconcile());
}

#[test]
fn wake_failures_roll_back_and_detect_corruption_and_mapping_mismatch() {
    let (mut service, mut platform) = standard_service();
    let alice = must_ok(service.create_session(ALICE, 1));
    must_ok(service.write_edit(alice, MOUNT_A, 1, 111));
    must_ok(service.write_edit(alice, MOUNT_B, 1, 222));
    let _grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
    must_ok(service.suspend(105, SuspendReason::UserRequest, &mut platform));

    assert_eq!(
        must_err(service.wake(
            WakeRequest::synthetic(WakeSource::Keyboard),
            106,
            &mut platform
        )),
        PowerError::UntrustedWake
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(
        platform.quiesce_calls,
        vec![KEYBOARD, POINTER, NVME, DISPLAY]
    );

    platform.fail_restore = Some(POINTER);
    let quiesce_before_failed_wake = platform.quiesce_calls.len();
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::Keyboard),
            107,
            &mut platform
        )),
        PowerError::Platform(PlatformError::Timeout)
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(service.stats().failed_wakes, 2);
    assert_eq!(
        platform.quiesce_calls[quiesce_before_failed_wake..],
        [KEYBOARD]
    );
    assert_eq!(service.locked_session_count(), 1);
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(!view.mapped);
        assert_eq!(view.generation, 1);
    }
    must_ok(service.reconcile());

    let wake_one = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::Keyboard),
        110,
        &mut platform,
    ));
    assert_eq!(wake_one.cycle, 1);
    assert_eq!(wake_one.epoch, 2);
    assert_eq!(wake_one.devices_restored, 4);
    assert_eq!(wake_one.sessions_locked, 1);
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(111));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(222));
    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    must_ok(service.write_edit(alice, MOUNT_A, 2, 333));

    must_ok(service.suspend(115, SuspendReason::UserRequest, &mut platform));
    platform.fail_verify = Some(MOUNT_B);
    let quiesce_before_failed_verify = platform.quiesce_calls.len();
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::PowerButton),
            120,
            &mut platform
        )),
        PowerError::Platform(PlatformError::Corrupt)
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(service.stats().failed_wakes, 3);
    assert_eq!(
        platform.quiesce_calls[quiesce_before_failed_verify..],
        [KEYBOARD, POINTER, NVME, DISPLAY]
    );
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(!view.mapped);
        assert_eq!(view.generation, 2);
    }
    must_ok(service.reconcile());
    let wake_two = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::PowerButton),
        125,
        &mut platform,
    ));
    assert_eq!(wake_two.cycle, 2);
    assert_eq!(wake_two.epoch, 3);
    assert_eq!(service.read_edit(MOUNT_A, 2), Some(333));
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        assert_eq!(must_some(service.device(id)).generation, 3);
    }

    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    must_ok(service.write_edit(alice, MOUNT_B, 2, 444));
    must_ok(service.suspend(130, SuspendReason::UserRequest, &mut platform));
    platform.corrupt_checkpoint(MOUNT_A);
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::LidOpen),
            135,
            &mut platform
        )),
        PowerError::Platform(PlatformError::Corrupt)
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(service.stats().failed_wakes, 4);
    must_ok(service.reconcile());
    let expected_checkpoint = must_some(service.mount(MOUNT_A)).checkpoint;
    platform.repair_checkpoint(MOUNT_A, expected_checkpoint);
    let wake_three = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::LidOpen),
        140,
        &mut platform,
    ));
    assert_eq!(wake_three.cycle, 3);
    assert_eq!(wake_three.epoch, 4);
    assert_eq!(service.read_edit(MOUNT_B, 2), Some(444));

    must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
    must_ok(service.suspend(145, SuspendReason::LowBattery, &mut platform));
    platform.wrong_mapping = Some(NVME);
    let quiesce_before_mismatch = platform.quiesce_calls.len();
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::RtcAlarm),
            150,
            &mut platform
        )),
        PowerError::MappingMismatch(NVME)
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(service.stats().failed_wakes, 5);
    assert_eq!(
        platform.quiesce_calls[quiesce_before_mismatch..],
        [KEYBOARD, POINTER, NVME],
        "mismatched restore must be rolled back with prior restores"
    );
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(!view.mapped);
        assert!(view.suspended);
        assert_eq!(view.generation, 4);
    }
    must_ok(service.reconcile());
    let wake_four = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::RtcAlarm),
        155,
        &mut platform,
    ));
    assert_eq!(wake_four.cycle, 4);
    assert_eq!(wake_four.epoch, 5);
    assert_eq!(wake_four.input_devices_restored, 2);
    for id in [KEYBOARD, POINTER, NVME, DISPLAY] {
        let view = must_some(service.device(id));
        assert!(view.mapped);
        assert!(!view.suspended);
        assert_eq!(view.generation, 5);
    }
    for mount in [MOUNT_A, MOUNT_B] {
        let view = must_some(service.mount(mount));
        assert!(view.durable);
        assert_eq!(view.generation, 5);
    }
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(111));
    assert_eq!(service.read_edit(MOUNT_A, 2), Some(333));
    assert_eq!(service.read_edit(MOUNT_B, 1), Some(222));
    assert_eq!(service.read_edit(MOUNT_B, 2), Some(444));
    must_ok(service.send_input(KEYBOARD, 156));
    must_ok(service.send_input(POINTER, 156));
    assert_eq!(service.stats().failed_wakes, 5);
    assert_eq!(service.stats().wake_cycles, 4);
    let reconciliation = must_ok(service.reconcile());
    assert_eq!(reconciliation.devices_mapped, 4);
    assert_eq!(reconciliation.input_devices_mapped, 2);
    assert_eq!(reconciliation.stale_grants_active, 0);
}

#[test]
fn monotonic_regression_does_not_mutate_power_state() {
    let mut service = new_service();
    must_ok(service.add_device(device_spec(KEYBOARD, DeviceClass::Input, 1, 0x10)));
    must_ok(service.add_mount(MOUNT_A));
    let alice = must_ok(service.create_session(ALICE, 1));
    let grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
    must_ok(service.write_edit(alice, MOUNT_A, 1, 55));
    let mut platform = TestPlatform::new();

    assert_eq!(
        must_err(service.suspend(99, SuspendReason::UserRequest, &mut platform)),
        PowerError::MonotonicRegression
    );
    assert_eq!(service.state(), PowerState::Running);
    assert!(!must_some(service.session(alice)).locked);
    assert!(must_ok(service.validate_grant(grant)).active);
    assert_eq!(service.stats().failed_suspends, 0);
    assert!(platform.flush_calls.is_empty());
    assert!(platform.quiesce_calls.is_empty());
    must_ok(service.reconcile());

    must_ok(service.suspend(105, SuspendReason::UserRequest, &mut platform));
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::PowerButton),
            104,
            &mut platform
        )),
        PowerError::MonotonicRegression
    );
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(service.stats().failed_wakes, 0);
    assert!(platform.restore_calls.is_empty());
    assert!(platform.verify_calls.is_empty());
    must_ok(service.reconcile());

    let wake = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::PowerButton),
        110,
        &mut platform,
    ));
    assert_eq!(wake.devices_restored, 1);
    assert_eq!(wake.input_devices_restored, 1);
    assert_eq!(wake.mounts_verified, 1);
    assert_eq!(wake.sessions_locked, 1);
    assert_eq!(service.read_edit(MOUNT_A, 1), Some(55));
}

#[test]
fn keyboard_or_pointer_wake_requires_registered_input_device() {
    let mut service = new_service();
    must_ok(service.add_device(device_spec(NVME, DeviceClass::Storage, 2, 0x20)));
    let mut platform = TestPlatform::new();
    must_ok(service.suspend(105, SuspendReason::UserRequest, &mut platform));
    let restores_before = platform.restore_calls.len();

    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::Keyboard),
            110,
            &mut platform
        )),
        PowerError::InputUnavailable
    );
    assert_eq!(
        must_err(service.wake(
            WakeRequest::trusted(WakeSource::Pointer),
            111,
            &mut platform
        )),
        PowerError::InputUnavailable
    );
    assert_eq!(service.stats().failed_wakes, 2);
    assert_eq!(service.state(), PowerState::Suspended);
    assert_eq!(platform.restore_calls.len(), restores_before);
    must_ok(service.reconcile());

    let wake = must_ok(service.wake(
        WakeRequest::trusted(WakeSource::RtcAlarm),
        112,
        &mut platform,
    ));
    assert_eq!(wake.devices_restored, 1);
    assert_eq!(wake.input_devices_restored, 0);
}

#[test]
fn capacity_and_error_paths() {
    let mut service = new_service();
    let invalid_domain = DeviceSpec {
        id: 1,
        class: DeviceClass::Input,
        domain: 0,
        bus_address: 1,
    };
    assert_eq!(
        must_err(service.add_device(invalid_domain)),
        PowerError::InvalidConfiguration
    );
    assert_eq!(
        must_err(DeviceSpec::new(0, DeviceClass::Input, 1, 1)),
        PowerError::InvalidConfiguration
    );
    for index in 0..MAX_DEVICES {
        let id = u16::try_from(index + 1).unwrap_or(u16::MAX);
        must_ok(service.add_device(device_spec(id, DeviceClass::Network, 1, id)));
    }
    assert_eq!(
        must_err(service.add_device(device_spec(1, DeviceClass::Input, 1, 2))),
        PowerError::DuplicateDevice
    );
    let overflow_id = u16::try_from(MAX_DEVICES + 1).unwrap_or(u16::MAX);
    assert_eq!(
        must_err(service.add_device(device_spec(overflow_id, DeviceClass::Input, 1, 3))),
        PowerError::CapacityReached
    );
    assert_eq!(
        must_err(service.add_mount(0)),
        PowerError::InvalidConfiguration
    );
    for index in 0..MAX_MOUNTS {
        let id = u16::try_from(index + 1).unwrap_or(u16::MAX);
        must_ok(service.add_mount(id));
    }
    assert_eq!(must_err(service.add_mount(1)), PowerError::DuplicateMount);
    let overflow_mount = u16::try_from(MAX_MOUNTS + 1).unwrap_or(u16::MAX);
    assert_eq!(
        must_err(service.add_mount(overflow_mount)),
        PowerError::CapacityReached
    );

    assert_eq!(
        must_err(service.create_session(0, 1)),
        PowerError::InvalidConfiguration
    );
    assert_eq!(
        must_err(service.create_session(1, 0)),
        PowerError::InvalidConfiguration
    );
    let mut first_session = 0;
    for index in 0..MAX_SESSIONS {
        let principal = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let session = must_ok(service.create_session(principal, 1));
        if index == 0 {
            first_session = session;
        }
    }
    assert_eq!(
        must_err(service.create_session(99, 1)),
        PowerError::CapacityReached
    );

    let mut grants = Vec::new();
    for _ in 0..MAX_GRANTS {
        grants.push(must_ok(
            service.issue_grant(first_session, GrantKind::DataRelease),
        ));
    }
    assert_eq!(
        must_err(service.issue_grant(first_session, GrantKind::DataRelease)),
        PowerError::CapacityReached
    );
    must_ok(service.revoke_grant(grants[0]));
    must_ok(service.revoke_grant(grants[0]));
    let replacement = must_ok(service.issue_grant(first_session, GrantKind::DataRelease));
    assert!(replacement > grants[MAX_GRANTS - 1]);
    assert_eq!(
        must_err(service.validate_grant(grants[0])),
        PowerError::UnknownGrant
    );
    assert!(must_ok(service.validate_grant(replacement)).active);
    assert_eq!(
        must_err(service.revoke_grant(999_999)),
        PowerError::UnknownGrant
    );
    assert_eq!(
        must_err(service.validate_grant(999_999)),
        PowerError::UnknownGrant
    );
    assert_eq!(service.active_grant_count(), MAX_GRANTS);

    for key in 0..MAX_EDITS {
        let key = u32::try_from(key).unwrap_or(u32::MAX);
        must_ok(service.write_edit(first_session, 1, key, key));
    }
    assert_eq!(service.edit_count(), MAX_EDITS);
    assert_eq!(
        must_err(service.write_edit(
            first_session,
            1,
            u32::try_from(MAX_EDITS).unwrap_or(u32::MAX),
            1
        )),
        PowerError::EditCapacityReached
    );
    assert!(must_ok(service.write_edit(first_session, 1, 0, 7)) > MAX_EDITS as u64);
    assert_eq!(service.read_edit(1, 0), Some(7));
    assert_eq!(service.read_edit(2, 0), None);
    assert_eq!(
        must_err(service.write_edit(99, 1, 0, 1)),
        PowerError::UnknownSession
    );
    assert_eq!(
        must_err(service.write_edit(first_session, 99, 0, 1)),
        PowerError::UnknownMount
    );
    assert_eq!(
        must_err(service.flush_mount(99, &mut TestPlatform::new())),
        PowerError::UnknownMount
    );
    assert_eq!(must_some(service.mount(1)).id, 1);
    assert_eq!(service.mount(99), None);
    assert_eq!(service.device(1).map(|view| view.spec.id), Some(1));
    assert_eq!(service.device(99), None);
    assert_eq!(
        must_err(service.send_input(99, 100)),
        PowerError::UnknownDevice
    );
    assert_eq!(
        must_err(service.send_input(1, 100)),
        PowerError::NotInputDevice
    );
    assert_eq!(service.device_count(), MAX_DEVICES);
    assert_eq!(service.input_device_count(), 0);
    assert_eq!(service.mount_count(), MAX_MOUNTS);
    assert_eq!(service.session_count(), MAX_SESSIONS);

    let mut minimal = new_service();
    must_ok(minimal.add_device(device_spec(KEYBOARD, DeviceClass::Input, 1, 0x10)));
    must_ok(minimal.send_input(KEYBOARD, 100));
    assert_eq!(
        must_err(minimal.send_input(KEYBOARD, 99)),
        PowerError::MonotonicRegression
    );
    assert_eq!(minimal.input_device_count(), 1);
    let empty_view: Option<DeviceView> = minimal.device(KEYBOARD);
    assert!(matches!(empty_view, Some(DeviceView { mapped: true, .. })));
    let empty_mount_view: Option<MountView> = minimal.mount(1);
    assert_eq!(empty_mount_view, None);
    assert_eq!(must_err(minimal.revoke_grant(1)), PowerError::UnknownGrant);
    assert_eq!(
        must_err(minimal.unlock_session(hardware_unlock(1, 1, 1))),
        PowerError::UnknownSession
    );
    assert_eq!(
        must_err(minimal.issue_grant(1, GrantKind::DataRelease)),
        PowerError::UnknownSession
    );
}

#[test]
fn suspend_wake_100_cycles_mixed_load() {
    let mut service = new_service();
    add_standard_devices(&mut service);
    must_ok(service.add_mount(MOUNT_A));
    must_ok(service.add_mount(MOUNT_B));
    let alice = must_ok(service.create_session(ALICE, 1));
    let bob = must_ok(service.create_session(BOB, 1));
    must_ok(service.lock_session(bob));
    let mut platform = TestPlatform::new();

    let mounts = [MOUNT_A, MOUNT_B];
    let device_ids = [KEYBOARD, POINTER, NVME, DISPLAY];
    let mut expected_edits = [[0u32; 6]; 2];
    let mut random_state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut now: u64 = 100;
    let mut expected_epoch: u64 = 1;
    let mut injected_failures: u64 = 0;
    let mut idle_timeouts: u64 = 0;
    let mut revived_grants: u64 = 0;
    let mut rejected_grants: u64 = 0;
    let mut edits_written: u64 = 0;
    let mut edits_verified: u64 = 0;
    let mut mappings_verified: u64 = 0;
    let mut input_restores_verified: u64 = 0;
    let mut sessions_locked_cycles: u64 = 0;

    for cycle in 0..100usize {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 7;
        random_state ^= random_state << 17;
        let delta = 1 + (random_state % 11);
        now += delta;
        must_ok(service.tick(now));

        assert!(!must_some(service.session(alice)).locked);
        assert!(must_some(service.session(bob)).locked);

        let suspend_reason;
        if cycle % 10 == 3 {
            must_ok(service.note_activity(now));
            now += 10;
            must_ok(service.tick(now));
            assert_eq!(service.idle_state(), IdleState::DisplayOff);
            assert!(!service.auto_suspend_due());
            now += 10;
            must_ok(service.tick(now));
            assert_eq!(service.idle_state(), IdleState::DeepIdle);
            assert!(!service.auto_suspend_due());
            now += 10;
            must_ok(service.tick(now));
            assert!(service.auto_suspend_due());
            suspend_reason = SuspendReason::IdleTimeout;
            idle_timeouts += 1;
        } else {
            must_ok(service.note_activity(now));
            assert_eq!(service.idle_state(), IdleState::Active);
            assert!(!service.auto_suspend_due());
            suspend_reason = match cycle % 4 {
                0 => SuspendReason::UserRequest,
                1 => SuspendReason::LowBattery,
                2 => SuspendReason::LidClosed,
                _ => SuspendReason::UserRequest,
            };
        }

        let percent = match cycle % 10 {
            0 => 5,
            1 => 15,
            2 => 25,
            _ => 80,
        };
        let battery = BatteryTelemetry {
            present: true,
            percent,
            charging: cycle % 3 == 0,
            temperature_c: 20 + i16::try_from(cycle % 20).unwrap_or(0),
        };
        must_ok(service.update_battery(battery));
        assert_eq!(service.battery(), battery);
        let thermal = ThermalTelemetry::new(
            35 + i16::try_from(cycle % 60).unwrap_or(0),
            30 + i16::try_from(cycle % 20).unwrap_or(0),
            28 + i16::try_from(cycle % 15).unwrap_or(0),
        );
        must_ok(service.update_thermal(thermal));
        assert_eq!(service.thermal(), thermal);
        assert_eq!(service.thermal_level(), thermal.level());
        assert_eq!(service.power_mode(), expected_power_mode(battery, thermal));
        if cycle % 19 == 0 {
            let invalid = BatteryTelemetry {
                present: true,
                percent: 250,
                charging: false,
                temperature_c: 25,
            };
            assert_eq!(
                must_err(service.update_battery(invalid)),
                PowerError::InvalidTelemetry
            );
            assert_eq!(service.battery(), battery);
        }

        for (mount_index, mount) in mounts.iter().enumerate() {
            for key_index in 0..6u32 {
                let value = (random_state & 0xffff_ffff) as u32;
                must_ok(service.write_edit(alice, *mount, key_index + 1, value));
                expected_edits[mount_index][key_index as usize] = value;
                edits_written += 1;
            }
        }
        assert_eq!(
            must_err(service.write_edit(bob, MOUNT_A, 99, 1)),
            PowerError::SessionLocked
        );
        if cycle % 4 == 0 {
            let mount = mounts[cycle % 2];
            must_ok(service.flush_mount(mount, &mut platform));
            assert!(must_some(service.mount(mount)).durable);
        }

        let active_grant =
            must_ok(service.issue_grant(alice, GrantKind::Device(DeviceClass::Storage)));
        let second_grant = must_ok(service.issue_grant(alice, GrantKind::DataRelease));
        must_ok(service.validate_grant(active_grant));
        if cycle % 2 == 0 {
            must_ok(service.revoke_grant(second_grant));
            assert_eq!(
                must_err(service.validate_grant(second_grant)),
                PowerError::GrantRevoked
            );
        } else {
            must_ok(service.validate_grant(second_grant));
        }
        let grants_to_check = [active_grant, second_grant];
        let active_before_suspend = u32::try_from(service.active_grant_count()).unwrap_or(0);
        assert!(active_before_suspend == 1 || active_before_suspend == 2);

        let before_devices: [u32; 4] = [
            must_some(service.device(KEYBOARD)).generation,
            must_some(service.device(POINTER)).generation,
            must_some(service.device(NVME)).generation,
            must_some(service.device(DISPLAY)).generation,
        ];
        let before_mounts: [u64; 2] = [
            must_some(service.mount(MOUNT_A)).generation,
            must_some(service.mount(MOUNT_B)).generation,
        ];

        let suspend = must_ok(service.suspend(now, suspend_reason, &mut platform));
        assert_eq!(suspend.cycle, u64::try_from(cycle + 1).unwrap_or(0));
        assert_eq!(suspend.reason, suspend_reason);
        assert_eq!(suspend.devices_quiesced, 4);
        assert_eq!(suspend.mounts_flushed, 2);
        assert_eq!(suspend.grants_invalidated, active_before_suspend);
        assert_eq!(suspend.sessions_locked, 2);
        assert_eq!(suspend.epoch, expected_epoch);
        assert_eq!(service.state(), PowerState::Suspended);
        let suspended = must_ok(service.reconcile());
        assert_eq!(suspended.state, PowerState::Suspended);
        assert_eq!(suspended.devices_mapped, 0);
        assert_eq!(suspended.input_devices_mapped, 0);
        assert_eq!(suspended.mounts_durable, 2);
        assert_eq!(suspended.locked_sessions, 2);
        assert_eq!(suspended.unlocked_sessions, 0);
        assert_eq!(suspended.active_grants, 0);
        assert_eq!(suspended.stale_grants_active, 0);
        for id in device_ids {
            let view = must_some(service.device(id));
            assert!(!view.mapped);
            assert!(view.suspended);
        }

        let injection = if cycle % 25 == 7 {
            1
        } else if cycle % 25 == 17 {
            2
        } else {
            0
        };
        if injection != 0 {
            now += 1;
            if injection == 1 {
                platform.fail_restore = Some(if cycle % 2 == 0 { POINTER } else { NVME });
                assert_eq!(
                    must_err(service.wake(
                        WakeRequest::trusted(WakeSource::PowerButton),
                        now,
                        &mut platform
                    )),
                    PowerError::Platform(PlatformError::Timeout)
                );
            } else {
                platform.fail_verify = Some(MOUNT_A);
                assert_eq!(
                    must_err(service.wake(
                        WakeRequest::trusted(WakeSource::PowerButton),
                        now,
                        &mut platform
                    )),
                    PowerError::Platform(PlatformError::Corrupt)
                );
            }
            injected_failures += 1;
            assert_eq!(service.state(), PowerState::Suspended);
            assert_eq!(service.locked_session_count(), 2);
            assert_eq!(service.active_grant_count(), 0);
            for id in device_ids {
                let view = must_some(service.device(id));
                assert!(!view.mapped);
                assert!(view.suspended);
            }
            let failed_reconcile = must_ok(service.reconcile());
            assert_eq!(failed_reconcile.state, PowerState::Suspended);
            assert_eq!(failed_reconcile.unlocked_sessions, 0);
            assert_eq!(failed_reconcile.active_grants, 0);
        }

        now += 1;
        let source = match cycle % 4 {
            0 => WakeSource::PowerButton,
            1 => WakeSource::Keyboard,
            2 => WakeSource::Pointer,
            _ => WakeSource::RtcAlarm,
        };
        let wake = must_ok(service.wake(WakeRequest::trusted(source), now, &mut platform));
        expected_epoch += 1;
        assert_eq!(wake.cycle, u64::try_from(cycle + 1).unwrap_or(0));
        assert_eq!(wake.source, source);
        assert_eq!(wake.epoch, expected_epoch);
        assert_eq!(wake.devices_restored, 4);
        assert_eq!(wake.input_devices_restored, 2);
        assert_eq!(wake.mounts_verified, 2);
        assert_eq!(wake.sessions_locked, 2);
        assert_eq!(service.state(), PowerState::Running);
        assert_eq!(service.locked_session_count(), 2);
        assert_eq!(must_ok(service.reconcile()).unlocked_sessions, 0);
        sessions_locked_cycles += 1;
        assert_eq!(service.power_epoch(), expected_epoch);

        for (index, id) in device_ids.iter().enumerate() {
            let view = must_some(service.device(*id));
            assert!(view.mapped);
            assert!(!view.suspended);
            assert_eq!(view.generation, before_devices[index] + 1);
            assert_eq!(
                view.spec.domain,
                match id {
                    &KEYBOARD | &POINTER => 1,
                    &NVME => 2,
                    _ => 3,
                }
            );
            mappings_verified += 1;
            if view.spec.is_input() {
                input_restores_verified += 1;
            }
        }
        for (index, mount_id) in mounts.iter().enumerate() {
            let view = must_some(service.mount(*mount_id));
            assert!(!view.suspended);
            assert!(view.durable);
            assert_eq!(view.generation, before_mounts[index] + 1);
        }
        for (mount_index, mount) in mounts.iter().enumerate() {
            for (key_index, expected) in expected_edits[mount_index].iter().enumerate() {
                let key = u32::try_from(key_index + 1).unwrap_or(u32::MAX);
                assert_eq!(service.read_edit(*mount, key), Some(*expected));
                edits_verified += 1;
            }
        }

        for grant in grants_to_check {
            match service.validate_grant(grant) {
                Ok(_) => revived_grants += 1,
                Err(
                    PowerError::GrantRevoked | PowerError::GrantStale | PowerError::UnknownGrant,
                ) => rejected_grants += 1,
                Err(_) => unreachable!("unexpected grant error"),
            }
        }
        assert_eq!(service.active_grant_count(), 0);
        let resumed = must_ok(service.reconcile());
        assert_eq!(resumed.state, PowerState::Running);
        assert_eq!(resumed.devices_mapped, 4);
        assert_eq!(resumed.input_devices_mapped, 2);
        assert_eq!(resumed.locked_sessions, 2);
        assert_eq!(resumed.unlocked_sessions, 0);
        assert_eq!(resumed.active_grants, 0);
        assert_eq!(resumed.stale_grants_active, 0);

        must_ok(service.send_input(KEYBOARD, now));
        must_ok(service.send_input(POINTER, now));
        assert_eq!(
            must_err(service.unlock_session(unlock_request(
                alice,
                ALICE,
                1,
                InputProvenance::SyntheticScripted
            ))),
            PowerError::UntrustedInput
        );
        assert_eq!(
            must_err(service.unlock_session(hardware_unlock(alice, ALICE, 2))),
            PowerError::InvalidCredential
        );
        assert_eq!(service.locked_session_count(), 2);
        must_ok(service.unlock_session(hardware_unlock(alice, ALICE, 1)));
        assert_eq!(service.locked_session_count(), 1);
        assert!(must_some(service.session(bob)).locked);
        assert!(!must_some(service.session(alice)).locked);
    }

    let stats = service.stats();
    assert_eq!(stats.suspend_cycles, 100);
    assert_eq!(stats.wake_cycles, 100);
    assert_eq!(stats.failed_wakes, injected_failures);
    assert_eq!(stats.failed_suspends, 0);
    assert_eq!(stats.device_restores, 400);
    assert_eq!(stats.input_device_restores, 200);
    assert_eq!(stats.mount_verifications, 200);
    assert_eq!(stats.sessions_locked_on_resume, 200);
    assert_eq!(stats.edits_written, edits_written);
    assert_eq!(stats.input_events, 200);
    assert_eq!(stats.rollback_failures, 0);
    assert_eq!(revived_grants, 0);
    assert_eq!(injected_failures, 8);
    assert_eq!(idle_timeouts, 10);
    assert_eq!(edits_written, 1200);
    assert_eq!(edits_verified, 1200);
    assert_eq!(mappings_verified, 400);
    assert_eq!(input_restores_verified, 200);
    assert_eq!(sessions_locked_cycles, 100);
    assert!(rejected_grants >= 200);

    let final_state = must_ok(service.reconcile());
    assert_eq!(final_state.state, PowerState::Running);
    assert_eq!(final_state.devices_total, 4);
    assert_eq!(final_state.devices_mapped, 4);
    assert_eq!(final_state.input_devices_mapped, 2);
    assert_eq!(final_state.mounts_durable, 2);
    assert_eq!(final_state.active_grants, 0);
    assert_eq!(final_state.locked_sessions, 1);
    assert_eq!(final_state.unlocked_sessions, 1);
    assert_eq!(final_state.stale_grants_active, 0);

    println!(
        "POWER_DRILL status=pass_simulated cycles=100 suspend_wakes=100 edits_acknowledged={edits_written} edits_preserved={edits_verified} mappings_restored={mappings_verified} input_restores={input_restores_verified} sessions_locked_on_resume={sessions_locked_cycles} locked_sessions_observed=2 revoked_grants_rejected={rejected_grants} revived_grants={revived_grants} lost_input_devices=0 corrupt_mounts=0 injected_failures={injected_failures} idle_timeouts={idle_timeouts} physical_suspend=blocked physical_hardware=absent"
    );
}
