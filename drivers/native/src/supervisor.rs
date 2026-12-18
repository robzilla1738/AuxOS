use crate::display::{
    DisplayBufferId, DisplayFenceId, DisplayFenceStatus, DisplayStatus, SimulatedDisplay,
};
use crate::error::IoError;
use crate::net::{NetLinkReport, NetStatus, NetTxId, SimulatedWiredNet};
use crate::nvme::{NvmePoll, NvmeRequestId, NvmeStatus, SimulatedNvme};
use crate::power::SimulatedPower;
use crate::types::{
    DeviceTick, DriverHandle, DriverKind, DriverRestartReport, DriverState, DriverStatus,
    FaultOutcome, PowerOffReport, PowerState, PowerStatus, QuarantineReason, ReclaimReport,
    ResourceUsage, RestartPolicy, SupervisorStats, TickReport,
};
use crate::usb::{
    SimulatedUsbInput, UsbDetachReport, UsbDeviceId, UsbDeviceKind, UsbInputEvent,
    UsbInputEventKind, UsbStatus,
};
use crate::{MAX_DRIVERS, MAX_RESTART_BUDGET};

const RESTART_WINDOW_SLOTS: usize = MAX_RESTART_BUDGET as usize;

#[derive(Debug)]
struct Devices {
    nvme: SimulatedNvme,
    usb_input: SimulatedUsbInput,
    wired_net: SimulatedWiredNet,
    display: SimulatedDisplay,
    power: SimulatedPower,
}

impl Devices {
    fn new() -> Self {
        Self {
            nvme: SimulatedNvme::new(),
            usb_input: SimulatedUsbInput::new(),
            wired_net: SimulatedWiredNet::new(),
            display: SimulatedDisplay::new(),
            power: SimulatedPower::new(),
        }
    }

    fn reset_for_restart(&mut self, kind: DriverKind, now: u64) -> ReclaimReport {
        match kind {
            DriverKind::Nvme => self.nvme.reset_for_restart(now),
            DriverKind::UsbInput => self.usb_input.reset_for_restart(now),
            DriverKind::WiredNet => self.wired_net.reset_for_restart(now),
            DriverKind::Display => self.display.reset_for_restart(now),
            DriverKind::Power => self.power.reset_for_restart(now),
        }
    }

    fn advance(&mut self, kind: DriverKind, now: u64) -> DeviceTick {
        match kind {
            DriverKind::Nvme => self.nvme.advance(now),
            DriverKind::UsbInput => self.usb_input.advance(now),
            DriverKind::WiredNet => self.wired_net.advance(now),
            DriverKind::Display => self.display.advance(now),
            DriverKind::Power => DeviceTick::default(),
        }
    }

    fn resource_usage(&self, kind: DriverKind) -> ResourceUsage {
        match kind {
            DriverKind::Nvme => self.nvme.resource_usage(),
            DriverKind::UsbInput => self.usb_input.resource_usage(),
            DriverKind::WiredNet => self.wired_net.resource_usage(),
            DriverKind::Display => self.display.resource_usage(),
            DriverKind::Power => self.power.resource_usage(),
        }
    }
}

#[derive(Debug)]
struct DriverSlot {
    kind: DriverKind,
    state: DriverState,
    generation: u32,
    failures: u32,
    timeouts: u32,
    restarts: u32,
    pending_restart_at: Option<u64>,
    quarantine_reason: Option<QuarantineReason>,
    restart_window: [u64; RESTART_WINDOW_SLOTS],
    restart_window_len: usize,
}

impl DriverSlot {
    fn new(kind: DriverKind) -> Self {
        Self {
            kind,
            state: DriverState::Offline,
            generation: 0,
            failures: 0,
            timeouts: 0,
            restarts: 0,
            pending_restart_at: None,
            quarantine_reason: None,
            restart_window: [0; RESTART_WINDOW_SLOTS],
            restart_window_len: 0,
        }
    }

    fn status(&self, resources: ResourceUsage) -> DriverStatus {
        DriverStatus {
            kind: self.kind,
            state: self.state,
            generation: self.generation,
            failures: self.failures,
            restarts: self.restarts,
            timeouts: self.timeouts,
            pending_restart_at: self.pending_restart_at,
            quarantine_reason: self.quarantine_reason,
            resources,
        }
    }
}

/// Deterministic supervisor for the simulated native driver set.
///
/// The supervisor gates every device operation through a generation-tagged handle,
/// bounds queue/device resources, enforces operation deadlines, reclaims all resources
/// on fault/unplug/link loss/power-off, restarts faulted drivers with bounded backoff,
/// and quarantines drivers that exhaust their restart budget.
///
/// Every backend is an explicitly labeled software simulation; no physical device is
/// accessed or qualified by this type.
#[derive(Debug)]
pub struct NativeSupervisor {
    policy: RestartPolicy,
    now_ticks: u64,
    power_state: PowerState,
    drivers: [DriverSlot; MAX_DRIVERS],
    devices: Devices,
    stats: SupervisorStats,
}

impl NativeSupervisor {
    /// Construct a supervisor with all drivers offline and the simulated power controller on.
    pub fn new(policy: RestartPolicy) -> Result<Self, IoError> {
        policy.validate()?;
        Ok(Self {
            policy,
            now_ticks: 0,
            power_state: PowerState::On,
            drivers: [
                DriverSlot::new(DriverKind::Nvme),
                DriverSlot::new(DriverKind::UsbInput),
                DriverSlot::new(DriverKind::WiredNet),
                DriverSlot::new(DriverKind::Display),
                DriverSlot::new(DriverKind::Power),
            ],
            devices: Devices::new(),
            stats: SupervisorStats::default(),
        })
    }

    /// Active restart policy.
    pub const fn policy(&self) -> RestartPolicy {
        self.policy
    }

    /// Current deterministic supervisor tick.
    pub const fn now_ticks(&self) -> u64 {
        self.now_ticks
    }

    fn slot(&self, kind: DriverKind) -> Result<&DriverSlot, IoError> {
        self.drivers
            .get(kind.index())
            .ok_or(IoError::InvalidConfiguration)
    }

    fn slot_mut(&mut self, kind: DriverKind) -> Result<&mut DriverSlot, IoError> {
        self.drivers
            .get_mut(kind.index())
            .ok_or(IoError::InvalidConfiguration)
    }

    /// Bring one offline simulated driver domain online and issue its generation-1 handle.
    pub fn bring_up(&mut self, kind: DriverKind) -> Result<DriverHandle, IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::PoweredOff);
        }
        let slot = self.slot_mut(kind)?;
        if slot.state != DriverState::Offline {
            return Err(IoError::DriverNotOffline);
        }
        let generation = slot
            .generation
            .checked_add(1)
            .ok_or(IoError::CounterExhausted)?;
        slot.generation = generation;
        slot.state = DriverState::Ready;
        slot.pending_restart_at = None;
        slot.quarantine_reason = None;
        Ok(DriverHandle::new(kind, generation))
    }

    /// Bring all five simulated driver domains up in stable [`DriverKind::ALL`] order.
    pub fn bring_up_all(&mut self) -> Result<(), IoError> {
        for kind in DriverKind::ALL {
            let _handle = self.bring_up(kind)?;
        }
        Ok(())
    }

    /// Return the current handle for a ready driver, or an explicit state error.
    pub fn handle(&self, kind: DriverKind) -> Result<DriverHandle, IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::PoweredOff);
        }
        let slot = self.slot(kind)?;
        match slot.state {
            DriverState::Ready => Ok(DriverHandle::new(kind, slot.generation)),
            DriverState::PendingRestart => Err(IoError::DriverNotReady),
            DriverState::Quarantined => Err(IoError::DriverQuarantined),
            DriverState::Offline | DriverState::Stopped => Err(IoError::DriverNotReady),
        }
    }

    /// Snapshot of one driver domain including its live resource usage.
    pub fn driver_status(&self, kind: DriverKind) -> DriverStatus {
        let resources = self.devices.resource_usage(kind);
        match self.slot(kind) {
            Ok(slot) => slot.status(resources),
            Err(_) => DriverStatus {
                kind,
                state: DriverState::Offline,
                generation: 0,
                failures: 0,
                restarts: 0,
                timeouts: 0,
                pending_restart_at: None,
                quarantine_reason: None,
                resources,
            },
        }
    }

    /// Live resource usage for one driver domain.
    pub fn resource_usage(&self, kind: DriverKind) -> ResourceUsage {
        self.devices.resource_usage(kind)
    }

    /// Live resource usage summed across all driver domains.
    pub fn total_resource_usage(&self) -> ResourceUsage {
        let mut total = ResourceUsage::ZERO;
        for kind in DriverKind::ALL {
            total.add(self.devices.resource_usage(kind));
        }
        total
    }

    /// Cumulative supervisor counters.
    pub const fn stats(&self) -> SupervisorStats {
        self.stats
    }

    /// Current machine power state.
    pub const fn power_state(&self) -> PowerState {
        self.power_state
    }

    /// Snapshot of the simulated power controller fixture.
    pub fn power_status(&self) -> PowerStatus {
        self.devices.power.status()
    }

    fn validate_handle(&self, handle: DriverHandle, expected: DriverKind) -> Result<(), IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::PoweredOff);
        }
        if handle.kind() != expected {
            return Err(IoError::HandleKindMismatch);
        }
        let slot = self.slot(expected)?;
        if slot.generation != handle.generation() {
            return Err(IoError::StaleHandle);
        }
        match slot.state {
            DriverState::Ready => Ok(()),
            DriverState::PendingRestart => Err(IoError::DriverNotReady),
            DriverState::Quarantined => Err(IoError::DriverQuarantined),
            DriverState::Offline | DriverState::Stopped => Err(IoError::DriverNotReady),
        }
    }

    fn prune_restart_window(&mut self, index: usize, now: u64) {
        let window_ticks = self.policy.window_ticks;
        let Some(slot) = self.drivers.get_mut(index) else {
            return;
        };
        let old_window = slot.restart_window;
        let old_len = slot.restart_window_len;
        let mut write = 0usize;
        for tick in old_window.iter().take(old_len) {
            if now.saturating_sub(*tick) < window_ticks
                && let Some(destination) = slot.restart_window.get_mut(write)
            {
                *destination = *tick;
                write += 1;
            }
        }
        slot.restart_window_len = write;
    }

    fn fault_driver(
        &mut self,
        kind: DriverKind,
        now: u64,
        timed_out_operations: u32,
    ) -> FaultOutcome {
        let index = kind.index();
        self.prune_restart_window(index, now);
        let reclaimed = self.devices.reset_for_restart(kind, now);
        let policy = self.policy;
        let Some(slot) = self.drivers.get_mut(index) else {
            return FaultOutcome {
                quarantined: true,
                pending_restart_at: None,
                reclaimed,
            };
        };
        slot.failures = slot.failures.saturating_add(1);
        slot.timeouts = slot.timeouts.saturating_add(timed_out_operations);
        let exhausted = slot.restart_window_len >= usize::from(policy.max_restarts);
        let pending_restart_at = if exhausted {
            slot.state = DriverState::Quarantined;
            slot.quarantine_reason = Some(QuarantineReason::RestartBudgetExhausted);
            slot.pending_restart_at = None;
            None
        } else {
            let due = now.saturating_add(policy.backoff_ticks);
            slot.state = DriverState::PendingRestart;
            slot.quarantine_reason = None;
            slot.pending_restart_at = Some(due);
            Some(due)
        };
        self.stats.faults = self.stats.faults.saturating_add(1);
        self.stats.timeouts = self.stats.timeouts.saturating_add(timed_out_operations);
        if exhausted {
            self.stats.quarantines = self.stats.quarantines.saturating_add(1);
        }
        FaultOutcome {
            quarantined: exhausted,
            pending_restart_at,
            reclaimed,
        }
    }

    fn perform_restart(&mut self, index: usize, now: u64, record_window: bool) -> bool {
        let Some(slot) = self.drivers.get_mut(index) else {
            return false;
        };
        let Some(new_generation) = slot.generation.checked_add(1) else {
            slot.state = DriverState::Quarantined;
            slot.quarantine_reason = Some(QuarantineReason::GenerationExhausted);
            slot.pending_restart_at = None;
            self.stats.quarantines = self.stats.quarantines.saturating_add(1);
            return false;
        };
        slot.generation = new_generation;
        slot.state = DriverState::Ready;
        slot.pending_restart_at = None;
        slot.quarantine_reason = None;
        slot.restarts = slot.restarts.saturating_add(1);
        if record_window {
            let len = slot.restart_window_len;
            if let Some(destination) = slot.restart_window.get_mut(len) {
                *destination = now;
                slot.restart_window_len = len.saturating_add(1);
            }
            self.stats.automatic_restarts = self.stats.automatic_restarts.saturating_add(1);
        } else {
            self.stats.operator_restarts = self.stats.operator_restarts.saturating_add(1);
        }
        true
    }

    /// Advance deterministic time, complete due device work, expire deadlines, fault
    /// timed-out drivers, reclaim their resources and execute due automatic restarts.
    pub fn advance_ticks(&mut self, delta: u64) -> Result<TickReport, IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::PoweredOff);
        }
        let new_now = self
            .now_ticks
            .checked_add(delta)
            .ok_or(IoError::CounterExhausted)?;
        self.now_ticks = new_now;
        let mut report = TickReport::new(new_now);
        for kind in DriverKind::ALL {
            let index = kind.index();
            let state = match self.drivers.get(index) {
                Some(slot) => slot.state,
                None => continue,
            };
            if state == DriverState::Ready {
                let tick = self.devices.advance(kind, new_now);
                report.completed_operations =
                    report.completed_operations.saturating_add(tick.completed);
                if tick.timed_out > 0 {
                    report.timed_out_operations =
                        report.timed_out_operations.saturating_add(tick.timed_out);
                    let outcome = self.fault_driver(kind, new_now, tick.timed_out);
                    report.reclaimed.add(outcome.reclaimed);
                }
            }
            let pending_due = match self.drivers.get(index) {
                Some(slot) if slot.state == DriverState::PendingRestart => slot.pending_restart_at,
                _ => None,
            };
            if let Some(due) = pending_due
                && due <= new_now
                && self.perform_restart(index, new_now, true)
            {
                report.push_restart(kind);
            }
        }
        Ok(report)
    }

    /// Explicitly restart a ready or pending driver, reclaiming its live resources and
    /// invalidating every prior handle.
    pub fn restart_driver(&mut self, kind: DriverKind) -> Result<DriverRestartReport, IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::PoweredOff);
        }
        let index = kind.index();
        let state = match self.drivers.get(index) {
            Some(slot) => slot.state,
            None => return Err(IoError::InvalidConfiguration),
        };
        match state {
            DriverState::Ready | DriverState::PendingRestart => {}
            DriverState::Quarantined => return Err(IoError::DriverQuarantined),
            DriverState::Offline | DriverState::Stopped => return Err(IoError::DriverNotReady),
        }
        let current_generation = self
            .drivers
            .get(index)
            .map(|slot| slot.generation)
            .ok_or(IoError::InvalidConfiguration)?;
        let new_generation = current_generation
            .checked_add(1)
            .ok_or(IoError::CounterExhausted)?;
        let now = self.now_ticks;
        let reclaimed = self.devices.reset_for_restart(kind, now);
        let Some(slot) = self.drivers.get_mut(index) else {
            return Err(IoError::InvalidConfiguration);
        };
        slot.generation = new_generation;
        slot.state = DriverState::Ready;
        slot.pending_restart_at = None;
        slot.quarantine_reason = None;
        slot.restarts = slot.restarts.saturating_add(1);
        self.stats.operator_restarts = self.stats.operator_restarts.saturating_add(1);
        Ok(DriverRestartReport {
            kind,
            generation: new_generation,
            reclaimed,
        })
    }

    /// Simulation control: inject a fatal device-controller fault for the handle's driver.
    ///
    /// This exercises the same bounded fault/reclaim/restart path as an operation timeout.
    pub fn sim_inject_device_fault(
        &mut self,
        handle: DriverHandle,
    ) -> Result<FaultOutcome, IoError> {
        self.validate_handle(handle, handle.kind())?;
        Ok(self.fault_driver(handle.kind(), self.now_ticks, 0))
    }

    /// Orderly supervised power-off: quiesce every driver domain, reclaim all live
    /// resources, stop all drivers and complete the simulated power-off transition.
    pub fn power_off(&mut self) -> Result<PowerOffReport, IoError> {
        if self.power_state == PowerState::Off {
            return Err(IoError::AlreadyPoweredOff);
        }
        let now = self.now_ticks;
        let mut drivers_quiesced = 0u8;
        let mut reclaimed = ReclaimReport::ZERO;
        for kind in DriverKind::ALL {
            let index = kind.index();
            let state = match self.drivers.get(index) {
                Some(slot) => slot.state,
                None => continue,
            };
            if state != DriverState::Offline {
                drivers_quiesced = drivers_quiesced.saturating_add(1);
            }
            let report = self.devices.reset_for_restart(kind, now);
            reclaimed.add(report);
            if let Some(slot) = self.drivers.get_mut(index) {
                slot.state = DriverState::Stopped;
                slot.pending_restart_at = None;
            }
        }
        self.devices.power.power_off(now);
        self.power_state = PowerState::Off;
        Ok(PowerOffReport {
            tick: now,
            drivers_quiesced,
            reclaimed,
        })
    }

    fn nvme(&self, handle: DriverHandle) -> Result<&SimulatedNvme, IoError> {
        self.validate_handle(handle, DriverKind::Nvme)?;
        Ok(&self.devices.nvme)
    }

    fn nvme_mut(&mut self, handle: DriverHandle) -> Result<&mut SimulatedNvme, IoError> {
        self.validate_handle(handle, DriverKind::Nvme)?;
        Ok(&mut self.devices.nvme)
    }

    fn usb(&self, handle: DriverHandle) -> Result<&SimulatedUsbInput, IoError> {
        self.validate_handle(handle, DriverKind::UsbInput)?;
        Ok(&self.devices.usb_input)
    }

    fn usb_mut(&mut self, handle: DriverHandle) -> Result<&mut SimulatedUsbInput, IoError> {
        self.validate_handle(handle, DriverKind::UsbInput)?;
        Ok(&mut self.devices.usb_input)
    }

    fn net(&self, handle: DriverHandle) -> Result<&SimulatedWiredNet, IoError> {
        self.validate_handle(handle, DriverKind::WiredNet)?;
        Ok(&self.devices.wired_net)
    }

    fn net_mut(&mut self, handle: DriverHandle) -> Result<&mut SimulatedWiredNet, IoError> {
        self.validate_handle(handle, DriverKind::WiredNet)?;
        Ok(&mut self.devices.wired_net)
    }

    fn display(&self, handle: DriverHandle) -> Result<&SimulatedDisplay, IoError> {
        self.validate_handle(handle, DriverKind::Display)?;
        Ok(&self.devices.display)
    }

    fn display_mut(&mut self, handle: DriverHandle) -> Result<&mut SimulatedDisplay, IoError> {
        self.validate_handle(handle, DriverKind::Display)?;
        Ok(&mut self.devices.display)
    }

    /// Submit a bounded simulated NVMe read request.
    pub fn nvme_submit_read(
        &mut self,
        handle: DriverHandle,
        lba: u64,
        sector_count: u16,
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        let now = self.now_ticks;
        self.nvme_mut(handle)?
            .submit_read(now, lba, sector_count, timeout_ticks)
    }

    /// Submit a bounded simulated NVMe write request (sector-aligned data).
    pub fn nvme_submit_write(
        &mut self,
        handle: DriverHandle,
        lba: u64,
        data: &[u8],
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        let now = self.now_ticks;
        self.nvme_mut(handle)?
            .submit_write(now, lba, data, timeout_ticks)
    }

    /// Submit a simulated NVMe flush request.
    pub fn nvme_submit_flush(
        &mut self,
        handle: DriverHandle,
        timeout_ticks: u64,
    ) -> Result<NvmeRequestId, IoError> {
        let now = self.now_ticks;
        self.nvme_mut(handle)?.submit_flush(now, timeout_ticks)
    }

    /// Poll one simulated NVMe request, reaping it and copying read data when complete.
    pub fn nvme_poll(
        &mut self,
        handle: DriverHandle,
        request_id: NvmeRequestId,
        read_out: &mut [u8],
    ) -> Result<NvmePoll, IoError> {
        self.nvme_mut(handle)?.poll(request_id, read_out)
    }

    /// Snapshot of the simulated NVMe fixture.
    pub fn nvme_status(&self, handle: DriverHandle) -> Result<NvmeStatus, IoError> {
        Ok(self.nvme(handle)?.status())
    }

    /// Simulation control: set future simulated NVMe completion latency (must be non-zero).
    pub fn sim_nvme_set_latency(
        &mut self,
        handle: DriverHandle,
        latency_ticks: u64,
    ) -> Result<(), IoError> {
        self.nvme_mut(handle)?.set_latency(latency_ticks)
    }

    /// Simulation event: attach a supported USB input peripheral.
    pub fn sim_usb_attach(
        &mut self,
        handle: DriverHandle,
        kind: UsbDeviceKind,
    ) -> Result<UsbDeviceId, IoError> {
        self.usb_mut(handle)?.attach(kind)
    }

    /// Simulation event: unplug/detach an attached USB input peripheral and purge its events.
    pub fn sim_usb_detach(
        &mut self,
        handle: DriverHandle,
        device_id: UsbDeviceId,
    ) -> Result<UsbDetachReport, IoError> {
        self.usb_mut(handle)?.detach(device_id)
    }

    /// Simulation event: deliver an input report from an attached USB device.
    pub fn sim_usb_input(
        &mut self,
        handle: DriverHandle,
        device_id: UsbDeviceId,
        input: UsbInputEventKind,
    ) -> Result<(), IoError> {
        self.usb_mut(handle)?.inject_input(device_id, input)
    }

    /// Poll the next queued USB input event.
    pub fn usb_poll_input(
        &mut self,
        handle: DriverHandle,
    ) -> Result<Option<UsbInputEvent>, IoError> {
        self.usb_mut(handle)?.poll_input()
    }

    /// Snapshot of the simulated USB input fixture.
    pub fn usb_status(&self, handle: DriverHandle) -> Result<UsbStatus, IoError> {
        Ok(self.usb(handle)?.status())
    }

    /// Simulation event: set the simulated wired link up or down, dropping queued frames.
    pub fn sim_net_set_link(
        &mut self,
        handle: DriverHandle,
        link_up: bool,
    ) -> Result<NetLinkReport, IoError> {
        Ok(self.net_mut(handle)?.set_link(link_up))
    }

    /// Simulation event: inject one incoming wired frame into the receive queue.
    pub fn sim_net_receive(&mut self, handle: DriverHandle, frame: &[u8]) -> Result<(), IoError> {
        self.net_mut(handle)?.inject_receive(frame)
    }

    /// Simulation control: set future simulated transmit latency (must be non-zero).
    pub fn sim_net_set_tx_latency(
        &mut self,
        handle: DriverHandle,
        latency_ticks: u64,
    ) -> Result<(), IoError> {
        self.net_mut(handle)?.set_latency(latency_ticks)
    }

    /// Queue one bounded frame for simulated wired transmission.
    pub fn net_transmit(
        &mut self,
        handle: DriverHandle,
        frame: &[u8],
        timeout_ticks: u64,
    ) -> Result<NetTxId, IoError> {
        let now = self.now_ticks;
        self.net_mut(handle)?.transmit(now, frame, timeout_ticks)
    }

    /// Receive the next queued wired frame into `out`; returns `None` when empty.
    pub fn net_receive(
        &mut self,
        handle: DriverHandle,
        out: &mut [u8],
    ) -> Result<Option<usize>, IoError> {
        self.net_mut(handle)?.receive(out)
    }

    /// Snapshot of the simulated wired network fixture.
    pub fn net_status(&self, handle: DriverHandle) -> Result<NetStatus, IoError> {
        Ok(self.net(handle)?.status())
    }

    /// Allocate one fixed-size simulated display buffer.
    pub fn display_allocate_buffer(
        &mut self,
        handle: DriverHandle,
    ) -> Result<DisplayBufferId, IoError> {
        self.display_mut(handle)?.allocate_buffer()
    }

    /// Write pixels into a host-owned display buffer.
    pub fn display_write_buffer(
        &mut self,
        handle: DriverHandle,
        buffer_id: DisplayBufferId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), IoError> {
        self.display_mut(handle)?
            .write_buffer(buffer_id, offset, data)
    }

    /// Transfer buffer ownership to scanout and return its completion fence.
    pub fn display_present(
        &mut self,
        handle: DriverHandle,
        buffer_id: DisplayBufferId,
        timeout_ticks: u64,
    ) -> Result<DisplayFenceId, IoError> {
        let now = self.now_ticks;
        self.display_mut(handle)?
            .present(now, buffer_id, timeout_ticks)
    }

    /// Query a scanout fence status; signaled fences return buffer ownership to the host.
    pub fn display_fence_status(
        &self,
        handle: DriverHandle,
        fence_id: DisplayFenceId,
    ) -> Result<DisplayFenceStatus, IoError> {
        self.display(handle)?.fence_status(fence_id)
    }

    /// Release a host-owned display buffer.
    pub fn display_release_buffer(
        &mut self,
        handle: DriverHandle,
        buffer_id: DisplayBufferId,
    ) -> Result<(), IoError> {
        self.display_mut(handle)?.release_buffer(buffer_id)
    }

    /// Snapshot of the simulated display fixture.
    pub fn display_status(&self, handle: DriverHandle) -> Result<DisplayStatus, IoError> {
        Ok(self.display(handle)?.status())
    }

    /// Simulation control: set future simulated scanout latency (must be non-zero).
    pub fn sim_display_set_scanout_latency(
        &mut self,
        handle: DriverHandle,
        latency_ticks: u64,
    ) -> Result<(), IoError> {
        self.display_mut(handle)?.set_latency(latency_ticks)
    }
}
