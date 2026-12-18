use crate::types::{PowerState, PowerStatus, ReclaimReport, ResourceUsage};

/// Deterministic software fixture for the supervised power-off controller.
///
/// This is explicitly a simulation: it records the orderly power-off transition and
/// performs no ACPI, firmware, SMI, port or platform power-controller access.
#[derive(Debug)]
pub(crate) struct SimulatedPower {
    state: PowerState,
    power_off_count: u64,
    last_power_off_tick: Option<u64>,
}

impl SimulatedPower {
    pub(crate) const fn new() -> Self {
        Self {
            state: PowerState::On,
            power_off_count: 0,
            last_power_off_tick: None,
        }
    }

    pub(crate) fn power_off(&mut self, now: u64) {
        self.state = PowerState::Off;
        self.power_off_count = self.power_off_count.saturating_add(1);
        self.last_power_off_tick = Some(now);
    }

    pub(crate) fn status(&self) -> PowerStatus {
        PowerStatus {
            state: self.state,
            power_off_count: self.power_off_count,
            last_power_off_tick: self.last_power_off_tick,
        }
    }

    pub(crate) fn reset_for_restart(&mut self, _now: u64) -> ReclaimReport {
        ReclaimReport::ZERO
    }

    pub(crate) fn resource_usage(&self) -> ResourceUsage {
        ResourceUsage::ZERO
    }
}
