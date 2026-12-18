use crate::error::PowerError;

/// SoC temperature threshold for elevated thermal pressure, in degrees Celsius.
pub const THERMAL_WARM_C: i16 = 55;
/// SoC temperature threshold for thermal throttling, in degrees Celsius.
pub const THERMAL_HOT_C: i16 = 75;
/// SoC temperature threshold for critical thermal pressure, in degrees Celsius.
pub const THERMAL_CRITICAL_C: i16 = 90;

/// Battery telemetry snapshot from the (future) platform/EC sensor path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryTelemetry {
    pub present: bool,
    pub percent: u8,
    pub charging: bool,
    pub temperature_c: i16,
}

impl BatteryTelemetry {
    /// Telemetry for a machine with no battery.
    pub const fn absent() -> Self {
        Self {
            present: false,
            percent: 0,
            charging: false,
            temperature_c: 25,
        }
    }

    /// Validate sensor ranges and internal consistency.
    pub fn validate(&self) -> Result<(), PowerError> {
        if !(-40..=85).contains(&self.temperature_c) {
            return Err(PowerError::InvalidTelemetry);
        }
        if self.present {
            if self.percent > 100 {
                return Err(PowerError::InvalidTelemetry);
            }
        } else if self.percent != 0 || self.charging {
            return Err(PowerError::InvalidTelemetry);
        }
        Ok(())
    }
}

/// Thermal telemetry snapshot for SoC, battery, and skin sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermalTelemetry {
    pub soc_c: i16,
    pub battery_c: i16,
    pub skin_c: i16,
}

impl ThermalTelemetry {
    /// Construct a thermal snapshot.
    pub const fn new(soc_c: i16, battery_c: i16, skin_c: i16) -> Self {
        Self {
            soc_c,
            battery_c,
            skin_c,
        }
    }

    /// Validate sensor ranges.
    pub fn validate(&self) -> Result<(), PowerError> {
        let valid = (-40..=125).contains(&self.soc_c)
            && (-40..=125).contains(&self.battery_c)
            && (0..=100).contains(&self.skin_c);
        if valid {
            Ok(())
        } else {
            Err(PowerError::InvalidTelemetry)
        }
    }

    /// Derive the thermal pressure level from the hottest reported sensor.
    pub fn level(&self) -> ThermalLevel {
        let peak = self.soc_c.max(self.battery_c).max(self.skin_c);
        if peak >= THERMAL_CRITICAL_C {
            ThermalLevel::Critical
        } else if peak >= THERMAL_HOT_C {
            ThermalLevel::Hot
        } else if peak >= THERMAL_WARM_C {
            ThermalLevel::Warm
        } else {
            ThermalLevel::Nominal
        }
    }
}

/// Derived thermal pressure level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalLevel {
    Nominal,
    Warm,
    Hot,
    Critical,
}

/// Idle/suspend policy and battery thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerConfig {
    pub display_off_ticks: u64,
    pub deep_idle_ticks: u64,
    pub auto_suspend_ticks: Option<u64>,
    pub low_battery_percent: u8,
    pub critical_battery_percent: u8,
}

impl PowerConfig {
    /// Construct and validate a power policy.
    pub fn new(
        display_off_ticks: u64,
        deep_idle_ticks: u64,
        auto_suspend_ticks: Option<u64>,
        low_battery_percent: u8,
        critical_battery_percent: u8,
    ) -> Result<Self, PowerError> {
        let config = Self {
            display_off_ticks,
            deep_idle_ticks,
            auto_suspend_ticks,
            low_battery_percent,
            critical_battery_percent,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate idle ordering and battery thresholds.
    pub fn validate(&self) -> Result<(), PowerError> {
        let idle_ordered = self.display_off_ticks > 0
            && self.deep_idle_ticks > self.display_off_ticks
            && match self.auto_suspend_ticks {
                Some(ticks) => ticks > self.deep_idle_ticks,
                None => true,
            };
        let battery_ordered = self.low_battery_percent > 0
            && self.low_battery_percent <= 100
            && self.critical_battery_percent < self.low_battery_percent;
        if idle_ordered && battery_ordered {
            Ok(())
        } else {
            Err(PowerError::InvalidConfiguration)
        }
    }
}

/// Derived runtime power posture; recomputed from latest telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    Balanced,
    PowerSaver,
    ThermalThrottle,
    CriticalBattery,
}

/// Idle level while the machine is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleState {
    Active,
    DisplayOff,
    DeepIdle,
}

/// Top-level power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    Running,
    Suspended,
}

/// Reason a suspend transition was requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendReason {
    UserRequest,
    IdleTimeout,
    LowBattery,
    LidClosed,
}
