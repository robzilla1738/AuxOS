use crate::catalog::{BluetoothDeviceInfo, WifiNetworkInfo};
use crate::{BluetoothDeviceId, WifiNetworkId};

/// Account identity supplied with every per-user radio operation.
pub type PrincipalId = u32;

/// Radio transport controlled by the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioKind {
    Wifi,
    Bluetooth,
}

impl RadioKind {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Bluetooth => "bluetooth",
        }
    }
}

/// Explicit radio power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    Off,
    On,
}

impl PowerState {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }
}

/// Observable result of an explicit power transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerReport {
    pub radio: RadioKind,
    pub state: PowerState,
    pub changed: bool,
    pub active_links_cleared: bool,
    pub discovery_consents_cleared: u32,
}

/// Observable result of changing one principal's discovery consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryReport {
    pub principal: PrincipalId,
    pub radio: RadioKind,
    pub enabled: bool,
    pub ticket: Option<u64>,
    pub changed: bool,
}

/// Result of a caller-scoped Wi-Fi discovery scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiDiscovery {
    pub ticket: u64,
    pub networks: &'static [WifiNetworkInfo],
}

/// Result of a caller-scoped Bluetooth discovery scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothDiscovery {
    pub ticket: u64,
    pub devices: &'static [BluetoothDeviceInfo],
}

/// Discovery result matching the scanned radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    Wifi(WifiDiscovery),
    Bluetooth(BluetoothDiscovery),
}

/// Receipt for a sealed per-user Wi-Fi credential; never contains the passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiAuthorization {
    pub principal: PrincipalId,
    pub network: WifiNetworkId,
    pub version: u32,
    pub fingerprint: u64,
    pub updated: bool,
}

/// Receipt for a sealed per-user Bluetooth pairing credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothPairing {
    pub principal: PrincipalId,
    pub device: BluetoothDeviceId,
    pub version: u32,
    pub fingerprint: u64,
}

/// Result of a successful Wi-Fi connection or resumed rejoin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiConnection {
    pub owner: PrincipalId,
    pub network: WifiNetworkId,
    pub session: u64,
    pub auth_digest: u64,
    pub resumed: bool,
}

/// Result of a successful Bluetooth connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothConnection {
    pub owner: PrincipalId,
    pub device: BluetoothDeviceId,
    pub connection: u64,
    pub auth_digest: u64,
}

/// Result of removing a principal's Wi-Fi credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiForgetReport {
    pub principal: PrincipalId,
    pub network: WifiNetworkId,
    pub credential_removed: bool,
    pub link_cleared: bool,
}

/// Result of removing a principal's Bluetooth pairing credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothUnpairReport {
    pub principal: PrincipalId,
    pub device: BluetoothDeviceId,
    pub credential_removed: bool,
    pub link_cleared: bool,
}

/// Wi-Fi link state machine exposed by status and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiLinkState {
    Disconnected,
    Connected {
        owner: PrincipalId,
        network: WifiNetworkId,
        session: u64,
        auth_digest: u64,
    },
    Reconnecting {
        owner: PrincipalId,
        network: WifiNetworkId,
        session: u64,
        auth_digest: u64,
        next_attempt: u8,
        max_attempts: u8,
        next_attempt_tick: u64,
    },
    RetryExhausted {
        owner: PrincipalId,
        network: WifiNetworkId,
        session: u64,
        auth_digest: u64,
    },
}

impl WifiLinkState {
    /// Stable lowercase state name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connected { .. } => "connected",
            Self::Reconnecting { .. } => "reconnecting",
            Self::RetryExhausted { .. } => "retry_exhausted",
        }
    }
}

/// Bluetooth link state exposed by status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BluetoothLinkState {
    Disconnected,
    Connected {
        owner: PrincipalId,
        device: BluetoothDeviceId,
        connection: u64,
        auth_digest: u64,
    },
}

impl BluetoothLinkState {
    /// Stable lowercase state name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connected { .. } => "connected",
        }
    }
}

/// Outcome of one automatic Wi-Fi rejoin attempt during [`crate::SimulatedRadioService::advance_ticks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiRejoinOutcome {
    AttemptFailed {
        attempt: u8,
        retry_at_tick: u64,
    },
    Rejoined {
        network: WifiNetworkId,
        session: u64,
        auth_digest: u64,
        resumed: bool,
    },
    Exhausted {
        network: WifiNetworkId,
        session: u64,
    },
}

/// Deterministic report produced by advancing the service clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TickReport {
    pub now_ticks: u64,
    pub rejoin_attempts: u32,
    pub rejoin_successes: u32,
    pub resumed_sessions: u32,
    pub retry_exhaustions: u32,
    pub last_rejoin_outcome: Option<WifiRejoinOutcome>,
}

/// Wi-Fi fixture status and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiStatus {
    pub power: PowerState,
    pub link: WifiLinkState,
    pub stored_authorizations: usize,
    pub now_ticks: u64,
    pub sessions_opened: u64,
    pub rejoins: u64,
    pub resumed_sessions: u64,
    pub link_losses: u64,
    pub failed_rejoin_attempts: u64,
    pub retry_exhaustions: u64,
}

/// Bluetooth fixture status and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothStatus {
    pub power: PowerState,
    pub link: BluetoothLinkState,
    pub stored_pairings: usize,
    pub connections_opened: u64,
    pub link_losses: u64,
    pub unpairs: u64,
}
