//! AuxOS Release 3 radio service protocol (`RADIO`) — simulated Wi-Fi/Bluetooth fixtures.
//!
//! This crate implements the deterministic software model for native Wi-Fi and Bluetooth
//! bring-up: explicit per-radio power controls, per-user discovery consent and tickets,
//! principal-scoped sealed credentials, link loss with bounded Wi-Fi rejoin and session
//! resume, unpairing that removes credentials and rejects rejoin, and account separation.
//!
//! **Physical radio qualification is blocked.** No physical Wi-Fi controller, Bluetooth
//! controller, firmware loader, DMA/IOMMU ownership, 802.11/Bluetooth host stack, RF
//! discovery path, real pairing key exchange or real hardware test network exists in this
//! workspace. Every catalog entry and link transition is an explicitly labeled software
//! simulation ([`SimulatedRadioService`] and `simulate_*` fixture events). Passing the
//! simulated drill proves protocol invariants only and never establishes real-hardware
//! rejoin, unpairing, radio-off state or account separation. Reports always carry
//! `qualification=simulated_fixture` and `physical_radios=blocked`.
//!
//! No external crates, no allocation, no unsafe code and no production `unwrap`/`expect`/`panic`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod catalog;
mod credential;
mod error;
mod service;
mod types;

pub use catalog::{
    BLUETOOTH_AUX_HEADSET, BLUETOOTH_AUX_KEYBOARD, BLUETOOTH_AUX_SPEAKER, BLUETOOTH_DEVICES,
    BluetoothDeviceId, BluetoothDeviceInfo, WIFI_AUXLAB_5G, WIFI_AUXLAB_GUEST, WIFI_AUXLAB_IOT,
    WIFI_NETWORKS, WifiNetworkId, WifiNetworkInfo, WifiSecurity,
};
pub use error::RadioError;
pub use service::SimulatedRadioService;
pub use types::{
    BluetoothConnection, BluetoothDiscovery, BluetoothLinkState, BluetoothPairing, BluetoothStatus,
    BluetoothUnpairReport, Discovery, DiscoveryReport, PowerReport, PowerState, PrincipalId,
    RadioKind, TickReport, WifiAuthorization, WifiConnection, WifiDiscovery, WifiForgetReport,
    WifiLinkState, WifiRejoinOutcome, WifiStatus,
};

/// Roadmap task implemented by this crate.
pub const TASK_ID: &str = "RADIO";
/// Qualification label rendered for every simulated result.
pub const QUALIFICATION_STATUS: &str = "simulated_fixture";
/// Simulation label attached to fixture documentation and drill output.
pub const SIMULATION_LABEL: &str = "software_simulation_only";
/// Physical radio qualification label: no physical radio path exists in this crate.
pub const PHYSICAL_QUALIFICATION_STATUS: &str = "blocked";
/// Stable reason recorded alongside the blocked physical qualification status.
pub const PHYSICAL_BLOCKER_REASON: &str = "no_physical_radio_hardware";
/// Maximum sealed credential records across all principals and radio scopes.
pub const MAX_CREDENTIALS: usize = 16;
/// Maximum Wi-Fi passphrase or generated pairing secret length in bytes.
pub const MAX_SECRET_BYTES: usize = 64;
/// Maximum concurrent per-radio discovery consent entries.
pub const MAX_DISCOVERY_CONSENTS: usize = 8;
/// Minimum printable WPA2 passphrase length in bytes.
pub const MIN_WIFI_PASSPHRASE_BYTES: usize = 8;
/// Maximum printable WPA2 passphrase length in bytes.
pub const MAX_WIFI_PASSPHRASE_BYTES: usize = 63;
/// Maximum automatic Wi-Fi rejoin attempts after link loss.
pub const WIFI_MAX_REJOIN_ATTEMPTS: u8 = 3;
/// Deterministic tick delay between Wi-Fi rejoin attempts.
pub const WIFI_REJOIN_BACKOFF_TICKS: u64 = 4;

/// Stable machine-readable physical blockers for the `RADIO` acceptance gate.
pub const PHYSICAL_BLOCKERS: [&str; 6] = [
    "no_physical_wifi_controller",
    "no_physical_bluetooth_controller",
    "no_firmware_or_dma_iommu_path",
    "no_ieee80211_or_bluetooth_host_stack",
    "no_real_rf_discovery_or_credential_vault",
    "no_real_hardware_acceptance_evidence",
];
