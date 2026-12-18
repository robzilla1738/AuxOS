use crate::catalog::{self, BLUETOOTH_DEVICES, WIFI_NETWORKS};
use crate::credential::{CredentialScope, CredentialVault};
use crate::error::RadioError;
use crate::types::{
    BluetoothConnection, BluetoothDiscovery, BluetoothLinkState, BluetoothPairing, BluetoothStatus,
    BluetoothUnpairReport, Discovery, DiscoveryReport, PowerReport, PowerState, PrincipalId,
    RadioKind, TickReport, WifiAuthorization, WifiConnection, WifiDiscovery, WifiForgetReport,
    WifiLinkState, WifiRejoinOutcome, WifiStatus,
};
use crate::{
    BluetoothDeviceId, MAX_DISCOVERY_CONSENTS, MAX_WIFI_PASSPHRASE_BYTES,
    MIN_WIFI_PASSPHRASE_BYTES, WIFI_MAX_REJOIN_ATTEMPTS, WIFI_REJOIN_BACKOFF_TICKS, WifiNetworkId,
};

#[derive(Debug, Clone, Copy)]
struct Consent {
    principal: PrincipalId,
    ticket: u64,
}

#[derive(Debug)]
struct WifiRadio {
    power: PowerState,
    discovery: [Option<Consent>; MAX_DISCOVERY_CONSENTS],
    next_ticket: u64,
    link: WifiLinkState,
    outage_until_tick: Option<u64>,
    next_session: u64,
    sessions_opened: u64,
    rejoins: u64,
    resumed_sessions: u64,
    link_losses: u64,
    failed_rejoin_attempts: u64,
    retry_exhaustions: u64,
}

impl WifiRadio {
    fn new() -> Self {
        Self {
            power: PowerState::Off,
            discovery: core::array::from_fn(|_| None),
            next_ticket: 1,
            link: WifiLinkState::Disconnected,
            outage_until_tick: None,
            next_session: 1,
            sessions_opened: 0,
            rejoins: 0,
            resumed_sessions: 0,
            link_losses: 0,
            failed_rejoin_attempts: 0,
            retry_exhaustions: 0,
        }
    }
}

#[derive(Debug)]
struct BluetoothRadio {
    power: PowerState,
    discovery: [Option<Consent>; MAX_DISCOVERY_CONSENTS],
    next_ticket: u64,
    link: BluetoothLinkState,
    next_connection: u64,
    connections_opened: u64,
    link_losses: u64,
    unpairs: u64,
}

impl BluetoothRadio {
    fn new() -> Self {
        Self {
            power: PowerState::Off,
            discovery: core::array::from_fn(|_| None),
            next_ticket: 1,
            link: BluetoothLinkState::Disconnected,
            next_connection: 1,
            connections_opened: 0,
            link_losses: 0,
            unpairs: 0,
        }
    }
}

/// Deterministic software fixture for the Wi-Fi and Bluetooth radio protocol.
///
/// This type is explicitly simulation-only. It models explicit power control, per-user
/// discovery consent and tickets, per-user sealed credentials, link loss with bounded
/// rejoin and session resume, unpairing and account separation. It performs no PCIe,
/// SDIO, USB, MMIO, DMA, firmware, interrupt, 802.11 or Bluetooth controller access and
/// never establishes physical radio qualification.
#[derive(Debug)]
pub struct SimulatedRadioService {
    now_ticks: u64,
    wifi: WifiRadio,
    bluetooth: BluetoothRadio,
    credentials: CredentialVault,
}

impl SimulatedRadioService {
    /// Create an all-off deterministic fixture with a fixed software sealing seed.
    pub fn new(seed: u64) -> Self {
        Self {
            now_ticks: 0,
            wifi: WifiRadio::new(),
            bluetooth: BluetoothRadio::new(),
            credentials: CredentialVault::new(seed),
        }
    }

    /// Current deterministic monotonic fixture tick.
    pub fn now_ticks(&self) -> u64 {
        self.now_ticks
    }

    /// Current power state for one radio.
    pub fn power_state(&self, radio: RadioKind) -> PowerState {
        match radio {
            RadioKind::Wifi => self.wifi.power,
            RadioKind::Bluetooth => self.bluetooth.power,
        }
    }

    /// Explicitly power a radio on or off; power-off clears active links and discovery consent.
    pub fn set_power(&mut self, radio: RadioKind, on: bool) -> PowerReport {
        let state = if on { PowerState::On } else { PowerState::Off };
        let current = self.power_state(radio);
        let changed = current != state;
        let mut active_links_cleared = false;
        let mut discovery_consents_cleared = 0u32;
        if changed && state == PowerState::Off {
            match radio {
                RadioKind::Wifi => {
                    active_links_cleared = self.wifi.link != WifiLinkState::Disconnected;
                    self.wifi.link = WifiLinkState::Disconnected;
                    self.wifi.outage_until_tick = None;
                    discovery_consents_cleared = clear_consents(&mut self.wifi.discovery);
                    self.wifi.power = state;
                }
                RadioKind::Bluetooth => {
                    active_links_cleared = self.bluetooth.link != BluetoothLinkState::Disconnected;
                    self.bluetooth.link = BluetoothLinkState::Disconnected;
                    discovery_consents_cleared = clear_consents(&mut self.bluetooth.discovery);
                    self.bluetooth.power = state;
                }
            }
        } else if changed {
            match radio {
                RadioKind::Wifi => self.wifi.power = state,
                RadioKind::Bluetooth => self.bluetooth.power = state,
            }
        }
        PowerReport {
            radio,
            state,
            changed,
            active_links_cleared,
            discovery_consents_cleared,
        }
    }

    /// Explicitly enable or disable one principal's discovery consent for a powered radio.
    pub fn set_discovery(
        &mut self,
        principal: PrincipalId,
        radio: RadioKind,
        enabled: bool,
    ) -> Result<DiscoveryReport, RadioError> {
        validate_principal(principal)?;
        if self.power_state(radio) != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        match radio {
            RadioKind::Wifi => {
                if enabled {
                    let (ticket, changed) = enable_consent(
                        &mut self.wifi.discovery,
                        &mut self.wifi.next_ticket,
                        principal,
                    )?;
                    Ok(DiscoveryReport {
                        principal,
                        radio,
                        enabled: true,
                        ticket: Some(ticket),
                        changed,
                    })
                } else {
                    let changed = disable_consent(&mut self.wifi.discovery, principal);
                    Ok(DiscoveryReport {
                        principal,
                        radio,
                        enabled: false,
                        ticket: None,
                        changed,
                    })
                }
            }
            RadioKind::Bluetooth => {
                if enabled {
                    let (ticket, changed) = enable_consent(
                        &mut self.bluetooth.discovery,
                        &mut self.bluetooth.next_ticket,
                        principal,
                    )?;
                    Ok(DiscoveryReport {
                        principal,
                        radio,
                        enabled: true,
                        ticket: Some(ticket),
                        changed,
                    })
                } else {
                    let changed = disable_consent(&mut self.bluetooth.discovery, principal);
                    Ok(DiscoveryReport {
                        principal,
                        radio,
                        enabled: false,
                        ticket: None,
                        changed,
                    })
                }
            }
        }
    }

    /// Scan the labeled fixture catalog using the principal's current discovery ticket.
    pub fn discover(
        &self,
        principal: PrincipalId,
        radio: RadioKind,
    ) -> Result<Discovery, RadioError> {
        validate_principal(principal)?;
        if self.power_state(radio) != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        match radio {
            RadioKind::Wifi => {
                let Some(ticket) = find_consent(&self.wifi.discovery, principal) else {
                    return Err(RadioError::DiscoveryConsentRequired);
                };
                Ok(Discovery::Wifi(WifiDiscovery {
                    ticket,
                    networks: WIFI_NETWORKS,
                }))
            }
            RadioKind::Bluetooth => {
                let Some(ticket) = find_consent(&self.bluetooth.discovery, principal) else {
                    return Err(RadioError::DiscoveryConsentRequired);
                };
                Ok(Discovery::Bluetooth(BluetoothDiscovery {
                    ticket,
                    devices: BLUETOOTH_DEVICES,
                }))
            }
        }
    }

    /// Authorize a Wi-Fi network for one principal, sealing the passphrase in the vault.
    pub fn authorize_wifi(
        &mut self,
        principal: PrincipalId,
        network: WifiNetworkId,
        passphrase: &str,
        ticket: u64,
    ) -> Result<WifiAuthorization, RadioError> {
        validate_principal(principal)?;
        if catalog::wifi_network(network).is_none() {
            return Err(RadioError::UnknownNetwork);
        }
        validate_passphrase(passphrase)?;
        if self.wifi.power != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        require_consent(&self.wifi.discovery, principal, ticket)?;
        let updated = self
            .credentials
            .exists(principal, CredentialScope::WifiPsk, network.raw());
        let stored = self.credentials.store(
            principal,
            CredentialScope::WifiPsk,
            network.raw(),
            passphrase.as_bytes(),
        )?;
        Ok(WifiAuthorization {
            principal,
            network,
            version: stored.generation,
            fingerprint: stored.fingerprint,
            updated,
        })
    }

    /// Remove a principal's Wi-Fi credential and cancel any of that principal's link/rejoin.
    pub fn forget_wifi(
        &mut self,
        principal: PrincipalId,
        network: WifiNetworkId,
    ) -> Result<WifiForgetReport, RadioError> {
        validate_principal(principal)?;
        if catalog::wifi_network(network).is_none() {
            return Err(RadioError::UnknownNetwork);
        }
        if !self
            .credentials
            .remove(principal, CredentialScope::WifiPsk, network.raw())
        {
            return Err(RadioError::NetworkNotAuthorized);
        }
        let link_cleared = self.clear_wifi_link_for(principal, network);
        Ok(WifiForgetReport {
            principal,
            network,
            credential_removed: true,
            link_cleared,
        })
    }

    /// Connect using the principal's own stored credential.
    pub fn connect_wifi(
        &mut self,
        principal: PrincipalId,
        network: WifiNetworkId,
    ) -> Result<WifiConnection, RadioError> {
        validate_principal(principal)?;
        if self.wifi.power != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        if catalog::wifi_network(network).is_none() {
            return Err(RadioError::UnknownNetwork);
        }
        if !self
            .credentials
            .exists(principal, CredentialScope::WifiPsk, network.raw())
        {
            return Err(RadioError::NetworkNotAuthorized);
        }
        match self.wifi.link {
            WifiLinkState::Connected {
                owner,
                network: active_network,
                ..
            } => {
                if owner == principal && active_network == network {
                    Err(RadioError::AlreadyConnected)
                } else {
                    Err(RadioError::LinkBusy)
                }
            }
            WifiLinkState::Reconnecting { .. } => Err(RadioError::LinkBusy),
            WifiLinkState::RetryExhausted {
                owner,
                network: active_network,
                session,
                ..
            } => {
                if owner != principal || active_network != network {
                    return Err(RadioError::LinkBusy);
                }
                let context = link_context(principal, network.raw(), session);
                let Some(auth_digest) = self.credentials.use_secret_digest(
                    principal,
                    CredentialScope::WifiPsk,
                    network.raw(),
                    &context,
                )?
                else {
                    return Err(RadioError::NetworkNotAuthorized);
                };
                self.wifi.link = WifiLinkState::Connected {
                    owner: principal,
                    network,
                    session,
                    auth_digest,
                };
                self.wifi.outage_until_tick = None;
                self.wifi.rejoins = self.wifi.rejoins.saturating_add(1);
                self.wifi.resumed_sessions = self.wifi.resumed_sessions.saturating_add(1);
                Ok(WifiConnection {
                    owner: principal,
                    network,
                    session,
                    auth_digest,
                    resumed: true,
                })
            }
            WifiLinkState::Disconnected => {
                let session = self.wifi.next_session;
                let next_session = session.checked_add(1).ok_or(RadioError::CounterExhausted)?;
                let context = link_context(principal, network.raw(), session);
                let Some(auth_digest) = self.credentials.use_secret_digest(
                    principal,
                    CredentialScope::WifiPsk,
                    network.raw(),
                    &context,
                )?
                else {
                    return Err(RadioError::NetworkNotAuthorized);
                };
                self.wifi.next_session = next_session;
                self.wifi.sessions_opened = self.wifi.sessions_opened.saturating_add(1);
                self.wifi.link = WifiLinkState::Connected {
                    owner: principal,
                    network,
                    session,
                    auth_digest,
                };
                self.wifi.outage_until_tick = None;
                Ok(WifiConnection {
                    owner: principal,
                    network,
                    session,
                    auth_digest,
                    resumed: false,
                })
            }
        }
    }

    /// Disconnect the caller's active, reconnecting or exhausted Wi-Fi link.
    pub fn disconnect_wifi(&mut self, principal: PrincipalId) -> Result<(), RadioError> {
        validate_principal(principal)?;
        match self.wifi.link {
            WifiLinkState::Disconnected => Err(RadioError::NotConnected),
            WifiLinkState::Connected { owner, .. }
            | WifiLinkState::Reconnecting { owner, .. }
            | WifiLinkState::RetryExhausted { owner, .. } => {
                if owner != principal {
                    return Err(RadioError::NotLinkOwner);
                }
                self.wifi.link = WifiLinkState::Disconnected;
                self.wifi.outage_until_tick = None;
                Ok(())
            }
        }
    }

    /// Pair a Bluetooth device for one principal using an explicit discovery ticket.
    pub fn pair_bluetooth(
        &mut self,
        principal: PrincipalId,
        device: BluetoothDeviceId,
        ticket: u64,
    ) -> Result<BluetoothPairing, RadioError> {
        validate_principal(principal)?;
        if catalog::bluetooth_device(device).is_none() {
            return Err(RadioError::UnknownDevice);
        }
        if self.bluetooth.power != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        require_consent(&self.bluetooth.discovery, principal, ticket)?;
        if self
            .credentials
            .exists(principal, CredentialScope::BluetoothPairing, device.raw())
        {
            return Err(RadioError::AlreadyPaired);
        }
        let stored = self.credentials.store_generated(
            principal,
            CredentialScope::BluetoothPairing,
            device.raw(),
        )?;
        Ok(BluetoothPairing {
            principal,
            device,
            version: stored.generation,
            fingerprint: stored.fingerprint,
        })
    }

    /// Remove a principal's Bluetooth pairing credential and any link owned by that pairing.
    pub fn unpair_bluetooth(
        &mut self,
        principal: PrincipalId,
        device: BluetoothDeviceId,
    ) -> Result<BluetoothUnpairReport, RadioError> {
        validate_principal(principal)?;
        if catalog::bluetooth_device(device).is_none() {
            return Err(RadioError::UnknownDevice);
        }
        if !self
            .credentials
            .remove(principal, CredentialScope::BluetoothPairing, device.raw())
        {
            return Err(RadioError::NotPaired);
        }
        let link_cleared = match self.bluetooth.link {
            BluetoothLinkState::Connected {
                owner,
                device: active_device,
                ..
            } if owner == principal && active_device == device => {
                self.bluetooth.link = BluetoothLinkState::Disconnected;
                true
            }
            BluetoothLinkState::Connected { .. } | BluetoothLinkState::Disconnected => false,
        };
        self.bluetooth.unpairs = self.bluetooth.unpairs.saturating_add(1);
        Ok(BluetoothUnpairReport {
            principal,
            device,
            credential_removed: true,
            link_cleared,
        })
    }

    /// Connect a Bluetooth device using the principal's own stored pairing credential.
    pub fn connect_bluetooth(
        &mut self,
        principal: PrincipalId,
        device: BluetoothDeviceId,
    ) -> Result<BluetoothConnection, RadioError> {
        validate_principal(principal)?;
        if self.bluetooth.power != PowerState::On {
            return Err(RadioError::RadioPoweredOff);
        }
        if catalog::bluetooth_device(device).is_none() {
            return Err(RadioError::UnknownDevice);
        }
        if !self
            .credentials
            .exists(principal, CredentialScope::BluetoothPairing, device.raw())
        {
            return Err(RadioError::NotPaired);
        }
        match self.bluetooth.link {
            BluetoothLinkState::Connected {
                owner,
                device: active_device,
                ..
            } => {
                if owner == principal && active_device == device {
                    Err(RadioError::AlreadyConnected)
                } else {
                    Err(RadioError::LinkBusy)
                }
            }
            BluetoothLinkState::Disconnected => {
                let connection = self.bluetooth.next_connection;
                let next_connection = connection
                    .checked_add(1)
                    .ok_or(RadioError::CounterExhausted)?;
                let context = link_context(principal, device.raw(), connection);
                let Some(auth_digest) = self.credentials.use_secret_digest(
                    principal,
                    CredentialScope::BluetoothPairing,
                    device.raw(),
                    &context,
                )?
                else {
                    return Err(RadioError::NotPaired);
                };
                self.bluetooth.next_connection = next_connection;
                self.bluetooth.connections_opened =
                    self.bluetooth.connections_opened.saturating_add(1);
                self.bluetooth.link = BluetoothLinkState::Connected {
                    owner: principal,
                    device,
                    connection,
                    auth_digest,
                };
                Ok(BluetoothConnection {
                    owner: principal,
                    device,
                    connection,
                    auth_digest,
                })
            }
        }
    }

    /// Disconnect the caller's active Bluetooth link.
    pub fn disconnect_bluetooth(&mut self, principal: PrincipalId) -> Result<(), RadioError> {
        validate_principal(principal)?;
        match self.bluetooth.link {
            BluetoothLinkState::Disconnected => Err(RadioError::NotConnected),
            BluetoothLinkState::Connected { owner, .. } => {
                if owner != principal {
                    return Err(RadioError::NotLinkOwner);
                }
                self.bluetooth.link = BluetoothLinkState::Disconnected;
                Ok(())
            }
        }
    }

    /// Simulation-only fixture event: drop the active Wi-Fi link for `outage_ticks` ticks.
    pub fn simulate_wifi_link_loss(&mut self, outage_ticks: u64) -> Result<(), RadioError> {
        let WifiLinkState::Connected {
            owner,
            network,
            session,
            auth_digest,
        } = self.wifi.link
        else {
            return Err(RadioError::NotConnected);
        };
        let next_attempt_tick = self
            .now_ticks
            .checked_add(WIFI_REJOIN_BACKOFF_TICKS)
            .ok_or(RadioError::CounterExhausted)?;
        let outage_until = self
            .now_ticks
            .checked_add(outage_ticks)
            .ok_or(RadioError::CounterExhausted)?;
        self.wifi.link = WifiLinkState::Reconnecting {
            owner,
            network,
            session,
            auth_digest,
            next_attempt: 1,
            max_attempts: WIFI_MAX_REJOIN_ATTEMPTS,
            next_attempt_tick,
        };
        self.wifi.outage_until_tick = Some(outage_until);
        self.wifi.link_losses = self.wifi.link_losses.saturating_add(1);
        Ok(())
    }

    /// Simulation-only fixture event: drop the active Bluetooth link.
    pub fn simulate_bluetooth_link_loss(&mut self) -> Result<(), RadioError> {
        if !matches!(self.bluetooth.link, BluetoothLinkState::Connected { .. }) {
            return Err(RadioError::NotConnected);
        }
        self.bluetooth.link = BluetoothLinkState::Disconnected;
        self.bluetooth.link_losses = self.bluetooth.link_losses.saturating_add(1);
        Ok(())
    }

    /// Advance the deterministic clock, processing due bounded Wi-Fi rejoin attempts.
    pub fn advance_ticks(&mut self, delta: u64) -> Result<TickReport, RadioError> {
        let target_tick = self
            .now_ticks
            .checked_add(delta)
            .ok_or(RadioError::CounterExhausted)?;
        let mut rejoin_attempts = 0u32;
        let mut rejoin_successes = 0u32;
        let mut resumed_sessions = 0u32;
        let mut retry_exhaustions = 0u32;
        let mut last_rejoin_outcome = None;

        while let WifiLinkState::Reconnecting {
            owner,
            network,
            session,
            auth_digest,
            next_attempt,
            max_attempts,
            next_attempt_tick,
        } = self.wifi.link
        {
            if next_attempt_tick > target_tick {
                break;
            }
            rejoin_attempts = rejoin_attempts.saturating_add(1);
            let context = link_context(owner, network.raw(), session);
            let credential = self.credentials.use_secret_digest(
                owner,
                CredentialScope::WifiPsk,
                network.raw(),
                &context,
            );
            let outage_over = match self.wifi.outage_until_tick {
                Some(until) => next_attempt_tick >= until,
                None => true,
            };
            match credential {
                Ok(Some(fresh_digest)) if outage_over => {
                    self.wifi.link = WifiLinkState::Connected {
                        owner,
                        network,
                        session,
                        auth_digest: fresh_digest,
                    };
                    self.wifi.outage_until_tick = None;
                    self.wifi.rejoins = self.wifi.rejoins.saturating_add(1);
                    self.wifi.resumed_sessions = self.wifi.resumed_sessions.saturating_add(1);
                    rejoin_successes = rejoin_successes.saturating_add(1);
                    resumed_sessions = resumed_sessions.saturating_add(1);
                    last_rejoin_outcome = Some(WifiRejoinOutcome::Rejoined {
                        network,
                        session,
                        auth_digest: fresh_digest,
                        resumed: true,
                    });
                    break;
                }
                Ok(Some(_)) => {
                    self.wifi.failed_rejoin_attempts =
                        self.wifi.failed_rejoin_attempts.saturating_add(1);
                    let retry_tick = next_attempt_tick
                        .checked_add(WIFI_REJOIN_BACKOFF_TICKS)
                        .filter(|_| next_attempt < max_attempts);
                    if let Some(retry_tick) = retry_tick {
                        let next = next_attempt.saturating_add(1);
                        self.wifi.link = WifiLinkState::Reconnecting {
                            owner,
                            network,
                            session,
                            auth_digest,
                            next_attempt: next,
                            max_attempts,
                            next_attempt_tick: retry_tick,
                        };
                        last_rejoin_outcome = Some(WifiRejoinOutcome::AttemptFailed {
                            attempt: next_attempt,
                            retry_at_tick: retry_tick,
                        });
                    } else {
                        self.wifi.link = WifiLinkState::RetryExhausted {
                            owner,
                            network,
                            session,
                            auth_digest,
                        };
                        self.wifi.retry_exhaustions = self.wifi.retry_exhaustions.saturating_add(1);
                        retry_exhaustions = retry_exhaustions.saturating_add(1);
                        last_rejoin_outcome =
                            Some(WifiRejoinOutcome::Exhausted { network, session });
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    self.wifi.failed_rejoin_attempts =
                        self.wifi.failed_rejoin_attempts.saturating_add(1);
                    self.wifi.link = WifiLinkState::RetryExhausted {
                        owner,
                        network,
                        session,
                        auth_digest,
                    };
                    self.wifi.retry_exhaustions = self.wifi.retry_exhaustions.saturating_add(1);
                    retry_exhaustions = retry_exhaustions.saturating_add(1);
                    last_rejoin_outcome = Some(WifiRejoinOutcome::Exhausted { network, session });
                    break;
                }
            }
        }
        self.now_ticks = target_tick;
        Ok(TickReport {
            now_ticks: target_tick,
            rejoin_attempts,
            rejoin_successes,
            resumed_sessions,
            retry_exhaustions,
            last_rejoin_outcome,
        })
    }

    /// Wi-Fi fixture status scoped to no secret material.
    pub fn wifi_status(&self) -> WifiStatus {
        WifiStatus {
            power: self.wifi.power,
            link: self.wifi.link,
            stored_authorizations: self.credentials.count_in_scope(CredentialScope::WifiPsk),
            now_ticks: self.now_ticks,
            sessions_opened: self.wifi.sessions_opened,
            rejoins: self.wifi.rejoins,
            resumed_sessions: self.wifi.resumed_sessions,
            link_losses: self.wifi.link_losses,
            failed_rejoin_attempts: self.wifi.failed_rejoin_attempts,
            retry_exhaustions: self.wifi.retry_exhaustions,
        }
    }

    /// Bluetooth fixture status scoped to no secret material.
    pub fn bluetooth_status(&self) -> BluetoothStatus {
        BluetoothStatus {
            power: self.bluetooth.power,
            link: self.bluetooth.link,
            stored_pairings: self
                .credentials
                .count_in_scope(CredentialScope::BluetoothPairing),
            connections_opened: self.bluetooth.connections_opened,
            link_losses: self.bluetooth.link_losses,
            unpairs: self.bluetooth.unpairs,
        }
    }

    fn clear_wifi_link_for(&mut self, principal: PrincipalId, network: WifiNetworkId) -> bool {
        let matches = match self.wifi.link {
            WifiLinkState::Connected {
                owner,
                network: active_network,
                ..
            }
            | WifiLinkState::Reconnecting {
                owner,
                network: active_network,
                ..
            }
            | WifiLinkState::RetryExhausted {
                owner,
                network: active_network,
                ..
            } => owner == principal && active_network == network,
            WifiLinkState::Disconnected => false,
        };
        if matches {
            self.wifi.link = WifiLinkState::Disconnected;
            self.wifi.outage_until_tick = None;
        }
        matches
    }
}

fn validate_principal(principal: PrincipalId) -> Result<(), RadioError> {
    if principal == 0 {
        Err(RadioError::InvalidPrincipal)
    } else {
        Ok(())
    }
}

fn validate_passphrase(passphrase: &str) -> Result<(), RadioError> {
    let bytes = passphrase.as_bytes();
    if !(MIN_WIFI_PASSPHRASE_BYTES..=MAX_WIFI_PASSPHRASE_BYTES).contains(&bytes.len()) {
        return Err(RadioError::InvalidPassphrase);
    }
    if bytes.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return Err(RadioError::InvalidPassphrase);
    }
    Ok(())
}

fn find_consent(
    table: &[Option<Consent>; MAX_DISCOVERY_CONSENTS],
    principal: PrincipalId,
) -> Option<u64> {
    table
        .iter()
        .flatten()
        .find(|consent| consent.principal == principal)
        .map(|consent| consent.ticket)
}

fn enable_consent(
    table: &mut [Option<Consent>; MAX_DISCOVERY_CONSENTS],
    next_ticket: &mut u64,
    principal: PrincipalId,
) -> Result<(u64, bool), RadioError> {
    if let Some(ticket) = find_consent(table, principal) {
        return Ok((ticket, false));
    }
    let Some(index) = table.iter().position(|slot| slot.is_none()) else {
        return Err(RadioError::ConsentTableFull);
    };
    let ticket = *next_ticket;
    let incremented = ticket.checked_add(1).ok_or(RadioError::CounterExhausted)?;
    let Some(slot) = table.get_mut(index) else {
        return Err(RadioError::ConsentTableFull);
    };
    *slot = Some(Consent { principal, ticket });
    *next_ticket = incremented;
    Ok((ticket, true))
}

fn disable_consent(
    table: &mut [Option<Consent>; MAX_DISCOVERY_CONSENTS],
    principal: PrincipalId,
) -> bool {
    let Some(index) = table
        .iter()
        .position(|slot| matches!(slot, Some(consent) if consent.principal == principal))
    else {
        return false;
    };
    let Some(slot) = table.get_mut(index) else {
        return false;
    };
    *slot = None;
    true
}

fn clear_consents(table: &mut [Option<Consent>; MAX_DISCOVERY_CONSENTS]) -> u32 {
    let mut cleared = 0u32;
    for slot in table.iter_mut() {
        if slot.take().is_some() {
            cleared = cleared.saturating_add(1);
        }
    }
    cleared
}

fn require_consent(
    table: &[Option<Consent>; MAX_DISCOVERY_CONSENTS],
    principal: PrincipalId,
    ticket: u64,
) -> Result<(), RadioError> {
    let Some(current) = find_consent(table, principal) else {
        return Err(RadioError::DiscoveryConsentRequired);
    };
    if current == ticket {
        Ok(())
    } else {
        Err(RadioError::StaleDiscoveryTicket)
    }
}

fn link_context(owner: PrincipalId, target: u8, id: u64) -> [u8; 13] {
    let mut context = [0u8; 13];
    context[..4].copy_from_slice(&owner.to_le_bytes());
    context[4] = target;
    context[5..13].copy_from_slice(&id.to_le_bytes());
    context
}
