use auxos_radio_service::{
    BLUETOOTH_AUX_HEADSET, BLUETOOTH_AUX_KEYBOARD, BLUETOOTH_DEVICES, BluetoothDeviceId,
    BluetoothLinkState, BluetoothPairing, Discovery, MAX_DISCOVERY_CONSENTS,
    PHYSICAL_BLOCKER_REASON, PHYSICAL_BLOCKERS, PHYSICAL_QUALIFICATION_STATUS, PowerState,
    PrincipalId, QUALIFICATION_STATUS, RadioError, RadioKind, SIMULATION_LABEL,
    SimulatedRadioService, TASK_ID, WIFI_AUXLAB_5G, WIFI_AUXLAB_GUEST, WIFI_AUXLAB_IOT,
    WIFI_MAX_REJOIN_ATTEMPTS, WIFI_NETWORKS, WIFI_REJOIN_BACKOFF_TICKS, WifiAuthorization,
    WifiLinkState, WifiNetworkId, WifiRejoinOutcome, WifiSecurity,
};

const SEED: u64 = 0x0123_4567_89ab_cdef;
const NETWORK_PASSPHRASE: &str = "auxlab-5g-passphrase";
const GUEST_PASSPHRASE: &str = "auxlab-guest-passphrase";

fn powered_wifi() -> Result<SimulatedRadioService, RadioError> {
    let mut service = SimulatedRadioService::new(SEED);
    let report = service.set_power(RadioKind::Wifi, true);
    assert!(report.changed);
    assert_eq!(report.state, PowerState::On);
    Ok(service)
}

fn enable_and_authorize_wifi(
    service: &mut SimulatedRadioService,
    principal: PrincipalId,
    network: WifiNetworkId,
    passphrase: &str,
) -> Result<(u64, WifiAuthorization), RadioError> {
    let consent = service.set_discovery(principal, RadioKind::Wifi, true)?;
    assert!(consent.enabled);
    let Some(ticket) = consent.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    let discovery = service.discover(principal, RadioKind::Wifi)?;
    match discovery {
        Discovery::Wifi(listing) => {
            assert_eq!(listing.ticket, ticket);
            assert_eq!(listing.networks.len(), WIFI_NETWORKS.len());
            assert!(
                listing
                    .networks
                    .iter()
                    .any(|entry| entry.id == network && entry.security == WifiSecurity::Wpa2Psk)
            );
        }
        Discovery::Bluetooth(_) => return Err(RadioError::UnknownNetwork),
    }
    let authorization = service.authorize_wifi(principal, network, passphrase, ticket)?;
    assert_eq!(authorization.principal, principal);
    assert_eq!(authorization.network, network);
    Ok((ticket, authorization))
}

fn enable_and_pair_bluetooth(
    service: &mut SimulatedRadioService,
    principal: PrincipalId,
    device: BluetoothDeviceId,
) -> Result<(u64, BluetoothPairing), RadioError> {
    let consent = service.set_discovery(principal, RadioKind::Bluetooth, true)?;
    assert!(consent.enabled);
    let Some(ticket) = consent.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    let discovery = service.discover(principal, RadioKind::Bluetooth)?;
    match discovery {
        Discovery::Bluetooth(listing) => {
            assert_eq!(listing.ticket, ticket);
            assert_eq!(listing.devices.len(), BLUETOOTH_DEVICES.len());
            assert!(listing.devices.iter().any(|entry| entry.id == device));
        }
        Discovery::Wifi(_) => return Err(RadioError::UnknownDevice),
    }
    let pairing = service.pair_bluetooth(principal, device, ticket)?;
    Ok((ticket, pairing))
}

#[test]
fn discovery_requires_power_consent_and_fresh_ticket() -> Result<(), RadioError> {
    let mut service = SimulatedRadioService::new(SEED);
    assert_eq!(service.now_ticks(), 0);
    assert_eq!(service.power_state(RadioKind::Wifi), PowerState::Off);
    assert_eq!(service.power_state(RadioKind::Bluetooth), PowerState::Off);

    assert_eq!(
        service.set_discovery(1, RadioKind::Wifi, true),
        Err(RadioError::RadioPoweredOff)
    );
    assert_eq!(
        service.discover(1, RadioKind::Wifi),
        Err(RadioError::RadioPoweredOff)
    );
    let already_off = service.set_power(RadioKind::Wifi, false);
    assert!(!already_off.changed);
    assert!(!already_off.active_links_cleared);
    assert_eq!(already_off.discovery_consents_cleared, 0);

    let on = service.set_power(RadioKind::Wifi, true);
    assert!(on.changed);
    assert_eq!(on.state, PowerState::On);
    assert!(!on.active_links_cleared);
    assert!(!service.set_power(RadioKind::Wifi, true).changed);
    assert_eq!(
        service.set_discovery(0, RadioKind::Wifi, true),
        Err(RadioError::InvalidPrincipal)
    );
    assert_eq!(
        service.set_discovery(1, RadioKind::Bluetooth, true),
        Err(RadioError::RadioPoweredOff)
    );
    assert_eq!(
        service.discover(1, RadioKind::Wifi),
        Err(RadioError::DiscoveryConsentRequired)
    );

    let consent_a = service.set_discovery(1, RadioKind::Wifi, true)?;
    assert!(consent_a.changed);
    assert!(consent_a.enabled);
    let Some(ticket_a) = consent_a.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    let repeat = service.set_discovery(1, RadioKind::Wifi, true)?;
    assert!(!repeat.changed);
    assert_eq!(repeat.ticket, Some(ticket_a));
    let discovery = service.discover(1, RadioKind::Wifi)?;
    match discovery {
        Discovery::Wifi(listing) => {
            assert_eq!(listing.ticket, ticket_a);
            assert_eq!(listing.networks.len(), 3);
            assert!(
                listing
                    .networks
                    .iter()
                    .any(|entry| entry.ssid == "AuxLab-5G")
            );
        }
        Discovery::Bluetooth(_) => return Err(RadioError::UnknownNetwork),
    }
    assert_eq!(
        service.discover(2, RadioKind::Wifi),
        Err(RadioError::DiscoveryConsentRequired)
    );

    let disabled = service.set_discovery(1, RadioKind::Wifi, false)?;
    assert!(disabled.changed);
    assert!(!disabled.enabled);
    assert_eq!(disabled.ticket, None);
    assert!(!service.set_discovery(1, RadioKind::Wifi, false)?.changed);
    assert_eq!(
        service.discover(1, RadioKind::Wifi),
        Err(RadioError::DiscoveryConsentRequired)
    );
    let reenabled = service.set_discovery(1, RadioKind::Wifi, true)?;
    assert!(reenabled.changed);
    assert_ne!(reenabled.ticket, Some(ticket_a));
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket_a),
        Err(RadioError::StaleDiscoveryTicket)
    );

    let consent_count = match u32::try_from(MAX_DISCOVERY_CONSENTS) {
        Ok(value) => value,
        Err(_) => return Err(RadioError::CounterExhausted),
    };
    for principal in 2..=consent_count {
        assert!(
            service
                .set_discovery(principal, RadioKind::Wifi, true)?
                .enabled
        );
    }
    assert_eq!(
        service.set_discovery(consent_count + 1, RadioKind::Wifi, true),
        Err(RadioError::ConsentTableFull)
    );
    assert!(service.set_discovery(3, RadioKind::Wifi, false)?.changed);
    assert!(
        service
            .set_discovery(consent_count + 1, RadioKind::Wifi, true)?
            .changed
    );
    assert_eq!(
        service.set_discovery(consent_count + 2, RadioKind::Wifi, true),
        Err(RadioError::ConsentTableFull)
    );
    Ok(())
}

#[test]
fn credentials_are_scoped_sealed_and_validate_inputs() -> Result<(), RadioError> {
    let mut service = powered_wifi()?;
    let consent = service.set_discovery(1, RadioKind::Wifi, true)?;
    let Some(ticket) = consent.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    assert_eq!(
        service.authorize_wifi(0, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket),
        Err(RadioError::InvalidPrincipal)
    );
    assert_eq!(
        service.authorize_wifi(1, WifiNetworkId::new(99), NETWORK_PASSPHRASE, ticket),
        Err(RadioError::UnknownNetwork)
    );
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, "short", ticket),
        Err(RadioError::InvalidPassphrase)
    );
    let too_long = "a".repeat(64);
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, &too_long, ticket),
        Err(RadioError::InvalidPassphrase)
    );
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, "valid\tpass", ticket),
        Err(RadioError::InvalidPassphrase)
    );
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket + 1),
        Err(RadioError::StaleDiscoveryTicket)
    );

    let first = service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket)?;
    assert_eq!(first.version, 1);
    assert!(!first.updated);
    assert!(!format!("{service:?}").contains(NETWORK_PASSPHRASE));
    assert!(!format!("{:?}", service.wifi_status()).contains(NETWORK_PASSPHRASE));
    assert!(!format!("{first:?}").contains(NETWORK_PASSPHRASE));
    assert!(format!("{service:?}").contains("<redacted>"));
    assert_eq!(service.wifi_status().stored_authorizations, 1);

    let rotated = service.authorize_wifi(1, WIFI_AUXLAB_5G, GUEST_PASSPHRASE, ticket)?;
    assert_eq!(rotated.version, 2);
    assert!(rotated.updated);
    assert_ne!(rotated.fingerprint, first.fingerprint);
    assert!(!format!("{rotated:?}").contains(GUEST_PASSPHRASE));
    assert_eq!(service.wifi_status().stored_authorizations, 1);

    let guest = service.authorize_wifi(1, WIFI_AUXLAB_GUEST, NETWORK_PASSPHRASE, ticket)?;
    assert_eq!(guest.version, 3);
    assert!(!guest.updated);
    assert_eq!(service.wifi_status().stored_authorizations, 2);

    assert_eq!(
        service.forget_wifi(1, WifiNetworkId::new(99)),
        Err(RadioError::UnknownNetwork)
    );
    assert_eq!(
        service.forget_wifi(2, WIFI_AUXLAB_GUEST),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(service.wifi_status().stored_authorizations, 2);
    let forgotten = service.forget_wifi(1, WIFI_AUXLAB_GUEST)?;
    assert!(forgotten.credential_removed);
    assert!(!forgotten.link_cleared);
    assert_eq!(service.wifi_status().stored_authorizations, 1);
    assert_eq!(
        service.forget_wifi(1, WIFI_AUXLAB_GUEST),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(
        service
            .authorize_wifi(1, WIFI_AUXLAB_IOT, NETWORK_PASSPHRASE, ticket)?
            .network,
        WIFI_AUXLAB_IOT
    );
    assert_eq!(service.wifi_status().stored_authorizations, 2);
    Ok(())
}

#[test]
fn wifi_rejoins_after_link_loss_and_resumes_with_bounded_retry() -> Result<(), RadioError> {
    let mut service = powered_wifi()?;
    let (_, authorization) =
        enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    assert_eq!(authorization.principal, 1);
    let connected = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(connected.owner, 1);
    assert_eq!(connected.network, WIFI_AUXLAB_5G);
    assert_eq!(connected.session, 1);
    assert!(!connected.resumed);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::AlreadyConnected)
    );
    assert_eq!(service.disconnect_wifi(2), Err(RadioError::NotLinkOwner));

    service.simulate_wifi_link_loss(3)?;
    let status = service.wifi_status();
    assert_eq!(status.link.as_str(), "reconnecting");
    assert_eq!(status.link_losses, 1);
    match status.link {
        WifiLinkState::Reconnecting {
            owner,
            network,
            session,
            auth_digest,
            next_attempt,
            max_attempts,
            next_attempt_tick,
        } => {
            assert_eq!(owner, 1);
            assert_eq!(network, WIFI_AUXLAB_5G);
            assert_eq!(session, connected.session);
            assert_eq!(auth_digest, connected.auth_digest);
            assert_eq!(next_attempt, 1);
            assert_eq!(max_attempts, WIFI_MAX_REJOIN_ATTEMPTS);
            assert_eq!(next_attempt_tick, WIFI_REJOIN_BACKOFF_TICKS);
        }
        other => {
            assert_eq!(other, WifiLinkState::Disconnected);
            return Err(RadioError::NotConnected);
        }
    }
    assert_eq!(
        service.simulate_wifi_link_loss(1),
        Err(RadioError::NotConnected)
    );
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::LinkBusy)
    );

    let early = service.advance_ticks(WIFI_REJOIN_BACKOFF_TICKS - 1)?;
    assert_eq!(early.now_ticks, WIFI_REJOIN_BACKOFF_TICKS - 1);
    assert_eq!(early.rejoin_attempts, 0);
    assert_eq!(early.last_rejoin_outcome, None);

    let report = service.advance_ticks(1)?;
    assert_eq!(report.now_ticks, WIFI_REJOIN_BACKOFF_TICKS);
    assert_eq!(report.rejoin_attempts, 1);
    assert_eq!(report.rejoin_successes, 1);
    assert_eq!(report.resumed_sessions, 1);
    assert_eq!(report.retry_exhaustions, 0);
    assert_eq!(
        report.last_rejoin_outcome,
        Some(WifiRejoinOutcome::Rejoined {
            network: WIFI_AUXLAB_5G,
            session: connected.session,
            auth_digest: connected.auth_digest,
            resumed: true,
        })
    );
    let resumed = service.wifi_status();
    match resumed.link {
        WifiLinkState::Connected {
            owner,
            network,
            session,
            auth_digest,
        } => {
            assert_eq!(owner, 1);
            assert_eq!(network, WIFI_AUXLAB_5G);
            assert_eq!(session, connected.session);
            assert_eq!(auth_digest, connected.auth_digest);
        }
        _ => return Err(RadioError::NotConnected),
    }
    assert_eq!(resumed.sessions_opened, 1);
    assert_eq!(resumed.rejoins, 1);
    assert_eq!(resumed.resumed_sessions, 1);
    assert_eq!(resumed.failed_rejoin_attempts, 0);
    assert_eq!(resumed.retry_exhaustions, 0);

    service.simulate_wifi_link_loss(100)?;
    let exhausted = service.advance_ticks(100)?;
    assert_eq!(exhausted.now_ticks, 104);
    assert_eq!(
        exhausted.rejoin_attempts,
        u32::from(WIFI_MAX_REJOIN_ATTEMPTS)
    );
    assert_eq!(exhausted.rejoin_successes, 0);
    assert_eq!(exhausted.resumed_sessions, 0);
    assert_eq!(exhausted.retry_exhaustions, 1);
    assert_eq!(
        exhausted.last_rejoin_outcome,
        Some(WifiRejoinOutcome::Exhausted {
            network: WIFI_AUXLAB_5G,
            session: connected.session,
        })
    );
    let exhausted_status = service.wifi_status();
    assert_eq!(exhausted_status.link.as_str(), "retry_exhausted");
    assert_eq!(
        exhausted_status.failed_rejoin_attempts,
        u64::from(WIFI_MAX_REJOIN_ATTEMPTS)
    );
    assert_eq!(exhausted_status.retry_exhaustions, 1);
    assert_eq!(exhausted_status.sessions_opened, 1);

    let idle = service.advance_ticks(100)?;
    assert_eq!(idle.now_ticks, 204);
    assert_eq!(idle.rejoin_attempts, 0);
    assert_eq!(idle.rejoin_successes, 0);
    assert_eq!(idle.retry_exhaustions, 0);
    assert_eq!(idle.last_rejoin_outcome, None);
    assert_eq!(service.wifi_status().link.as_str(), "retry_exhausted");
    assert_eq!(
        service.wifi_status().failed_rejoin_attempts,
        u64::from(WIFI_MAX_REJOIN_ATTEMPTS)
    );

    let manual = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(manual.session, connected.session);
    assert_eq!(manual.auth_digest, connected.auth_digest);
    assert!(manual.resumed);
    let manual_status = service.wifi_status();
    assert_eq!(manual_status.link.as_str(), "connected");
    assert_eq!(manual_status.sessions_opened, 1);
    assert_eq!(manual_status.rejoins, 2);
    assert_eq!(manual_status.resumed_sessions, 2);

    assert_eq!(
        service.simulate_wifi_link_loss(u64::MAX),
        Err(RadioError::CounterExhausted)
    );
    assert_eq!(service.wifi_status().link.as_str(), "connected");
    assert_eq!(service.wifi_status().link_losses, 2);
    assert_eq!(
        service.advance_ticks(u64::MAX),
        Err(RadioError::CounterExhausted)
    );
    assert_eq!(service.now_ticks(), 204);
    let zero = service.advance_ticks(0)?;
    assert_eq!(zero.now_ticks, 204);
    assert_eq!(zero.rejoin_attempts, 0);

    service.disconnect_wifi(1)?;
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    assert_eq!(service.disconnect_wifi(1), Err(RadioError::NotConnected));
    assert_eq!(
        service.simulate_wifi_link_loss(0),
        Err(RadioError::NotConnected)
    );
    Ok(())
}

#[test]
fn wifi_forget_removes_credentials_cancels_and_rejects_rejoin() -> Result<(), RadioError> {
    let mut service = powered_wifi()?;
    let (ticket, _) =
        enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    let connected = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    service.simulate_wifi_link_loss(100)?;
    assert_eq!(
        service.forget_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(service.wifi_status().link.as_str(), "reconnecting");
    let forgotten = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten.credential_removed);
    assert!(forgotten.link_cleared);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    assert_eq!(service.wifi_status().stored_authorizations, 0);
    let tick = service.advance_ticks(100)?;
    assert_eq!(tick.rejoin_attempts, 0);
    assert_eq!(tick.last_rejoin_outcome, None);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );

    let _ = service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket)?;
    let reconnected = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(reconnected.session, connected.session + 1);
    assert!(!reconnected.resumed);
    service.disconnect_wifi(1)?;
    let forgotten_idle = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten_idle.credential_removed);
    assert!(!forgotten_idle.link_cleared);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );

    let _ = service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket)?;
    let _ = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    service.simulate_wifi_link_loss(100)?;
    let exhausted = service.advance_ticks(100)?;
    assert_eq!(exhausted.retry_exhaustions, 1);
    assert_eq!(service.wifi_status().link.as_str(), "retry_exhausted");
    let forgotten_exhausted = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten_exhausted.link_cleared);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    Ok(())
}

#[test]
fn wifi_account_separation_prevents_cross_user_credential_use() -> Result<(), RadioError> {
    let mut service = powered_wifi()?;
    let (ticket_a, authorization_a) =
        enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    let connection_a = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(connection_a.owner, 1);

    let consent_b = service.set_discovery(2, RadioKind::Wifi, true)?;
    let Some(ticket_b) = consent_b.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    assert_ne!(ticket_a, ticket_b);
    let discovery_b = service.discover(2, RadioKind::Wifi)?;
    match discovery_b {
        Discovery::Wifi(listing) => assert_eq!(listing.ticket, ticket_b),
        Discovery::Bluetooth(_) => return Err(RadioError::UnknownNetwork),
    }
    assert_eq!(
        service.connect_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(
        service.forget_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(
        service.authorize_wifi(2, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, ticket_a),
        Err(RadioError::StaleDiscoveryTicket)
    );
    let authorization_b = service.authorize_wifi(2, WIFI_AUXLAB_5G, GUEST_PASSPHRASE, ticket_b)?;
    assert_eq!(authorization_b.principal, 2);
    assert_ne!(authorization_b.fingerprint, authorization_a.fingerprint);
    assert_eq!(service.wifi_status().stored_authorizations, 2);

    assert_eq!(
        service.connect_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::LinkBusy)
    );
    assert_eq!(service.disconnect_wifi(2), Err(RadioError::NotLinkOwner));
    service.disconnect_wifi(1)?;
    let connection_b = service.connect_wifi(2, WIFI_AUXLAB_5G)?;
    assert_eq!(connection_b.owner, 2);
    assert_eq!(connection_b.session, 2);
    assert_ne!(connection_b.auth_digest, connection_a.auth_digest);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::LinkBusy)
    );
    assert_eq!(service.disconnect_wifi(1), Err(RadioError::NotLinkOwner));
    service.disconnect_wifi(2)?;

    let connection_a2 = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(connection_a2.owner, 1);
    assert_eq!(connection_a2.session, 3);
    assert_eq!(service.wifi_status().sessions_opened, 3);

    let forgotten_b = service.forget_wifi(2, WIFI_AUXLAB_5G)?;
    assert!(forgotten_b.credential_removed);
    assert!(!forgotten_b.link_cleared);
    assert_eq!(service.wifi_status().stored_authorizations, 1);
    assert_eq!(service.wifi_status().link.as_str(), "connected");
    assert_eq!(
        service.connect_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );

    let forgotten_a = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten_a.credential_removed);
    assert!(forgotten_a.link_cleared);
    assert_eq!(service.wifi_status().stored_authorizations, 0);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert_eq!(
        service.connect_wifi(1, WifiNetworkId::new(99)),
        Err(RadioError::UnknownNetwork)
    );
    Ok(())
}

#[test]
fn bluetooth_pairing_unpair_and_account_separation() -> Result<(), RadioError> {
    let mut service = SimulatedRadioService::new(SEED);
    let on = service.set_power(RadioKind::Bluetooth, true);
    assert!(on.changed);
    assert_eq!(
        service.discover(1, RadioKind::Bluetooth),
        Err(RadioError::DiscoveryConsentRequired)
    );
    assert_eq!(
        service.pair_bluetooth(1, BLUETOOTH_AUX_HEADSET, 1),
        Err(RadioError::DiscoveryConsentRequired)
    );
    assert_eq!(
        service.set_discovery(0, RadioKind::Bluetooth, true),
        Err(RadioError::InvalidPrincipal)
    );
    let consent_a = service.set_discovery(1, RadioKind::Bluetooth, true)?;
    let Some(ticket_a) = consent_a.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    let discovery_a = service.discover(1, RadioKind::Bluetooth)?;
    match discovery_a {
        Discovery::Bluetooth(listing) => {
            assert_eq!(listing.ticket, ticket_a);
            assert_eq!(listing.devices.len(), 3);
            assert!(
                listing
                    .devices
                    .iter()
                    .any(|entry| entry.id == BLUETOOTH_AUX_KEYBOARD)
            );
        }
        Discovery::Wifi(_) => return Err(RadioError::UnknownDevice),
    }
    let pairing_a = service.pair_bluetooth(1, BLUETOOTH_AUX_HEADSET, ticket_a)?;
    assert_eq!(pairing_a.principal, 1);
    assert_eq!(pairing_a.device, BLUETOOTH_AUX_HEADSET);
    assert_eq!(pairing_a.version, 1);
    assert_eq!(
        service.pair_bluetooth(1, BLUETOOTH_AUX_HEADSET, ticket_a),
        Err(RadioError::AlreadyPaired)
    );
    assert_eq!(
        service.pair_bluetooth(1, BluetoothDeviceId::new(99), ticket_a),
        Err(RadioError::UnknownDevice)
    );
    assert_eq!(
        service.unpair_bluetooth(1, BluetoothDeviceId::new(99)),
        Err(RadioError::UnknownDevice)
    );
    assert_eq!(
        service.pair_bluetooth(1, BLUETOOTH_AUX_KEYBOARD, ticket_a + 9),
        Err(RadioError::StaleDiscoveryTicket)
    );
    assert_eq!(
        service.pair_bluetooth(2, BLUETOOTH_AUX_HEADSET, ticket_a),
        Err(RadioError::DiscoveryConsentRequired)
    );
    let consent_b = service.set_discovery(2, RadioKind::Bluetooth, true)?;
    let Some(ticket_b) = consent_b.ticket else {
        return Err(RadioError::CounterExhausted);
    };
    assert_ne!(ticket_a, ticket_b);
    assert_eq!(
        service.pair_bluetooth(2, BLUETOOTH_AUX_HEADSET, ticket_a),
        Err(RadioError::StaleDiscoveryTicket)
    );
    let pairing_b = service.pair_bluetooth(2, BLUETOOTH_AUX_HEADSET, ticket_b)?;
    assert_ne!(pairing_b.fingerprint, pairing_a.fingerprint);
    assert_eq!(service.bluetooth_status().stored_pairings, 2);

    let connected_a = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(connected_a.owner, 1);
    assert_eq!(connected_a.connection, 1);
    assert_eq!(
        service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::AlreadyConnected)
    );
    assert_eq!(
        service.connect_bluetooth(2, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::LinkBusy)
    );
    assert_eq!(
        service.connect_bluetooth(3, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );
    assert_eq!(
        service.disconnect_bluetooth(2),
        Err(RadioError::NotLinkOwner)
    );
    service.simulate_bluetooth_link_loss()?;
    assert_eq!(
        service.bluetooth_status().link,
        BluetoothLinkState::Disconnected
    );
    assert_eq!(service.bluetooth_status().link_losses, 1);
    assert_eq!(
        service.simulate_bluetooth_link_loss(),
        Err(RadioError::NotConnected)
    );
    let rejoined_a = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(rejoined_a.connection, 2);
    assert_ne!(rejoined_a.auth_digest, connected_a.auth_digest);

    let unpair_b = service.unpair_bluetooth(2, BLUETOOTH_AUX_HEADSET)?;
    assert!(unpair_b.credential_removed);
    assert!(!unpair_b.link_cleared);
    assert_eq!(service.bluetooth_status().stored_pairings, 1);
    assert_eq!(service.bluetooth_status().link.as_str(), "connected");
    let unpair_a = service.unpair_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert!(unpair_a.credential_removed);
    assert!(unpair_a.link_cleared);
    assert_eq!(service.bluetooth_status().stored_pairings, 0);
    assert_eq!(
        service.bluetooth_status().link,
        BluetoothLinkState::Disconnected
    );
    assert_eq!(
        service.unpair_bluetooth(1, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );
    assert_eq!(
        service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );
    assert_eq!(
        service.connect_bluetooth(2, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );
    let repaired = service.pair_bluetooth(1, BLUETOOTH_AUX_HEADSET, ticket_a)?;
    assert_ne!(repaired.fingerprint, pairing_a.fingerprint);
    let connected_again = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(connected_again.connection, 3);

    let off = service.set_power(RadioKind::Bluetooth, false);
    assert!(off.changed);
    assert!(off.active_links_cleared);
    assert_eq!(off.discovery_consents_cleared, 2);
    assert_eq!(
        service.bluetooth_status().link,
        BluetoothLinkState::Disconnected
    );
    assert_eq!(service.bluetooth_status().stored_pairings, 1);
    let unpair_off = service.unpair_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert!(unpair_off.credential_removed);
    assert!(!unpair_off.link_cleared);
    assert_eq!(service.bluetooth_status().stored_pairings, 0);
    assert!(!service.set_power(RadioKind::Bluetooth, false).changed);
    let reboot = service.set_power(RadioKind::Bluetooth, true);
    assert!(reboot.changed);
    assert_eq!(
        service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );
    assert_eq!(
        service.connect_bluetooth(0, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::InvalidPrincipal)
    );
    Ok(())
}

#[test]
fn radio_power_off_clears_links_and_discovery_but_keeps_credentials() -> Result<(), RadioError> {
    let mut service = SimulatedRadioService::new(SEED);
    assert!(service.set_power(RadioKind::Wifi, true).changed);
    assert!(service.set_power(RadioKind::Bluetooth, true).changed);

    let (_, _) = enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    let (_, _) = enable_and_pair_bluetooth(&mut service, 1, BLUETOOTH_AUX_HEADSET)?;
    assert!(service.set_discovery(2, RadioKind::Wifi, true)?.enabled);
    assert!(
        service
            .set_discovery(2, RadioKind::Bluetooth, true)?
            .enabled
    );
    let wifi_link = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(wifi_link.session, 1);
    let bt_link = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(bt_link.connection, 1);

    let wifi_off = service.set_power(RadioKind::Wifi, false);
    assert!(wifi_off.changed);
    assert!(wifi_off.active_links_cleared);
    assert_eq!(wifi_off.discovery_consents_cleared, 2);
    let wifi_status = service.wifi_status();
    assert_eq!(wifi_status.power, PowerState::Off);
    assert_eq!(wifi_status.link, WifiLinkState::Disconnected);
    assert_eq!(wifi_status.stored_authorizations, 1);
    let bt_status = service.bluetooth_status();
    assert_eq!(bt_status.power, PowerState::On);
    assert_eq!(bt_status.link.as_str(), "connected");
    assert_eq!(bt_status.stored_pairings, 1);

    assert_eq!(
        service.set_discovery(1, RadioKind::Wifi, true),
        Err(RadioError::RadioPoweredOff)
    );
    assert_eq!(
        service.discover(1, RadioKind::Wifi),
        Err(RadioError::RadioPoweredOff)
    );
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::RadioPoweredOff)
    );
    assert_eq!(
        service.authorize_wifi(1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE, 1),
        Err(RadioError::RadioPoweredOff)
    );

    let wifi_on = service.set_power(RadioKind::Wifi, true);
    assert!(wifi_on.changed);
    assert!(!wifi_on.active_links_cleared);
    assert_eq!(wifi_on.discovery_consents_cleared, 0);
    assert_eq!(
        service.discover(1, RadioKind::Wifi),
        Err(RadioError::DiscoveryConsentRequired)
    );
    let reconnected = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(reconnected.session, 2);
    assert!(!reconnected.resumed);

    let bt_off = service.set_power(RadioKind::Bluetooth, false);
    assert!(bt_off.changed);
    assert!(bt_off.active_links_cleared);
    assert_eq!(bt_off.discovery_consents_cleared, 2);
    assert_eq!(service.bluetooth_status().stored_pairings, 1);
    assert_eq!(service.wifi_status().link.as_str(), "connected");
    assert!(service.set_power(RadioKind::Bluetooth, true).changed);
    let bt_reconnected = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(bt_reconnected.connection, 2);

    service.simulate_wifi_link_loss(200)?;
    let reconnect_off = service.set_power(RadioKind::Wifi, false);
    assert!(reconnect_off.changed);
    assert!(reconnect_off.active_links_cleared);
    assert_eq!(reconnect_off.discovery_consents_cleared, 0);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    assert!(service.set_power(RadioKind::Wifi, true).changed);
    let tick = service.advance_ticks(200)?;
    assert_eq!(tick.rejoin_attempts, 0);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);
    let after_offline = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert_eq!(after_offline.session, 3);
    assert!(!after_offline.resumed);

    assert!(
        service
            .set_power(RadioKind::Wifi, false)
            .active_links_cleared
    );
    let forgotten_off = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten_off.credential_removed);
    assert!(!forgotten_off.link_cleared);
    assert_eq!(service.wifi_status().stored_authorizations, 0);
    assert_eq!(
        service.forget_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    assert!(service.set_power(RadioKind::Wifi, true).changed);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    Ok(())
}

#[test]
fn radio_drill_emits_simulated_marker_with_physical_radios_blocked() -> Result<(), RadioError> {
    assert_eq!(TASK_ID, "RADIO");
    assert_eq!(QUALIFICATION_STATUS, "simulated_fixture");
    assert_eq!(SIMULATION_LABEL, "software_simulation_only");
    assert_eq!(PHYSICAL_QUALIFICATION_STATUS, "blocked");
    assert_eq!(PHYSICAL_BLOCKERS.len(), 6);
    assert!(PHYSICAL_BLOCKERS.contains(&"no_physical_wifi_controller"));
    assert!(PHYSICAL_BLOCKERS.contains(&"no_physical_bluetooth_controller"));
    assert!(PHYSICAL_BLOCKERS.contains(&"no_real_hardware_acceptance_evidence"));

    let mut service = SimulatedRadioService::new(SEED);
    assert!(service.set_power(RadioKind::Wifi, true).changed);
    assert!(service.set_power(RadioKind::Bluetooth, true).changed);

    let (_, authorization) =
        enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    assert_eq!(authorization.principal, 1);
    let connected = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(!connected.resumed);
    service.simulate_wifi_link_loss(1)?;
    let report = service.advance_ticks(WIFI_REJOIN_BACKOFF_TICKS)?;
    assert_eq!(report.rejoin_attempts, 1);
    assert_eq!(report.rejoin_successes, 1);
    assert_eq!(report.resumed_sessions, 1);
    match report.last_rejoin_outcome {
        Some(WifiRejoinOutcome::Rejoined {
            network,
            session,
            auth_digest,
            resumed,
        }) => {
            assert_eq!(network, WIFI_AUXLAB_5G);
            assert_eq!(session, connected.session);
            assert_eq!(auth_digest, connected.auth_digest);
            assert!(resumed);
        }
        _ => return Err(RadioError::NotConnected),
    }
    assert_eq!(
        service.connect_wifi(2, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );
    let forgotten = service.forget_wifi(1, WIFI_AUXLAB_5G)?;
    assert!(forgotten.credential_removed);
    assert!(forgotten.link_cleared);
    assert_eq!(
        service.connect_wifi(1, WIFI_AUXLAB_5G),
        Err(RadioError::NetworkNotAuthorized)
    );

    let (_, pairing) = enable_and_pair_bluetooth(&mut service, 1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(pairing.device, BLUETOOTH_AUX_HEADSET);
    let bt_connected = service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert_eq!(bt_connected.owner, 1);
    let unpaired = service.unpair_bluetooth(1, BLUETOOTH_AUX_HEADSET)?;
    assert!(unpaired.credential_removed);
    assert!(unpaired.link_cleared);
    assert_eq!(
        service.connect_bluetooth(1, BLUETOOTH_AUX_HEADSET),
        Err(RadioError::NotPaired)
    );

    let (_, _) = enable_and_authorize_wifi(&mut service, 1, WIFI_AUXLAB_5G, NETWORK_PASSPHRASE)?;
    let _ = service.connect_wifi(1, WIFI_AUXLAB_5G)?;
    let off = service.set_power(RadioKind::Wifi, false);
    assert!(off.active_links_cleared);
    assert_eq!(service.wifi_status().link, WifiLinkState::Disconnected);

    println!(
        "RADIO_DRILL status=pass_simulated qualification={} mode={} physical_radios=blocked task={} blocker={} wifi_rejoin=1 bounded_retry=1 wifi_unpair_rejoin=1 bt_unpair_rejoin=1 radio_off_clears_links=1 account_separation=1 protected_credentials=1 discovery_consent=1",
        QUALIFICATION_STATUS, SIMULATION_LABEL, TASK_ID, PHYSICAL_BLOCKER_REASON
    );
    Ok(())
}
