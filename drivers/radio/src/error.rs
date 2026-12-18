use core::fmt;

/// Structured failures returned by the simulated radio service.
///
/// Every failed operation leaves radio, link, discovery and credential state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioError {
    /// Principal `0` is not a valid account identity.
    InvalidPrincipal,
    /// Wi-Fi passphrase is outside the bounded printable WPA2 length range.
    InvalidPassphrase,
    /// The requested Wi-Fi network is not in the fixture catalog.
    UnknownNetwork,
    /// The requested Bluetooth device is not in the fixture catalog.
    UnknownDevice,
    /// The radio is powered off; power it on before using it.
    RadioPoweredOff,
    /// The principal has not enabled explicit discovery consent for this radio.
    DiscoveryConsentRequired,
    /// The supplied discovery ticket is not the principal's current ticket.
    StaleDiscoveryTicket,
    /// The bounded per-radio discovery consent table is full.
    ConsentTableFull,
    /// The bounded credential vault has no free sealed record slot.
    CredentialStoreFull,
    /// The principal has no stored Wi-Fi authorization for this network.
    NetworkNotAuthorized,
    /// The principal has no stored Bluetooth pairing for this device.
    NotPaired,
    /// The principal already has a Bluetooth pairing for this device.
    AlreadyPaired,
    /// A sealed credential failed integrity verification.
    CredentialIntegrity,
    /// The radio already has an active, reconnecting or exhausted link.
    LinkBusy,
    /// The principal is already connected to this network/device.
    AlreadyConnected,
    /// The radio has no connected link to operate on.
    NotConnected,
    /// The caller does not own the radio's active link.
    NotLinkOwner,
    /// A monotonic clock, ticket, generation or identifier would overflow.
    CounterExhausted,
}

impl RadioError {
    /// Stable lowercase wire/report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPrincipal => "invalid_principal",
            Self::InvalidPassphrase => "invalid_passphrase",
            Self::UnknownNetwork => "unknown_network",
            Self::UnknownDevice => "unknown_device",
            Self::RadioPoweredOff => "radio_powered_off",
            Self::DiscoveryConsentRequired => "discovery_consent_required",
            Self::StaleDiscoveryTicket => "stale_discovery_ticket",
            Self::ConsentTableFull => "consent_table_full",
            Self::CredentialStoreFull => "credential_store_full",
            Self::NetworkNotAuthorized => "network_not_authorized",
            Self::NotPaired => "not_paired",
            Self::AlreadyPaired => "already_paired",
            Self::CredentialIntegrity => "credential_integrity",
            Self::LinkBusy => "link_busy",
            Self::AlreadyConnected => "already_connected",
            Self::NotConnected => "not_connected",
            Self::NotLinkOwner => "not_link_owner",
            Self::CounterExhausted => "counter_exhausted",
        }
    }
}

impl fmt::Display for RadioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
