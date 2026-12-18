//! AuxOS network service (`NET`, Release 1).
//!
//! Provides scoped socket provisioning, deterministic offline DNS resolution,
//! certificate-authenticated and AEAD-protected fixture transport, validated clock
//! handling, and strict endpoint restrictions. Every exchange requires an unexpired
//! grant for the exact principal and declared destination, a validated time sample,
//! and a trusted certificate matching the declared host. Failures never silently
//! relax policy.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::net::Ipv4Addr;

use auxos_identity_service::crypto::{TAG_BYTES, aead_open, aead_seal};

pub mod fixture;
mod transport;

use fixture::{FixtureServer, ServerHello};

/// Maximum hostname length in bytes.
pub const MAX_HOST_LEN: usize = 48;
/// Maximum DNS fixture records.
pub const MAX_DNS_RECORDS: usize = 16;
/// Maximum configured socket grants.
pub const MAX_GRANTS: usize = 16;
/// Maximum concurrently provisioned sockets.
pub const MAX_SOCKETS: usize = 8;
/// Maximum request or response payload size.
pub const MAX_MESSAGE_BYTES: usize = 256;
/// Client handshake nonce length.
pub const CLIENT_NONCE_BYTES: usize = 16;
/// Server handshake nonce length.
pub const SERVER_NONCE_BYTES: usize = 16;
/// Fixture server nonce seed length.
pub const NONCE_SEED_BYTES: usize = 16;
/// Certificate issuer MAC length.
pub const CERTIFICATE_MAC_BYTES: usize = 32;

pub type PrincipalId = u32;
pub type GrantId = u32;
pub type UnixSeconds = u64;

/// Structured network service failures. Failed operations never relax policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkError {
    InvalidConfiguration,
    InvalidHostName,
    LengthLimit,
    DnsNotFound,
    UndeclaredDestination,
    MissingGrant,
    GrantPrincipalMismatch,
    GrantExpired,
    ClockUncertain,
    MonotonicRegression,
    ClockRegression,
    CertificateInvalid,
    CertificateNameMismatch,
    CertificateNotYetValid,
    CertificateExpired,
    SocketLimit,
    GenerationExhausted,
    InvalidSocket,
    PayloadTooLarge,
    BufferTooSmall,
    CryptoFailure,
    TransportAuthentication,
    HandshakeRejected,
    SessionExhausted,
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "invalid_configuration",
            Self::InvalidHostName => "invalid_host_name",
            Self::LengthLimit => "length_limit",
            Self::DnsNotFound => "dns_not_found",
            Self::UndeclaredDestination => "undeclared_destination",
            Self::MissingGrant => "missing_grant",
            Self::GrantPrincipalMismatch => "grant_principal_mismatch",
            Self::GrantExpired => "grant_expired",
            Self::ClockUncertain => "clock_uncertain",
            Self::MonotonicRegression => "monotonic_regression",
            Self::ClockRegression => "clock_regression",
            Self::CertificateInvalid => "certificate_invalid",
            Self::CertificateNameMismatch => "certificate_name_mismatch",
            Self::CertificateNotYetValid => "certificate_not_yet_valid",
            Self::CertificateExpired => "certificate_expired",
            Self::SocketLimit => "socket_limit",
            Self::GenerationExhausted => "generation_exhausted",
            Self::InvalidSocket => "invalid_socket",
            Self::PayloadTooLarge => "payload_too_large",
            Self::BufferTooSmall => "buffer_too_small",
            Self::CryptoFailure => "crypto_failure",
            Self::TransportAuthentication => "transport_authentication",
            Self::HandshakeRejected => "handshake_rejected",
            Self::SessionExhausted => "session_exhausted",
        })
    }
}

/// Canonical lowercase DNS hostname (ASCII letters, digits, hyphen, dot).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HostName {
    bytes: [u8; MAX_HOST_LEN],
    len: u8,
}

impl HostName {
    pub fn parse(input: &str) -> Result<Self, NetworkError> {
        let bytes = input.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_HOST_LEN {
            return Err(NetworkError::InvalidHostName);
        }
        let mut label_len = 0usize;
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            match byte {
                b'.' => {
                    if label_len == 0 || bytes[index - 1] == b'-' {
                        return Err(NetworkError::InvalidHostName);
                    }
                    label_len = 0;
                }
                b'a'..=b'z' | b'0'..=b'9' => label_len += 1,
                b'-' => {
                    if label_len == 0 {
                        return Err(NetworkError::InvalidHostName);
                    }
                    label_len += 1;
                }
                _ => return Err(NetworkError::InvalidHostName),
            }
            index += 1;
        }
        if label_len == 0 || bytes[bytes.len() - 1] == b'-' {
            return Err(NetworkError::InvalidHostName);
        }
        let mut stored = [0u8; MAX_HOST_LEN];
        stored[..bytes.len()].copy_from_slice(bytes);
        let len = u8::try_from(bytes.len()).map_err(|_| NetworkError::InvalidHostName)?;
        Ok(Self { bytes: stored, len })
    }

    pub fn as_bytes(&self) -> &[u8] {
        let len = usize::from(self.len);
        &self.bytes[..len]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl fmt::Debug for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HostName").field(&self.as_str()).finish()
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declared destination: exact hostname and non-zero port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub host: HostName,
    pub port: u16,
}

impl Endpoint {
    pub fn new(host: HostName, port: u16) -> Result<Self, NetworkError> {
        if port == 0 {
            return Err(NetworkError::InvalidConfiguration);
        }
        Ok(Self { host, port })
    }
}

/// Untrusted clock sample supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    pub unix_seconds: UnixSeconds,
    pub monotonic_ticks: u64,
    pub uncertainty_secs: u64,
}

/// Clock reading accepted after uncertainty and ordering checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedTime {
    unix_seconds: UnixSeconds,
    monotonic_ticks: u64,
    uncertainty_secs: u64,
}

impl ValidatedTime {
    pub fn unix_seconds(self) -> UnixSeconds {
        self.unix_seconds
    }

    pub fn monotonic_ticks(self) -> u64 {
        self.monotonic_ticks
    }

    pub fn uncertainty_secs(self) -> u64 {
        self.uncertainty_secs
    }

    /// Earliest possible Unix time given the reported uncertainty.
    pub fn earliest_unix(self) -> UnixSeconds {
        self.unix_seconds.saturating_sub(self.uncertainty_secs)
    }

    /// Latest possible Unix time given the reported uncertainty.
    pub fn latest_unix(self) -> UnixSeconds {
        self.unix_seconds.saturating_add(self.uncertainty_secs)
    }

    /// True only if the whole uncertainty interval lies within the validity window.
    pub fn is_within(self, not_before: UnixSeconds, not_after: UnixSeconds) -> bool {
        self.earliest_unix() >= not_before && self.latest_unix() <= not_after
    }

    /// True only if the whole uncertainty interval lies strictly before expiry.
    pub fn is_before_expiry(self, expires_at: UnixSeconds) -> bool {
        self.latest_unix() < expires_at
    }
}

/// Monotonic and uncertainty policy over caller-supplied clock samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockValidator {
    max_uncertainty_secs: u64,
    last_monotonic_ticks: Option<u64>,
    last_unix_seconds: Option<UnixSeconds>,
}

impl ClockValidator {
    pub fn new(max_uncertainty_secs: u64) -> Self {
        Self {
            max_uncertainty_secs,
            last_monotonic_ticks: None,
            last_unix_seconds: None,
        }
    }

    pub fn max_uncertainty_secs(self) -> u64 {
        self.max_uncertainty_secs
    }

    /// Validate a clock sample. Rejections leave the validator state unchanged.
    pub fn validate(&mut self, sample: ClockSample) -> Result<ValidatedTime, NetworkError> {
        if sample.uncertainty_secs > self.max_uncertainty_secs {
            return Err(NetworkError::ClockUncertain);
        }
        if let Some(last) = self.last_monotonic_ticks
            && sample.monotonic_ticks < last
        {
            return Err(NetworkError::MonotonicRegression);
        }
        if let Some(last) = self.last_unix_seconds
            && sample.unix_seconds < last
        {
            return Err(NetworkError::ClockRegression);
        }
        self.last_monotonic_ticks = Some(sample.monotonic_ticks);
        self.last_unix_seconds = Some(sample.unix_seconds);
        Ok(ValidatedTime {
            unix_seconds: sample.unix_seconds,
            monotonic_ticks: sample.monotonic_ticks,
            uncertainty_secs: sample.uncertainty_secs,
        })
    }
}

/// Deterministic offline DNS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: HostName,
    pub address: Ipv4Addr,
}

/// Fixed-capacity offline DNS table with unique names.
#[derive(Debug, Clone)]
pub struct DnsResolver {
    records: [Option<DnsRecord>; MAX_DNS_RECORDS],
}

impl DnsResolver {
    pub fn new(records: &[DnsRecord]) -> Result<Self, NetworkError> {
        if records.len() > MAX_DNS_RECORDS {
            return Err(NetworkError::InvalidConfiguration);
        }
        let mut slots: [Option<DnsRecord>; MAX_DNS_RECORDS] = [None; MAX_DNS_RECORDS];
        let mut index = 0usize;
        while index < records.len() {
            let record = records[index];
            let mut previous = 0usize;
            while previous < index {
                if let Some(existing) = slots[previous]
                    && existing.name == record.name
                {
                    return Err(NetworkError::InvalidConfiguration);
                }
                previous += 1;
            }
            slots[index] = Some(record);
            index += 1;
        }
        Ok(Self { records: slots })
    }

    pub fn resolve(&self, name: &HostName) -> Result<Ipv4Addr, NetworkError> {
        let mut index = 0usize;
        while index < MAX_DNS_RECORDS {
            if let Some(record) = self.records[index]
                && record.name == *name
            {
                return Ok(record.address);
            }
            index += 1;
        }
        Err(NetworkError::DnsNotFound)
    }
}

/// Scoped socket grant: exact principal, hostname, port, expiry, and fixture PSK.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SocketGrant {
    id: GrantId,
    principal: PrincipalId,
    host: HostName,
    port: u16,
    expires_at: UnixSeconds,
    transport_psk: [u8; 32],
}

impl SocketGrant {
    pub fn new(
        id: GrantId,
        principal: PrincipalId,
        host: HostName,
        port: u16,
        expires_at: UnixSeconds,
        transport_psk: [u8; 32],
    ) -> Result<Self, NetworkError> {
        if port == 0 || expires_at == 0 || transport_psk == [0u8; 32] {
            return Err(NetworkError::InvalidConfiguration);
        }
        Ok(Self {
            id,
            principal,
            host,
            port,
            expires_at,
            transport_psk,
        })
    }

    pub fn id(&self) -> GrantId {
        self.id
    }

    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    pub fn host(&self) -> HostName {
        self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint {
            host: self.host,
            port: self.port,
        }
    }

    pub(crate) fn transport_psk(&self) -> [u8; 32] {
        self.transport_psk
    }
}

impl fmt::Debug for SocketGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketGrant")
            .field("id", &self.id)
            .field("principal", &self.principal)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("expires_at", &self.expires_at)
            .field("transport_psk", &"<redacted>")
            .finish()
    }
}

/// Issuer-MAC-authenticated fixture server certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    server_name: HostName,
    not_before: UnixSeconds,
    not_after: UnixSeconds,
    signature: [u8; CERTIFICATE_MAC_BYTES],
}

impl Certificate {
    pub fn issue(
        issuer_key: &[u8; 32],
        server_name: HostName,
        not_before: UnixSeconds,
        not_after: UnixSeconds,
    ) -> Result<Self, NetworkError> {
        if not_before >= not_after {
            return Err(NetworkError::InvalidConfiguration);
        }
        let signature =
            transport::certificate_mac(issuer_key, &server_name, not_before, not_after)?;
        Ok(Self {
            server_name,
            not_before,
            not_after,
            signature,
        })
    }

    pub fn server_name(&self) -> HostName {
        self.server_name
    }

    pub fn not_before(&self) -> UnixSeconds {
        self.not_before
    }

    pub fn not_after(&self) -> UnixSeconds {
        self.not_after
    }

    pub fn signature(&self) -> &[u8; CERTIFICATE_MAC_BYTES] {
        &self.signature
    }
}

/// Trusted certificate issuer key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrustAnchor {
    issuer_key: [u8; 32],
}

impl TrustAnchor {
    pub fn new(issuer_key: [u8; 32]) -> Self {
        Self { issuer_key }
    }

    /// Verify issuer MAC, hostname binding, and validity interval under the
    /// validated time. Uncertainty only narrows the accepted interval.
    pub fn verify(
        &self,
        certificate: &Certificate,
        expected_name: &HostName,
        time: ValidatedTime,
    ) -> Result<(), NetworkError> {
        let expected = transport::certificate_mac(
            &self.issuer_key,
            &certificate.server_name,
            certificate.not_before,
            certificate.not_after,
        )?;
        if !transport::constant_time_eq(&expected, &certificate.signature) {
            return Err(NetworkError::CertificateInvalid);
        }
        if certificate.server_name != *expected_name {
            return Err(NetworkError::CertificateNameMismatch);
        }
        if time.earliest_unix() < certificate.not_before {
            return Err(NetworkError::CertificateNotYetValid);
        }
        if time.latest_unix() > certificate.not_after {
            return Err(NetworkError::CertificateExpired);
        }
        Ok(())
    }
}

impl fmt::Debug for TrustAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAnchor")
            .field("issuer_key", &"<redacted>")
            .finish()
    }
}

/// Caller-provided exchange inputs.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeRequest<'a> {
    pub clock: ClockSample,
    pub client_nonce: [u8; CLIENT_NONCE_BYTES],
    pub payload: &'a [u8],
}

/// Generation-tagged handle to a provisioned socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketHandle {
    pub slot: u8,
    pub generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketEntry {
    handle: SocketHandle,
    principal: PrincipalId,
    grant_id: GrantId,
    endpoint: Endpoint,
    resolved: Ipv4Addr,
}

/// Scoped socket provisioning, DNS resolution, and authenticated fixture transport.
pub struct NetworkService {
    resolver: DnsResolver,
    trust: TrustAnchor,
    grants: [Option<SocketGrant>; MAX_GRANTS],
    sockets: [Option<SocketEntry>; MAX_SOCKETS],
    clock: ClockValidator,
    next_generation: u32,
    sockets_provisioned: u32,
    completed_exchanges: u32,
    denied_operations: u32,
}

impl fmt::Debug for NetworkService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkService")
            .field("resolver", &self.resolver)
            .field("trust", &self.trust)
            .field("clock", &self.clock)
            .field("active_sockets", &self.active_socket_count())
            .field("completed_exchanges", &self.completed_exchanges)
            .field("denied_operations", &self.denied_operations)
            .finish()
    }
}

impl NetworkService {
    pub fn new(
        resolver: DnsResolver,
        trust: TrustAnchor,
        grants: &[SocketGrant],
        max_clock_uncertainty_secs: u64,
    ) -> Result<Self, NetworkError> {
        if grants.len() > MAX_GRANTS {
            return Err(NetworkError::InvalidConfiguration);
        }
        let mut slots: [Option<SocketGrant>; MAX_GRANTS] = [None; MAX_GRANTS];
        let mut index = 0usize;
        while index < grants.len() {
            let grant = grants[index];
            if grant.port == 0 || grant.expires_at == 0 || grant.transport_psk == [0u8; 32] {
                return Err(NetworkError::InvalidConfiguration);
            }
            let mut previous = 0usize;
            while previous < index {
                if let Some(existing) = slots[previous]
                    && existing.id == grant.id
                {
                    return Err(NetworkError::InvalidConfiguration);
                }
                previous += 1;
            }
            slots[index] = Some(grant);
            index += 1;
        }
        Ok(Self {
            resolver,
            trust,
            grants: slots,
            sockets: [None; MAX_SOCKETS],
            clock: ClockValidator::new(max_clock_uncertainty_secs),
            next_generation: 1,
            sockets_provisioned: 0,
            completed_exchanges: 0,
            denied_operations: 0,
        })
    }

    /// Provision a socket only if the caller holds an unexpired grant for the
    /// exact declared destination and the supplied clock sample is valid.
    ///
    /// Denied requests leave the clock history untouched so rejected or
    /// unauthorized samples cannot poison later legitimate operations.
    pub fn provision_socket(
        &mut self,
        principal: PrincipalId,
        grant_id: GrantId,
        request: Endpoint,
        clock: ClockSample,
    ) -> Result<SocketHandle, NetworkError> {
        match self.try_provision(principal, grant_id, request, clock) {
            Ok(handle) => Ok(handle),
            Err(error) => {
                self.denied_operations = self.denied_operations.saturating_add(1);
                Err(error)
            }
        }
    }

    fn try_provision(
        &mut self,
        principal: PrincipalId,
        grant_id: GrantId,
        request: Endpoint,
        clock: ClockSample,
    ) -> Result<SocketHandle, NetworkError> {
        let mut next_clock = self.clock;
        let time = next_clock.validate(clock)?;
        let grant = match self.find_grant(grant_id) {
            Some(grant) => *grant,
            None => return Err(NetworkError::MissingGrant),
        };
        if grant.principal != principal {
            return Err(NetworkError::GrantPrincipalMismatch);
        }
        if grant.host != request.host || grant.port != request.port {
            return Err(NetworkError::UndeclaredDestination);
        }
        if !time.is_before_expiry(grant.expires_at) {
            return Err(NetworkError::GrantExpired);
        }
        let resolved = self.resolver.resolve(&grant.host)?;
        let slot_index = match self.first_free_socket() {
            Some(index) => index,
            None => return Err(NetworkError::SocketLimit),
        };
        let slot = u8::try_from(slot_index).map_err(|_| NetworkError::SocketLimit)?;
        let next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(NetworkError::GenerationExhausted)?;
        let generation = self.next_generation;
        self.next_generation = next_generation;
        let handle = SocketHandle { slot, generation };
        self.sockets[slot_index] = Some(SocketEntry {
            handle,
            principal,
            grant_id,
            endpoint: request,
            resolved,
        });
        self.sockets_provisioned = self.sockets_provisioned.saturating_add(1);
        self.clock = next_clock;
        Ok(handle)
    }

    /// Close a provisioned socket owned by `principal`.
    pub fn close_socket(
        &mut self,
        principal: PrincipalId,
        handle: SocketHandle,
    ) -> Result<(), NetworkError> {
        match self.try_close_socket(principal, handle) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.denied_operations = self.denied_operations.saturating_add(1);
                Err(error)
            }
        }
    }

    fn try_close_socket(
        &mut self,
        principal: PrincipalId,
        handle: SocketHandle,
    ) -> Result<(), NetworkError> {
        let index = match self.find_socket(handle) {
            Some(index) => index,
            None => return Err(NetworkError::InvalidSocket),
        };
        let owned = match self.sockets[index] {
            Some(entry) => entry.principal == principal,
            None => false,
        };
        if !owned {
            return Err(NetworkError::InvalidSocket);
        }
        self.sockets[index] = None;
        Ok(())
    }

    /// Perform one authenticated, AEAD-protected request/response exchange on a
    /// provisioned socket. Post-resolution failures invalidate the socket.
    pub fn exchange(
        &mut self,
        principal: PrincipalId,
        handle: SocketHandle,
        request: ExchangeRequest<'_>,
        server: &mut FixtureServer,
        response_out: &mut [u8],
    ) -> Result<usize, NetworkError> {
        match self.try_exchange(principal, handle, request, server, response_out) {
            Ok(length) => {
                self.completed_exchanges = self.completed_exchanges.saturating_add(1);
                Ok(length)
            }
            Err(error) => {
                self.denied_operations = self.denied_operations.saturating_add(1);
                Err(error)
            }
        }
    }

    fn try_exchange(
        &mut self,
        principal: PrincipalId,
        handle: SocketHandle,
        request: ExchangeRequest<'_>,
        server: &mut FixtureServer,
        response_out: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let mut next_clock = self.clock;
        let time = next_clock.validate(request.clock)?;
        if request.payload.len() > MAX_MESSAGE_BYTES {
            return Err(NetworkError::PayloadTooLarge);
        }
        if response_out.len() < request.payload.len() {
            return Err(NetworkError::BufferTooSmall);
        }
        let index = match self.find_socket(handle) {
            Some(index) => index,
            None => return Err(NetworkError::InvalidSocket),
        };
        let entry = match self.sockets[index] {
            Some(entry) => entry,
            None => return Err(NetworkError::InvalidSocket),
        };
        if entry.principal != principal {
            return Err(NetworkError::InvalidSocket);
        }
        match self.dispatch_exchange(&entry, time, request, server, response_out) {
            Ok(length) => {
                self.clock = next_clock;
                Ok(length)
            }
            Err(error) => {
                self.sockets[index] = None;
                Err(error)
            }
        }
    }

    fn dispatch_exchange(
        &self,
        entry: &SocketEntry,
        time: ValidatedTime,
        request: ExchangeRequest<'_>,
        server: &mut FixtureServer,
        response_out: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let grant = match self.find_grant(entry.grant_id) {
            Some(grant) => *grant,
            None => return Err(NetworkError::MissingGrant),
        };
        if grant.principal != entry.principal {
            return Err(NetworkError::GrantPrincipalMismatch);
        }
        if grant.host != entry.endpoint.host || grant.port != entry.endpoint.port {
            return Err(NetworkError::UndeclaredDestination);
        }
        if !time.is_before_expiry(grant.expires_at) {
            return Err(NetworkError::GrantExpired);
        }
        if server.endpoint() != entry.endpoint {
            return Err(NetworkError::UndeclaredDestination);
        }
        if self.resolver.resolve(&entry.endpoint.host)? != entry.resolved {
            return Err(NetworkError::UndeclaredDestination);
        }
        let driver = ExchangeDriver {
            trust: &self.trust,
            endpoint: entry.endpoint,
            transport_psk: grant.transport_psk(),
            time,
            client_nonce: request.client_nonce,
            payload: request.payload,
            response_out,
        };
        driver.run(server)
    }

    pub fn active_socket_count(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < MAX_SOCKETS {
            if self.sockets[index].is_some() {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub fn sockets_provisioned(&self) -> u32 {
        self.sockets_provisioned
    }

    pub fn completed_exchanges(&self) -> u32 {
        self.completed_exchanges
    }

    pub fn denied_operations(&self) -> u32 {
        self.denied_operations
    }

    fn find_grant(&self, id: GrantId) -> Option<&SocketGrant> {
        let mut index = 0usize;
        while index < MAX_GRANTS {
            if let Some(grant) = &self.grants[index]
                && grant.id == id
            {
                return Some(grant);
            }
            index += 1;
        }
        None
    }

    fn find_socket(&self, handle: SocketHandle) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SOCKETS {
            if let Some(entry) = self.sockets[index]
                && entry.handle == handle
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn first_free_socket(&self) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SOCKETS {
            if self.sockets[index].is_none() {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

struct ExchangeDriver<'a> {
    trust: &'a TrustAnchor,
    endpoint: Endpoint,
    transport_psk: [u8; 32],
    time: ValidatedTime,
    client_nonce: [u8; CLIENT_NONCE_BYTES],
    payload: &'a [u8],
    response_out: &'a mut [u8],
}

impl ExchangeDriver<'_> {
    fn run(self, server: &mut FixtureServer) -> Result<usize, NetworkError> {
        let hello_mac =
            transport::client_hello_mac(&self.transport_psk, &self.endpoint, &self.client_nonce)?;
        let hello: ServerHello =
            server.accept_hello(self.endpoint, self.client_nonce, &hello_mac)?;
        self.trust
            .verify(&hello.certificate, &self.endpoint.host, self.time)?;
        let expected_server_mac = transport::server_hello_mac(
            &self.transport_psk,
            &self.endpoint,
            &self.client_nonce,
            &hello.server_nonce,
            hello.certificate.signature(),
        )?;
        if !transport::constant_time_eq(&expected_server_mac, &hello.server_hello_mac) {
            return Err(NetworkError::TransportAuthentication);
        }
        let keys = transport::derive_session_keys(
            &self.transport_psk,
            &self.endpoint,
            &self.client_nonce,
            &hello.server_nonce,
            hello.certificate.signature(),
        )?;
        let finish_mac = transport::client_finish_mac(
            &self.transport_psk,
            &self.endpoint,
            &self.client_nonce,
            &hello.server_nonce,
            hello.certificate.signature(),
            &hello.server_hello_mac,
        )?;
        let request_aad = transport::request_aad(
            &self.endpoint,
            &self.client_nonce,
            &hello.server_nonce,
            hello.certificate.signature(),
        )?;
        let payload_len = self.payload.len();
        let mut ciphertext = [0u8; MAX_MESSAGE_BYTES];
        let mut tag = [0u8; TAG_BYTES];
        aead_seal(
            &keys.request_key,
            &keys.request_nonce,
            request_aad.as_slice(),
            self.payload,
            &mut ciphertext[..payload_len],
            &mut tag,
        )
        .map_err(|_| NetworkError::CryptoFailure)?;
        let reply = server.serve(&finish_mac, &ciphertext[..payload_len], &tag)?;
        if reply.len > self.response_out.len() || reply.len > MAX_MESSAGE_BYTES {
            return Err(NetworkError::BufferTooSmall);
        }
        let response_aad = transport::response_aad(
            &self.endpoint,
            &self.client_nonce,
            &hello.server_nonce,
            hello.certificate.signature(),
        )?;
        let mut plaintext = [0u8; MAX_MESSAGE_BYTES];
        aead_open(
            &keys.response_key,
            &keys.response_nonce,
            response_aad.as_slice(),
            &reply.ciphertext[..reply.len],
            &reply.tag,
            &mut plaintext[..reply.len],
        )
        .map_err(|_| NetworkError::TransportAuthentication)?;
        self.response_out[..reply.len].copy_from_slice(&plaintext[..reply.len]);
        Ok(reply.len)
    }
}
