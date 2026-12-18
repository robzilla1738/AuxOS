//! Deterministic network drill covering authorized exchange, undeclared
//! destination denial, bad certificate denial, time uncertainty/monotonic
//! regression denial, and missing scope/grant denial.

use core::net::Ipv4Addr;

use auxos_network_service::fixture::FixtureServer;
use auxos_network_service::{
    Certificate, ClockSample, DnsRecord, DnsResolver, Endpoint, ExchangeRequest, HostName,
    NetworkError, NetworkService, PrincipalId, SocketGrant, TrustAnchor,
};

const ISSUER_KEY: [u8; 32] = [0x11; 32];
const OTHER_ISSUER_KEY: [u8; 32] = [0x99; 32];
const TRANSPORT_PSK: [u8; 32] = [0x22; 32];
const NONCE_SEED: [u8; 16] = [0x33; 16];
const CLIENT_NONCE: [u8; 16] = [0x44; 16];
const PRINCIPAL: PrincipalId = 42;
const GRANT_ID: u32 = 7;

fn must_ok<T>(result: Result<T, NetworkError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, NetworkError>) -> NetworkError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn host(name: &str) -> HostName {
    must_ok(HostName::parse(name))
}

fn endpoint(name: HostName, port: u16) -> Endpoint {
    must_ok(Endpoint::new(name, port))
}

fn clock(unix_seconds: u64, monotonic_ticks: u64, uncertainty_secs: u64) -> ClockSample {
    ClockSample {
        unix_seconds,
        monotonic_ticks,
        uncertainty_secs,
    }
}

fn certificate(
    issuer_key: &[u8; 32],
    name: HostName,
    not_before: u64,
    not_after: u64,
) -> Certificate {
    must_ok(Certificate::issue(issuer_key, name, not_before, not_after))
}

fn grant(
    id: u32,
    principal: PrincipalId,
    host_name: HostName,
    port: u16,
    expires: u64,
) -> SocketGrant {
    must_ok(SocketGrant::new(
        id,
        principal,
        host_name,
        port,
        expires,
        TRANSPORT_PSK,
    ))
}

fn resolver() -> DnsResolver {
    let records = [
        DnsRecord {
            name: host("api.fixture.test"),
            address: Ipv4Addr::new(192, 0, 2, 10),
        },
        DnsRecord {
            name: host("other.fixture.test"),
            address: Ipv4Addr::new(192, 0, 2, 11),
        },
    ];
    must_ok(DnsResolver::new(&records))
}

fn default_host() -> HostName {
    host("api.fixture.test")
}

fn default_certificate() -> Certificate {
    certificate(&ISSUER_KEY, default_host(), 1_000, 2_000)
}

fn default_grant() -> SocketGrant {
    grant(GRANT_ID, PRINCIPAL, default_host(), 443, 1_800)
}

fn default_server() -> FixtureServer {
    FixtureServer::new(
        endpoint(default_host(), 443),
        default_certificate(),
        TRANSPORT_PSK,
        NONCE_SEED,
    )
}

fn authorized_exchange() {
    let declared = default_host();
    let destination = endpoint(declared, 443);
    let mut network = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[default_grant()],
        5,
    ));
    let mut server = default_server();
    let handle =
        must_ok(network.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 100, 0)));
    assert_eq!(network.active_socket_count(), 1);
    assert_eq!(network.sockets_provisioned(), 1);

    let payload = b"GET /fixture HTTP/1.1\r\nHost: api.fixture.test\r\n\r\n";
    let mut response = [0u8; 128];
    let length = must_ok(network.exchange(
        PRINCIPAL,
        handle,
        ExchangeRequest {
            clock: clock(1_205, 110, 1),
            client_nonce: CLIENT_NONCE,
            payload,
        },
        &mut server,
        &mut response,
    ));
    assert_eq!(length, payload.len());
    assert_eq!(&response[..length], &payload[..]);
    assert_eq!(network.completed_exchanges(), 1);
    assert_eq!(network.denied_operations(), 0);
    assert_eq!(server.completed_exchanges(), 1);
    assert_eq!(server.rejected_handshakes(), 0);

    must_ok(network.close_socket(PRINCIPAL, handle));
    assert_eq!(network.active_socket_count(), 0);
    assert_eq!(
        must_err(network.close_socket(PRINCIPAL, handle)),
        NetworkError::InvalidSocket
    );
}

fn undeclared_destination_denial() {
    let declared = default_host();
    let undeclared = host("other.fixture.test");
    let mut network = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[default_grant()],
        5,
    ));
    let server = default_server();

    assert_eq!(
        must_err(network.provision_socket(
            PRINCIPAL,
            GRANT_ID,
            endpoint(undeclared, 443),
            clock(1_200, 100, 0),
        )),
        NetworkError::UndeclaredDestination
    );
    assert_eq!(
        must_err(network.provision_socket(
            PRINCIPAL,
            GRANT_ID,
            endpoint(declared, 8443),
            clock(1_200, 101, 0),
        )),
        NetworkError::UndeclaredDestination
    );
    assert_eq!(network.active_socket_count(), 0);
    assert_eq!(server.completed_exchanges(), 0);

    // A provisioned declared destination still refuses a server bound elsewhere.
    let handle = must_ok(network.provision_socket(
        PRINCIPAL,
        GRANT_ID,
        endpoint(declared, 443),
        clock(1_200, 102, 0),
    ));
    let mut rogue_server = FixtureServer::new(
        endpoint(undeclared, 443),
        default_certificate(),
        TRANSPORT_PSK,
        NONCE_SEED,
    );
    let mut response = [0u8; 64];
    assert_eq!(
        must_err(network.exchange(
            PRINCIPAL,
            handle,
            ExchangeRequest {
                clock: clock(1_200, 103, 0),
                client_nonce: CLIENT_NONCE,
                payload: b"ping",
            },
            &mut rogue_server,
            &mut response,
        )),
        NetworkError::UndeclaredDestination
    );
    assert_eq!(network.active_socket_count(), 0);
    assert_eq!(rogue_server.completed_exchanges(), 0);
    assert_eq!(rogue_server.rejected_handshakes(), 0);
    assert!(network.denied_operations() >= 3);
}

fn assert_certificate_denied(
    presented: Certificate,
    expected: NetworkError,
    time_sample: ClockSample,
) {
    let declared = default_host();
    let destination = endpoint(declared, 443);
    let certificate_grant = grant(GRANT_ID, PRINCIPAL, declared, 443, 2_500);
    let mut network = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[certificate_grant],
        5,
    ));
    let mut server = FixtureServer::new(destination, presented, TRANSPORT_PSK, NONCE_SEED);
    let handle =
        must_ok(network.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 100, 0)));
    let mut response = [0u8; 64];
    assert_eq!(
        must_err(network.exchange(
            PRINCIPAL,
            handle,
            ExchangeRequest {
                clock: time_sample,
                client_nonce: CLIENT_NONCE,
                payload: b"ping",
            },
            &mut server,
            &mut response,
        )),
        expected
    );
    assert_eq!(network.completed_exchanges(), 0);
    assert_eq!(network.active_socket_count(), 0);
    assert_eq!(server.completed_exchanges(), 0);
}

fn bad_certificate_denial() {
    assert_certificate_denied(
        certificate(&OTHER_ISSUER_KEY, default_host(), 1_000, 2_000),
        NetworkError::CertificateInvalid,
        clock(1_200, 110, 0),
    );
    assert_certificate_denied(
        certificate(&ISSUER_KEY, host("other.fixture.test"), 1_000, 2_000),
        NetworkError::CertificateNameMismatch,
        clock(1_200, 110, 0),
    );
    assert_certificate_denied(
        certificate(&ISSUER_KEY, default_host(), 1_000, 1_150),
        NetworkError::CertificateExpired,
        clock(1_200, 110, 0),
    );
    assert_certificate_denied(
        certificate(&ISSUER_KEY, default_host(), 1_300, 2_000),
        NetworkError::CertificateNotYetValid,
        clock(1_200, 110, 0),
    );
    // Uncertainty touching the validity boundary must deny, never extend validity.
    assert_certificate_denied(
        default_certificate(),
        NetworkError::CertificateExpired,
        clock(1_999, 110, 2),
    );
    assert_certificate_denied(
        certificate(&ISSUER_KEY, default_host(), 1_250, 2_000),
        NetworkError::CertificateNotYetValid,
        clock(1_251, 110, 2),
    );
}

fn time_validation_denial() {
    let declared = default_host();
    let destination = endpoint(declared, 443);
    let mut network = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[default_grant()],
        5,
    ));

    // Excessive uncertainty denied before any socket is allocated.
    assert_eq!(
        must_err(network.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 100, 6),)),
        NetworkError::ClockUncertain
    );
    assert_eq!(network.active_socket_count(), 0);

    // The rejected sample did not corrupt clock state.
    let handle =
        must_ok(network.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 100, 5)));
    let mut server = default_server();
    let mut response = [0u8; 64];

    // Monotonic regression is denied before dispatch.
    assert_eq!(
        must_err(network.exchange(
            PRINCIPAL,
            handle,
            ExchangeRequest {
                clock: clock(1_201, 99, 0),
                client_nonce: CLIENT_NONCE,
                payload: b"ping",
            },
            &mut server,
            &mut response,
        )),
        NetworkError::MonotonicRegression
    );
    // Wall-clock regression is denied before dispatch.
    assert_eq!(
        must_err(network.exchange(
            PRINCIPAL,
            handle,
            ExchangeRequest {
                clock: clock(1_199, 101, 0),
                client_nonce: CLIENT_NONCE,
                payload: b"ping",
            },
            &mut server,
            &mut response,
        )),
        NetworkError::ClockRegression
    );
    assert_eq!(network.completed_exchanges(), 0);
    assert_eq!(network.active_socket_count(), 1);
    assert_eq!(server.completed_exchanges(), 0);

    // A valid later sample still succeeds; policy was never relaxed by failures.
    let length = must_ok(network.exchange(
        PRINCIPAL,
        handle,
        ExchangeRequest {
            clock: clock(1_205, 105, 1),
            client_nonce: CLIENT_NONCE,
            payload: b"ping",
        },
        &mut server,
        &mut response,
    ));
    assert_eq!(length, 4);
    assert_eq!(&response[..length], b"ping");
    assert_eq!(network.completed_exchanges(), 1);

    // Grant expiry accounts for uncertainty and never extends past expiry.
    let short_grant = grant(8, PRINCIPAL, declared, 443, 1_800);
    let mut expiring = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[short_grant],
        5,
    ));
    assert_eq!(
        must_err(expiring.provision_socket(PRINCIPAL, 8, destination, clock(1_799, 100, 2),)),
        NetworkError::GrantExpired
    );
    assert_eq!(
        must_err(expiring.provision_socket(PRINCIPAL, 8, destination, clock(1_800, 101, 0),)),
        NetworkError::GrantExpired
    );
    assert_eq!(expiring.active_socket_count(), 0);

    // Exact boundary with zero uncertainty is valid (expiry is exclusive).
    let mut boundary = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[short_grant],
        5,
    ));
    let boundary_handle =
        must_ok(boundary.provision_socket(PRINCIPAL, 8, destination, clock(1_799, 100, 0)));
    assert_eq!(boundary_handle.generation, 1);
    assert_eq!(boundary.active_socket_count(), 1);
}

fn missing_grant_denial() {
    let declared = default_host();
    let destination = endpoint(declared, 443);
    let mut network = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[default_grant()],
        5,
    ));

    // Unknown grant id is denied without allocating a socket.
    assert_eq!(
        must_err(network.provision_socket(PRINCIPAL, 999, destination, clock(1_200, 100, 0),)),
        NetworkError::MissingGrant
    );
    // Wrong principal lacks the scoped grant.
    assert_eq!(
        must_err(network.provision_socket(99, GRANT_ID, destination, clock(1_200, 101, 0),)),
        NetworkError::GrantPrincipalMismatch
    );
    // A service with no grants denies every destination.
    let mut empty = must_ok(NetworkService::new(
        resolver(),
        TrustAnchor::new(ISSUER_KEY),
        &[],
        5,
    ));
    assert_eq!(
        must_err(empty.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 100, 0),)),
        NetworkError::MissingGrant
    );
    assert_eq!(empty.active_socket_count(), 0);
    assert_eq!(empty.denied_operations(), 1);

    // Another principal cannot exercise a provisioned handle.
    let handle =
        must_ok(network.provision_socket(PRINCIPAL, GRANT_ID, destination, clock(1_200, 102, 0)));
    let mut server = default_server();
    let mut response = [0u8; 64];
    assert_eq!(
        must_err(network.exchange(
            99,
            handle,
            ExchangeRequest {
                clock: clock(1_200, 103, 0),
                client_nonce: CLIENT_NONCE,
                payload: b"ping",
            },
            &mut server,
            &mut response,
        )),
        NetworkError::InvalidSocket
    );
    assert_eq!(network.active_socket_count(), 1);
    assert_eq!(server.completed_exchanges(), 0);
    assert_eq!(network.denied_operations(), 3);
}

#[test]
fn net_drill() {
    authorized_exchange();
    undeclared_destination_denial();
    bad_certificate_denial();
    time_validation_denial();
    missing_grant_denial();
    println!(
        "NET_DRILL status=pass authorized_exchange=pass undeclared_destination_denial=pass \
         bad_certificate_denial=pass time_uncertainty_denial=pass monotonic_regression_denial=pass \
         missing_grant_denial=pass"
    );
}
