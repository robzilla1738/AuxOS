# AuxOS Release 1 — Network Service (`services/network`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` software network service
implementing task **NET** (Release 1): scoped socket provisioning, deterministic offline
DNS resolution, certificate-authenticated and AEAD-protected fixture transport, clock
validation, and endpoint restrictions.

## API

- **`HostName` / `Endpoint`**: canonical lowercase hostname parser (lowercase ASCII
  letters, digits, hyphen, dot; bounded length) and exact `host:port` destination with
  non-zero port validation.
- **`ClockSample`, `ClockValidator`, `ValidatedTime`**: caller supplies Unix seconds,
  monotonic ticks, and uncertainty seconds. `ClockValidator::validate` rejects excessive
  uncertainty (`ClockUncertain`), monotonic tick regression (`MonotonicRegression`), and
  wall-clock regression (`ClockRegression`). Rejections leave validator state unchanged.
  `ValidatedTime` exposes `earliest_unix()`/`latest_unix()` so certificates and grants are
  only accepted when the entire uncertainty interval fits inside their validity window.
- **`DnsResolver` / `DnsRecord`**: fixed-capacity (`MAX_DNS_RECORDS = 16`) offline DNS
  table; duplicate names are rejected at construction and missing names return
  `DnsNotFound`.
- **`SocketGrant`**: scoped authority binding grant id, principal, exact hostname, exact
  port, exclusive expiry, and fixture transport key. Debug output redacts the key.
  `NetworkService::new` validates uniqueness, non-zero port/expiry, and non-zero key.
- **`NetworkService`**:
  - `provision_socket(principal, grant_id, endpoint, clock)` validates time, resolves
    the grant, checks principal, exact endpoint match, expiry under uncertainty, and
    DNS, then allocates a generation-tagged `SocketHandle` (`MAX_SOCKETS = 8`).
  - `exchange(principal, handle, ExchangeRequest, server, response_out)` revalidates
    time, grant scope/expiry, and server endpoint binding, performs the authenticated
    handshake and AEAD request/response exchange, and returns the response length.
    Post-resolution failures invalidate the socket.
  - `close_socket(principal, handle)` releases a socket owned by the caller. Stale or
    foreign handles return `InvalidSocket` without closing another principal's socket.
  - Observability: `active_socket_count()`, `sockets_provisioned()`,
    `completed_exchanges()`, `denied_operations()` (which counts every denied
    provisioning, exchange, or close attempt, including stale/foreign closes).
- **`Certificate` / `TrustAnchor`**: fixture certificate bound to server name and
  validity interval, authenticated by issuer HMAC-SHA256. `TrustAnchor::verify` checks
  issuer MAC in constant time, hostname equality, and validity interval narrowed by
  clock uncertainty.
- **`fixture::FixtureServer`**: deterministic offline peer bound to one endpoint,
  certificate, transport key, and nonce seed. It verifies client hello/finish MACs and
  AEAD request tags, echoes the request inside an AEAD response, and counts completed
  and rejected handshakes. Debug output redacts key material.
- **Crypto source**: uses reviewed `HMAC-SHA256`, `HKDF-SHA256`, and Encrypt-then-MAC
  ChaCha20+HMAC AEAD from `services/identity/src/crypto.rs`; no external crates.

## Invariants

1. **Every exchange requires an active, unexpired grant for the exact principal and
   declared `host:port`.** Missing grant id, wrong principal, wrong host, or wrong port
   on provisioning returns `MissingGrant`, `GrantPrincipalMismatch`, or
   `UndeclaredDestination`; exchanging on a foreign or stale handle returns
   `InvalidSocket`. All of these deny with no socket allocation or server contact.
2. **Endpoint restrictions are exact-match and resolved before dispatch.** The requested
   endpoint must equal the grant endpoint, the host must resolve through the configured
   DNS fixture, and the server must be bound to the same endpoint. No wildcard hosts or
   ports are accepted.
3. **Clock uncertainty only narrows acceptance.** Samples exceeding the configured
   maximum uncertainty are rejected. Certificate validity and grant expiry require the
   whole `[unix - uncertainty, unix + uncertainty]` interval to fit inside the allowed
   window; uncertainty can never extend a certificate or grant.
4. **Monotonic and wall clocks cannot move backward.** Monotonic tick regression and
   Unix-second regression are rejected before dispatch and leave clock state unchanged.
5. **Certificate failures deny and invalidate the socket.** Invalid issuer MAC, name
   mismatch, not-yet-valid, and expired certificates fail closed; failed exchanges after
   socket resolution close the socket and never mark an exchange complete.
6. **Transport messages are authenticated and encrypted.** Client/server hello and
   finish MACs bind endpoint, nonces, and certificate MAC. HKDF derives separate request
   and response keys and AEAD nonces; AEAD AAD binds direction, endpoint, nonces, and
   certificate MAC. Transcript construction is length-prefixed and bounded.
7. **Failures cannot silently relax policy.** Rejected clock samples and denied
   operations leave clock history unchanged. Denied operations never mutate grants,
   resolver records, or trust anchors, never allocate unauthorized sockets, and never
   mark an exchange complete. Post-resolution exchange failures invalidate the socket
   and keep the server from treating the exchange as complete.

## Software Fixture Scope

This task implements deterministic offline software behavior only:

- DNS is a local record table, not wire-format DNS or recursive resolution.
- Certificates are HMAC-SHA256 issuer-MAC fixtures, not X.509 chains or asymmetric
  signatures.
- Authenticated transport is a deterministic in-memory handshake and AEAD exchange
  using a pre-shared fixture key and caller-supplied client nonce, not TLS/Noise or a
  real packet transport.
- `FixtureServer` models the remote endpoint and echoes fixture payloads; session nonces
  are derived deterministically from a nonce seed and monotonic session counter.
- Tests supply fixed keys, addresses (documentation range `192.0.2.0/24`), clocks, and
  payloads, so the drill is reproducible byte for byte.

## Explicit Physical / IO Blockers

Physical networking is not exercised and remains blocked on separate roadmap work:

- No NIC driver, DMA/IOMMU mapping, interrupt routing, or supervised driver from `IO`
  exists in this crate; packet TX/RX, link negotiation, and physical loopback are not
  tested.
- No kernel socket/endpoint syscalls, process isolation, or supervisor restart wiring
  is present; `NetworkService` runs in-process with fixed-capacity tables.
- No hardware RTC or kernel monotonic timer source is integrated; clock samples are
  caller-supplied.
- No real DNS server, TLS implementation, certificate chain verification, revocation,
  or wall-clock network time synchronization is implemented.
- Therefore the NET acceptance drill is software-fixture evidence only; hardware and
  live-network qualification must be recorded separately with physical blockers noted.

## Verification

```sh
cargo +stable fmt --all -- --check
cargo +stable clippy --offline --all-targets -p auxos-network-service -- -D warnings
cargo +stable test -p auxos-network-service --offline -- --nocapture
```

The drill test prints:

```
NET_DRILL status=pass qualification=software_fixture physical_network=blocked \
authorized_exchange=pass undeclared_destination_denial=pass bad_certificate_denial=pass \
time_uncertainty_denial=pass monotonic_regression_denial=pass missing_grant_denial=pass
```

## Removal / Migration Plan

When native networking and real clocks land:

1. Keep the grant policy, exact endpoint restriction, clock validator, and bounded
   socket table as the policy core.
2. Replace `DnsResolver`'s static table with the resolver client over real sockets while
   preserving unique, canonical hostname checks and `DnsNotFound` semantics.
3. Replace the HMAC certificate fixture and pre-shared-key handshake with reviewed TLS
   1.3 (or Noise) over real stream sockets using asymmetric certificate verification;
   keep transcript binding, direction-separated HKDF keys, AEAD AAD binding, and
   uncertainty-narrowed certificate validation.
4. Remove `fixture::FixtureServer`, fixture PSKs, and deterministic nonce seeding from
   production builds; keep the drill as a host regression test against the software
   transport seam until the physical `IO` driver path passes its hardware qualification.
5. Wire `NetworkService` to supervised kernel endpoints and a hardware-backed validated
   clock, retaining explicit physical blockers until real-device evidence exists.
