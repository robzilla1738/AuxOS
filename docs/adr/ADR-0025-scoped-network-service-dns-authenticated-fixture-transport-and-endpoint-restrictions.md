# ADR-0025: Scoped Network Service, Offline DNS Fixture, Authenticated Transport, and Endpoint Restrictions

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `NET` (Release 1)
- **Owners**: Networking & Runtime Services

## Problem

NET requires bounded network authority: sockets may be provisioned only under explicit
granted scope, DNS resolution and clocks must be deterministic and validated, endpoint
restrictions must be exact and checked before any dispatch, and transport peers must be
authenticated and encrypted while denying invalid certificates, expired grants, missing
grants, and clock anomalies. The workspace has no physical NIC, kernel socket layer, or
hardware clock, so the policy and protocol core must be verifiable offline against an
explicitly labeled software fixture.

## Decision

1. **Scoped socket grants and lifecycle (`services/network`)**:
   - `HostName`/`Endpoint` parse canonical lowercase hostnames and exact `host:port`
     destinations with non-zero ports. `SocketGrant` binds grant id, principal, exact
     hostname, exact port, exclusive expiry, and fixture transport key; `Debug` redacts key
     material.
   - `NetworkService::new` validates uniqueness, non-zero port/expiry, and non-zero keys.
     `provision_socket` validates time, grant lookup, principal, exact endpoint match,
     expiry under clock uncertainty, and DNS before allocating a generation-tagged handle in
     the bounded `MAX_SOCKETS = 8` table.
   - `exchange` revalidates time, scope/expiry, and server binding before an authenticated
     handshake and AEAD request/response exchange; post-resolution failures invalidate the
     socket. `close_socket` releases only handles owned by the caller. Denied operations
     never allocate sockets, mutate grants/resolver/trust state, or mark exchanges complete.
2. **Clock validation and offline DNS**:
   - `ClockValidator` accepts caller-supplied Unix seconds, monotonic ticks, and
     uncertainty; rejects excessive uncertainty (`ClockUncertain`), monotonic regression,
     and wall-clock regression without mutating validator state. `ValidatedTime` exposes
     earliest/latest Unix bounds so certificates and grants are accepted only when the
     entire uncertainty interval fits inside their validity window.
   - `DnsResolver` is a fixed-capacity (`MAX_DNS_RECORDS = 16`) deterministic offline table
     with canonical-name validation, duplicate rejection, and explicit `DnsNotFound`.
3. **Authenticated fixture transport and certificates**:
   - `Certificate`/`TrustAnchor` bind server name, validity interval, and issuer
     HMAC-SHA256 authenticated in constant time using the reviewed primitives from
     `services/identity/src/crypto.rs`; hostname equality and uncertainty-narrowed validity
     are checked.
   - `fixture::FixtureServer` implements a deterministic pre-shared-key handshake and
     direction-separated HKDF/AEAD exchange with AAD and transcript binding to endpoint,
     nonces, and certificate MAC; key material is redacted from debug output.
4. **Honest software-fixture scope**:
   - Certificates are issuer-MAC fixtures, not X.509/asymmetric chains. Transport is an
     in-memory authenticated AEAD fixture, not TLS/Noise or a real packet path. DNS is a
     local table, not wire DNS. Clock samples are caller-supplied.
   - **Physical blockers**: no NIC driver, DMA/IOMMU mapping, interrupt routing, or
     supervised driver; no kernel socket/endpoint syscalls or supervisor restart wiring; no
     hardware RTC/monotonic timer source; no real DNS/TLS/revocation/wall-clock sync. The
     NET drill is software-fixture evidence only and must not record physical/live-network
     qualification.

## Rejected Alternatives

- **Wildcard hosts or port ranges**: Rejected; endpoint restrictions are exact-match for
  hostname and non-zero port, resolved before any dispatch.
- **Grant lookup or socket allocation after dispatch**: Rejected; missing/wrong
  principal/host/port and clock failures fail before allocation, provider contact, or state
  mutation.
- **Widening validity windows using clock uncertainty**: Rejected; uncertainty only narrows
  acceptance, and regressions or excessive uncertainty fail closed.
- **Unauthenticated/plaintext transport or global nonces**: Rejected; hello/finish MACs and
  AEAD AAD bind endpoint, direction, nonces, and certificate MAC; keys are direction-separated.
- **Treating the fixture drill as physical networking**: Rejected; the crate and reports
  explicitly confine claims to software-fixture behavior until hardware/networking
  qualification exists.

## Invariant

- Every exchange requires an active, unexpired grant matching the exact principal and
  `host:port`; unresolved/invalid hosts, mismatches, and certificate failures deny without
  successful exchange or side effects, and post-resolution failures invalidate the socket.
- Clock uncertainty narrows certificate/grant validity; monotonic and wall clocks cannot
  move backward, and rejected clock samples leave history unchanged.
- Certificates and transport messages authenticate endpoint, nonces, and certificate MAC
  under reviewed HMAC/HKDF/AEAD primitives; keys never appear in `Debug` output.

## Verification Method

- `cargo +stable fmt -p auxos-network-service --check`,
  `cargo +stable clippy -p auxos-network-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-network-service --offline --locked -- --nocapture`
  exercise the contract suite printing marker:
  `NET_DRILL status=pass qualification=software_fixture physical_network=blocked authorized_exchange=pass undeclared_destination_denial=pass bad_certificate_denial=pass time_uncertainty_denial=pass monotonic_regression_denial=pass missing_grant_denial=pass`.
- `./build/verify.py verify-net --out-dir target/verify-out/NET` runs the pin-gated NET
  verification suite (integration wiring in the root verifier).
- Hardware/live-network qualification remains explicitly unverified and blocked; no
  physical pass is claimed from this suite.

## Migration Trigger

When a supervised native network/IO path and hardware clock land: replace the static DNS
table with a resolver client over real sockets while preserving canonical-name/DNS
semantics; replace HMAC certificates and pre-shared-key fixture transport with reviewed
TLS 1.3 or Noise using asymmetric verification; remove fixture servers, PSKs, and seeded
nonces from production; bind `NetworkService` to supervised kernel endpoints and a
validated hardware clock. Repeat and record physical/live-network qualification separately
while keeping the policy core and host drill as regression tests.
