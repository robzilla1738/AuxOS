# ADR-0063: Simulated Wi-Fi/Bluetooth Radio Protocol, Protected Credentials, Power Controls, and Physical Blocker

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `RADIO` (Release 3)
- **Owners**: Drivers & Device Qualification

## Problem

`RADIO` requires native Wi-Fi and Bluetooth bring-up with per-user pairing, protected
per-user credentials, explicit discovery consent and radio power controls, bounded rejoin
and session resume after link loss, unpair rejection, and cross-account separation on named
physical hardware. No physical radio controller, firmware, DMA/IOMMU path, 802.11 or HCI
stack, RF discovery hardware, or production credential vault is attached or qualified in
this environment. The workspace still needs a deterministic, strongly typed software
protocol model that makes the state-machine invariants testable while making physical
qualification impossible to misrepresent.

## Decision

1. **Simulation-only radio crate (`drivers/radio`, `auxos-radio-service`)**:
   - Add a root-workspace `#![forbid(unsafe_code)]` `no_std` crate with zero external
     dependencies, no production `unwrap`/`expect`/`panic`, fixed-capacity tables, and
     explicit simulation constants (`QUALIFICATION_STATUS = "simulated_fixture"`,
     `SIMULATION_LABEL = "software_simulation_only"`,
     `PHYSICAL_QUALIFICATION_STATUS = "blocked"`,
     `PHYSICAL_BLOCKER_REASON = "no_physical_radio_hardware"`).
   - Model Wi-Fi (`WIFI_NETWORKS`) and Bluetooth (`BLUETOOTH_DEVICES`) with a deterministic
     fixture catalog and fixture link-loss events (`simulate_wifi_link_loss`,
     `simulate_bluetooth_link_loss`) over a monotonic tick clock.
2. **Per-user discovery consent and scoped actions**:
   - `set_power` explicitly turns each radio on/off; power-off clears active/reconnecting/
     exhausted links, pending reconnects, and discovery consents for that radio while
     preserving sealed credentials. It is idempotent and isolated per radio.
   - `set_discovery`/`discover` require nonzero principals and powered-on radios, issue
     monotonic per-radio consent tickets, invalidate them on disable/power-off, reject stale
     tickets, and are bounded to eight consents. Wi-Fi authorization and Bluetooth pairing
     require a fresh ticket for the exact principal and catalog target.
3. **Principal-scoped sealed credential vault**:
   - Passphrases and generated Bluetooth pairing secrets are stored only as sealed
     ciphertext with an integrity tag bound to `(principal, scope, target, generation)` and
     keyed with principal-derived deterministic fixture keys. No plaintext appears in
     status, receipts, or `Debug` output; plaintext stack buffers and overwritten/removed
     records are zeroized. Tampered records fail closed with `CredentialIntegrity`.
   - Fixture sealing is explicitly not production cryptography and must be replaced by the
     protected `KEYS` service/hardware-backed store before real deployment.
4. **Bounded link loss, rejoin, and session resume**:
   - Wi-Fi link loss enters `Reconnecting` with four-tick backoff and at most three automatic
     attempts. `advance_ticks` processes due attempts chronologically, counts failed attempts,
     reaches `RetryExhausted` on exhaustion, and restores the same session with a resumed
     digest on successful automatic or owner-manual rejoin. Clock, ticket, session,
     connection, and credential-generation overflow checks fail without partial mutation.
   - Bluetooth link loss drops to `Disconnected` while preserving the stored pairing for
     explicit rejoin.
5. **Unpair/forget and account isolation**:
   - `forget_wifi` and `unpair_bluetooth` remove only the caller's sealed record, clear only
     the caller's matching link state, remain available while the radio is off, and cause
     subsequent connect/rejoin to fail with `NetworkNotAuthorized`/`NotPaired`.
   - Credentials, discovery tickets, links, and owner-only disconnect are keyed by principal;
     another principal cannot use, overwrite, forget, unpair, or disconnect the owner's link.
6. **Explicit physical blockers (blocked, not claimed)**:
   - No physical Wi-Fi/Bluetooth controller, firmware loading, PCIe/SDIO/USB/UART/HCI or
     802.11 link management, WPA2/SMP handshake, real RF discovery/transmit controls, DMA/IOMMU
     ownership, interrupts, reset, or radio power-rail sequencing.
   - No production credential vault/secure element/hardware key custody; fixture sealing and
     raw `PrincipalId` inputs are not a qualified security boundary.
   - No real hardware evidence for link-loss rejoin/resume, unpair rejection, radio-off state,
     or account separation. Passing the simulated drill never qualifies `RADIO`.

## Rejected Alternatives

- **Claiming hardware support behind a simulated fixture**: Rejected; there is no positive
  physical qualification variant, no controller backend, and every report carries
  `physical_radios=blocked` and `qualification=simulated_fixture`.
- **Unbounded rejoin retries or manual-only recovery**: Rejected; backoff/attempt bounds,
  chronological attempt processing, exhaustion, and owner-manual resume are explicit and tested.
- **Plaintext credential storage or global credential namespaces**: Rejected; records are
  principal-bound, sealed, integrity-checked, redacted from `Debug`, and zeroized on lifecycle
  transitions.
- **Sharing one credential vault across accounts**: Rejected; account separation is enforced on
  authorization, pairing, connect, disconnect, forget, unpair, rejoin, and link ownership.
- **Using the simulation to record Release 3 `RADIO` passed**: Rejected; physical radio
  qualification and independent verification remain required.

## Invariant

- Simulation labels and `physical_radios=blocked` appear on the crate, fixture behavior, and
  deterministic `RADIO_DRILL` marker; no physical qualification claim is representable.
- Every link, discovery consent, credential operation, and unpair/forget is principal-scoped;
  foreign credentials and links cannot be read, used, modified, or cleared, and only the owner
  may disconnect an active link.
- Radio power-off never revives a link or retry and never leaves discovery consents valid, while
  stored sealed credentials survive power cycling; one radio's power state never affects the
  other radio.
- Rejoin attempts process in chronological order within the retry bound; exhaustion stops all
  further retries; successful rejoin restores the same session; clock and counter arithmetic
  overflow fails closed without partial mutation.
- Discovery tickets, credential tables, secret buffers, and link tables are fixed-capacity and
  overflow-checked; failed operations leave state unchanged.

## Verification Method

- `cargo +stable fmt -p auxos-radio-service -- --check`,
  `cargo +stable clippy -p auxos-radio-service --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-radio-service --offline --locked -- --nocapture` exercise
  the 11 unit/contract tests (discovery consent/tickets, passphrase validation, sealed
  credential rotation/removal/tamper checks, rejoin/resume and bounded retry/exhaustion,
  overflow rejection, Wi-Fi/Bluetooth unpair/rejoin rejection, radio-off cleanup, cross-account
  isolation, labeled drill marker) and print:
  `RADIO_DRILL status=pass_simulated qualification=simulated_fixture mode=software_simulation_only physical_radios=blocked task=RADIO blocker=no_physical_radio_hardware wifi_rejoin=1 bounded_retry=1 wifi_unpair_rejoin=1 bt_unpair_rejoin=1 radio_off_clears_links=1 account_separation=1 protected_credentials=1 discovery_consent=1`.
- `./build/verify.py verify-radio --out-dir target/verify-out/RADIO` runs the pin-gated RADIO
  simulated protocol verification suite and records `software_only=true`,
  `physical_status=blocked`, `hardware_status=blocked`, and `qualification=simulation_only`.
- Physical radio qualification remains blocked and unverified; independent verification on
  named physical Wi-Fi/Bluetooth hardware is required before any physical pass.

## Migration Trigger

When named physical Wi-Fi/Bluetooth hardware and a supervised native driver path exist:
implement PCIe/SDIO/USB/UART/HCI enumeration, firmware loading, MMIO/DMA/IOMMU programming
through `DMA`, interrupt/reset handling, and real power-rail control as a hardware backend
behind the existing service protocol; replace the static catalog and `simulate_*` link
events with actual scans/link-state events and timers; replace fixture credential sealing
with the protected `KEYS`/secure-element store; wire authenticated account/session authority
and user consent UI to discovery tickets; validate bounded rejoin/session resume, unpair
rejection, radio-off state, and account separation on real authorized networks and
peripherals; publish reproducible hardware evidence; and only then let independent
verification qualify `RADIO`. Retain the simulated fixture behind `#[cfg(test)]` or exclude
it from production build graphs once the real backend exercises the same protocol tests.
