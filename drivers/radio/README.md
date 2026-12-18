# AuxOS Release 3 — Simulated Wi-Fi/Bluetooth Radio Service (`drivers/radio`)

`auxos-radio-service` is the deterministic software protocol model for roadmap task
**RADIO** ("Bring up native Wi-Fi and Bluetooth with per-user pairing, protected
credentials, explicit discovery and power controls"):

> Rejoin an authorized test network after link loss and resume. Verify unpairing,
> radio-off state and account separation on real hardware.

## Qualification status — simulation only, physical radios BLOCKED

**This crate is a deterministic software simulation for development and protocol
testing. It is not a native Wi-Fi or Bluetooth driver stack and does not qualify the
`RADIO` roadmap task on real hardware.**

- `SimulatedRadioService::new(seed)` owns explicitly labeled software fixtures
  (`WifiRadio`, `BluetoothRadio`, `CredentialVault`) and the fixed `WIFI_NETWORKS` /
  `BLUETOOTH_DEVICES` catalog. No PCIe, SDIO, USB, UART, HCI, MMIO, DMA/IOMMU,
  firmware, interrupt, 802.11 or Bluetooth controller access is performed.
- Fixture-only link events are named `simulate_wifi_link_loss` and
  `simulate_bluetooth_link_loss`. The Wi-Fi outage window is a deterministic tick
  count, not measured RF behavior.
- The contract tests print only `RADIO_DRILL status=pass_simulated qualification=simulated_fixture
  mode=software_simulation_only physical_radios=blocked ...` and never `status=pass` or a
  physical qualification claim.
- Passing the simulated drill proves bounded state transitions, credential scoping and
  sealing behavior, deterministic rejoin/resume, unpair rejection, radio-off cleanup and
  account separation for the software model only. Planning/device evidence must keep the
  physical `RADIO` acceptance gate open until real hardware verification passes.

### Explicit physical hardware blockers (not satisfied here)

1. **No physical Wi-Fi controller**: no PCIe/SDIO/USB enumeration, device firmware loading,
   BAR/MMIO mapping, interrupt routing, DMA ownership or IOMMU domain. No 802.11 management or
   data frames, scan/join authentication and association, WPA2 4-way handshake, key
   installation, PMKSA/roaming, rate control, regulatory transmit control or measured RF link
   loss. Network metadata and passphrases are fixture inputs.
2. **No physical Bluetooth controller**: no HCI transport (USB/UART/PCIe), controller firmware,
   DMA mapping, link manager/L2CAP/GATT, inquiry/page scanning, SMP pairing, link keys,
   bonding persistence, encryption or real headset/keyboard/speaker I/O.
3. **No real firmware, DMA or IOMMU ownership path**: the `DMA` dependency is modeled only as
   bounded software handles. No device memory mapping, IOMMU domain, interrupt, reset or
   power-rail sequencing exists here.
4. **No real discovery, RF consent or regulatory control**: discovery scans return a fixed
   static catalog; no radio hardware is queried, powered or silenced. `set_discovery` does not
   affect any RF transmitter.
5. **No production credential vault or qualified cryptography**: credentials are sealed in a
   fixed in-memory fixture vault with a deterministic keyed stream/tag construction. It is
   not a qualified AEAD, secure element, hardware-backed key store or persistent OS keystore;
   there is no cross-process/session key protocol or real WPA2/SMP handshake.
6. **No real account/session policy integration, rejoin timing, or hardware evidence**: the
   service takes a `PrincipalId: u32` directly and uses deterministic ticks. Real per-user
   session authorization, UI consent, suspend/resume interaction, radio firmware behavior and
   driver-level fault/recovery are unverified.
7. **Physical qualification gate**: Release 3 `RADIO` requires real-hardware evidence for
   rejoin/resume after link loss, unpairing, radio-off state and account separation on named
   Wi-Fi and Bluetooth hardware with an authorized test network/peripherals and independent
   verification. That evidence does not exist in this environment; this crate must not be
   recorded as a passed physical `RADIO` task.

## Software API

All state is fixed-capacity, allocation-free and deterministic. No external crates, no
`unsafe`, no allocation, and no production `unwrap`/`expect`/`panic`. Every failed operation
leaves state unchanged.

| Item | Behavior |
| --- | --- |
| Constants | `TASK_ID = "RADIO"`, `QUALIFICATION_STATUS = "simulated_fixture"`, `SIMULATION_LABEL = "software_simulation_only"`, `PHYSICAL_QUALIFICATION_STATUS = "blocked"`, `PHYSICAL_BLOCKER_REASON = "no_physical_radio_hardware"`, `PHYSICAL_BLOCKERS` (six machine-readable blockers), `MAX_CREDENTIALS = 16`, `MAX_SECRET_BYTES = 64`, `MAX_DISCOVERY_CONSENTS = 8`, `MIN/MAX_WIFI_PASSPHRASE_BYTES = 8/63`, `WIFI_MAX_REJOIN_ATTEMPTS = 3`, `WIFI_REJOIN_BACKOFF_TICKS = 4`. |
| Catalog | `WIFI_NETWORKS` (`AuxLab-5G`, `AuxLab-Guest`, `AuxLab-IoT`, all `Wpa2Psk`), `BLUETOOTH_DEVICES` (`Aux Headset`, `Aux Keyboard`, `Aux Speaker`), typed `WifiNetworkId`/`BluetoothDeviceId` and public metadata structs. All entries are labeled fixture data. |
| `SimulatedRadioService::new(seed)` | Creates both radios `PowerState::Off`, clock `0`, empty discovery/credential tables and a deterministic fixture credential-sealing key derived from `seed`. |
| `set_power(radio, on) -> PowerReport` | Explicit power control. Power-off clears the radio's active/reconnecting/exhausted link, pending reconnect and every discovery consent for that radio, reporting `active_links_cleared` and `discovery_consents_cleared`. Stored credentials survive power cycling. Idempotent transitions report `changed = false`. |
| `set_discovery(principal, radio, enabled) -> Result<DiscoveryReport, RadioError>` | Requires nonzero principal and radio power `On`; allocates a monotonic per-radio discovery ticket on enable (`ConsentTableFull` at 8 consents) and invalidates it on disable or power-off. Idempotent enable returns the current ticket with `changed = false`. |
| `discover(principal, radio) -> Result<Discovery, RadioError>` | Returns the caller's current ticket plus the static catalog slice for that radio. Requires power `On` and that principal's active discovery consent (`DiscoveryConsentRequired` otherwise); immutable scan. |
| `authorize_wifi(principal, network, passphrase, ticket) -> Result<WifiAuthorization, RadioError>` | Validates catalog network, printable WPA2 passphrase length `8..=63`, radio power and the principal's fresh discovery ticket; seals the passphrase in the principal-scoped vault and returns only opaque `version`/`fingerprint`/`updated` metadata. |
| `forget_wifi(principal, network) -> Result<WifiForgetReport, RadioError>` | Removes only that principal's sealed Wi-Fi credential (works while radio is off), returns `NetworkNotAuthorized` if absent, and clears that principal's matching connected/reconnecting/exhausted link if present. Subsequent connect/rejoin fails `NetworkNotAuthorized`. |
| `connect_wifi(principal, network) -> Result<WifiConnection, RadioError>` | Requires radio `On` and the principal's own stored credential. Opens a monotonic `session` with an opaque credential-bound `auth_digest`; rejects foreign/credential-less use (`NetworkNotAuthorized`), same active link (`AlreadyConnected`) and other active/reconnecting links (`LinkBusy`). Reconnecting from `RetryExhausted` by the same owner resumes the same session. |
| `disconnect_wifi(principal)` | Owner-only release of connected, reconnecting or exhausted state; rejects other principals with `NotLinkOwner` and idle state with `NotConnected`. |
| `simulate_wifi_link_loss(outage_ticks) -> Result<(), RadioError>` | Simulation fixture event for a `Connected` Wi-Fi link: enters `Reconnecting` with `next_attempt = 1`, `max_attempts = 3`, and `next_attempt_tick = now + 4`; an unavailable fixture AP lasts until `now + outage_ticks`. Overflow returns `CounterExhausted` without mutation; non-connected links return `NotConnected`. |
| `pair_bluetooth(principal, device, ticket) -> Result<BluetoothPairing, RadioError>` | Requires catalog device, power `On` and the principal's fresh discovery ticket; generates a deterministic fixture pairing secret internally, seals it under `(principal, BluetoothPairing, device)` and returns only opaque version/fingerprint metadata. Duplicate pairing returns `AlreadyPaired`. |
| `unpair_bluetooth(principal, device) -> Result<BluetoothUnpairReport, RadioError>` | Removes only that principal's sealed pairing (works while radio is off), returns `NotPaired` if absent, and clears that principal's active link to that device if present. Does not disturb another principal's pairing or active link. Subsequent connect/rejoin fails `NotPaired`. |
| `connect_bluetooth(principal, device)` | Requires radio `On` and the principal's own stored pairing (`NotPaired` otherwise). Opens a monotonic `connection` with an opaque `auth_digest`; rejects another user's active link with `LinkBusy`/`NotLinkOwner`. |
| `disconnect_bluetooth(principal)` | Owner-only active-link release; `NotConnected` when idle, `NotLinkOwner` for another principal. |
| `simulate_bluetooth_link_loss()` | Simulation fixture event: drops a `Connected` Bluetooth link to `Disconnected` and increments `link_losses`; stored pairing remains usable for rejoin. |
| `advance_ticks(delta) -> Result<TickReport, RadioError>` | Deterministically advances the monotonic clock and processes every due Wi-Fi rejoin attempt in order up to the new tick. Failed attempts increment `failed_rejoin_attempts` and schedule the next backoff tick; the final failed attempt transitions to `RetryExhausted`; a successful attempt restores `Connected` with the same session and a resuming digest, transitions to `RetryExhausted` on missing/corrupt credential, and reports counters plus `last_rejoin_outcome`. Clock overflow returns `CounterExhausted` before any mutation. No retries occur while `RetryExhausted`. |
| `wifi_status()` / `bluetooth_status()` / `now_ticks()` / `power_state(radio)` | Observable status, link-state enums, counters and stored-credential counts without secret material. |
| `RadioError` | Stable lowercase failure names: `InvalidPrincipal`, `InvalidPassphrase`, `UnknownNetwork`, `UnknownDevice`, `RadioPoweredOff`, `DiscoveryConsentRequired`, `StaleDiscoveryTicket`, `ConsentTableFull`, `CredentialStoreFull`, `NetworkNotAuthorized`, `NotPaired`, `AlreadyPaired`, `CredentialIntegrity`, `LinkBusy`, `AlreadyConnected`, `NotConnected`, `NotLinkOwner`, `CounterExhausted`. |

## Invariants

1. **Simulation is explicit; no physical qualification is representable.** The service type,
   fixture link events, static catalog, constants and README label simulation, and
   `PHYSICAL_QUALIFICATION_STATUS` is only `"blocked"`. There is no hardware backend or
   positive physical qualification variant.
2. **Explicit power-off cleanup.** Turning a radio off clears its connected, reconnecting and
   retry-exhausted Wi-Fi state (or active Bluetooth link), cancels pending rejoin and clears
   all discovery consents for that radio, while preserving sealed credentials. Turning one
   radio off never affects the other radio. Power-off cannot revive a link or retry.
3. **Explicit per-user discovery consent and fresh tickets.** Discovery scanning, Wi-Fi
   authorization and Bluetooth pairing require radio power and a matching current ticket for
   the exact principal. Tickets are monotonically allocated (overflow checked), invalidated
   on disable/power-off, and stale tickets return `StaleDiscoveryTicket`; a principal without
   consent returns `DiscoveryConsentRequired`. Consent tables are bounded to 8 entries.
4. **Protected, principal-scoped credentials.** Passphrases and generated Bluetooth pairing
   secrets are stored only as sealed ciphertext plus an integrity tag bound to
   `(principal, scope, target, generation)` and keyed with principal-derived fixture keys.
   The vault never exposes plaintext; `Debug` redacts sealing key and bytes; receipts and
   status expose only opaque version/fingerprint/auth-digest values; plaintext stack buffers
   are zeroized and records are zeroized on overwrite, removal and drop. Tampered tags fail
   closed with `CredentialIntegrity`. Capacity is fixed (`MAX_CREDENTIALS = 16`, secret
   length `<= 64`).
5. **Account separation.** Every credential operation includes the caller's `PrincipalId`;
   keys and sealed records are principal-bound so another principal cannot use, decrypt,
   overwrite, forget or unpair them. Connect requires the caller's own credential even when
   another user's link is active; only the link owner may disconnect/clear it; forget/unpair
   clears only the caller's link state and leaves another user's active link untouched.
6. **Link loss, bounded rejoin and session resume.** Wi-Fi link loss enters `Reconnecting`
   with deterministic backoff `4` ticks and at most `3` automatic attempts. Attempts process
   in chronological order within `advance_ticks`; failures before the AP outage ends count
   against the bound, exhaustion stops all further retries, and successful automatic or
   owner-manual rejoin restores the same session id and resumed digest. Clock, ticket,
   session, connection and credential generation arithmetic checks overflow without partial
   mutation.
7. **Unpairing removes credentials and rejects rejoin.** `forget_wifi` and `unpair_bluetooth`
   delete the sealed record (and zeroize it), cancel that principal's reconnect/link state,
   and cause subsequent manual connect and automatic rejoin attempts to fail with
   `NetworkNotAuthorized` / `NotPaired`. Unpair/forget remain available while the radio is
   off. Re-pairing/re-authorizing requires a fresh explicit discovery-ticket flow.
8. **Bounded, panic-free core.** All tables and buffers are fixed capacity; no allocation, no
   external crates, no `unsafe`, no production `unwrap`/`expect`/`panic`, and all indexing
   proofs use `get`/`get_mut` or checked conversions. Workspace lints deny unsafe blocks,
   `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro` and all Clippy
   warnings.

## Simulation scope

This crate models only the protocol/state-machine layer:

- The catalog, signal strengths, Bluetooth addresses, passphrases and pairing secrets are
  deterministic software inputs. No RF scan, firmware, packet exchange or handshake occurs.
- "Rejoin" and "resume" are state transitions over a deterministic tick clock, not measured
  link timing or roaming. "Outage" is an integer tick window supplied by the fixture caller.
- Sealing is a deterministic fixture construction (mixing keystream plus keyed-tag check)
  sufficient to prove scoping, no-plaintext storage/debugging and tamper rejection. It is
  **not** a qualified cryptographic primitive and must not be shipped as production crypto.
- The tests cover positive and negative paths: discovery consent/tickets, passphrase
  validation, sealed credential rotation/removal/tamper detection, Wi-Fi rejoin/resume and
  bounded retry/exhaustion, deterministic overflow rejection, Wi-Fi and Bluetooth
  unpair/rejoin rejection, radio-off link/consent cleanup with credential persistence,
  cross-account credential/link isolation, and the labeled drill marker.

## Verification

Temporarily add `"drivers/radio"` to the root `Cargo.toml` `[workspace] members`, refresh
`Cargo.lock` offline, run the checks, then revert the root manifest/lock so only
`drivers/radio/` is committed:

```sh
cargo +stable fmt -p auxos-radio-service -- --check
cargo +stable clippy -p auxos-radio-service --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-radio-service --offline --locked -- --nocapture
```

Contract tests print:

```text
RADIO_DRILL status=pass_simulated qualification=simulated_fixture mode=software_simulation_only physical_radios=blocked task=RADIO blocker=no_physical_radio_hardware wifi_rejoin=1 bounded_retry=1 wifi_unpair_rejoin=1 bt_unpair_rejoin=1 radio_off_clears_links=1 account_separation=1 protected_credentials=1 discovery_consent=1
```

## Migration / removal plan

1. **Hardware driver backends:** replace the static Wi-Fi/Bluetooth fixtures and
   `simulate_*` link events with native driver backends for named hardware (PCIe/SDIO/USB
   enumeration, firmware loading, MMIO/DMA/IOMMU programming through the `DMA` service,
   interrupts, reset and radio rail control). Keep the simulation fixture only under
   `#[cfg(test)]` test support (or exclude it from production build graphs) once the real
   backend exercises the same protocol tests.
2. **Real OS credential store:** replace `CredentialVault`'s deterministic sealing with the
   protected OS key/credential service (`KEYS`), bound to session/principal handles, real
   AEAD and hardware-backed sealing where available. Preserve the no-plaintext-log and
   zeroization invariants; remove the fixture seed and sealing code.
3. **Real account/session policy and consent UI:** wire `PrincipalId` to authenticated
   session/account authority rather than a raw integer, and connect `set_discovery`/discovery
   tickets to explicit user-facing consent controls. Keep cross-account denial tests.
4. **Real link loss and bounded rejoin:** feed actual driver link-loss/reset events and
   hardware link-state timers into the retry policy; validate backoff and retry bounds against
   real roaming/rejoin behavior, and resume higher-level sessions only after real
   authentication succeeds. Remove the `outage_ticks` fixture parameter.
5. **Real unpair/radio-off semantics:** ensure unpairing removes keys from both host vault and
   controller bond storage, radio-off actually powers down the hardware and clears active
   links/mappings, and per-user credentials remain isolated across real multi-user switching
   and suspend/resume.
6. **Physical qualification and evidence:** run the acceptance scenario on named physical
   Wi-Fi/Bluetooth hardware with a real authorized test network and peripherals, measure
   link-loss rejoin and session resume, verify unpair rejection, radio-off state and account
   separation, and publish reproducible logs/evidence. Only independent verification on that
   hardware may mark Release 3 `RADIO` passed; until then `physical_radios=blocked` remains.
