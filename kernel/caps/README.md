# AuxOS Kernel Capabilities (`kernel/caps`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` capability facade over the
fixed-capacity `auxos-kernel-ipc` authority core for AuxOS task `CAPS` (Release 0).

## Public Contract

`CapabilitySpace::new(bounds, root_budget)` validates fixed table bounds and constructs
the root task. Operations preserve exact `SPEC` rules and return `ModelError` without
partial mutation:

- `derive(task, source, new_rights)` — enforces `DERIVE`, `new_rights ⊆ source`,
  `max_delegation_depth`, and grant capacity.
- `copy` / `move_handle` — require `TRANSFER`; `move` bumps/retires the source slot
  generation and installs the same grant at a fresh slot.
- `close_handle` — bumps the slot generation or permanently retires at `max_generation`.
- `revoke(task, handle)` — requires `REVOKE`, revokes the entire grant branch at one epoch
  and creates a pending revocation receipt while leaving sibling branches usable.
- `reclaim_revoked()` — deferred reclamation: purges revoked in-flight transfers,
  restores sender `PendingMove` ownership before freeing revoked slots, completes receipts
  at a later epoch, and reports `completed_receipts`, `reclaimed_slots`, and
  `purged_messages`.
- `admit(task, handle, required, cost)` — rejects empty rights, stale/retired/revoked
  handles, missing rights, and ancestor budget overruns.

Observations: `retired_slot_count()`, `handle_grant_revoked(task, handle)`,
`revocation_progress(id)` (`RevocationProgress { id, root_grant, revoked_at,
reclaimed_at, reclaimed_slots, purged_messages }`), and `pending_revocations()`.

## Verification Evidence

- `tests/caps_contract.rs`: 4 tests covering derivation/attenuation/depth, generation
  reuse/retirement, branch revocation/sibling independence/deferred reclamation/in-flight
  purge, and revoked in-flight receive rejection.
- `tests/model_agreement.rs`: replays all 10,000 published seeded 64-step histories
  (640,000 transitions) through `CapabilitySpace`, asserting exact outcome/error/epoch
  agreement with `auxos-authority-spec`, zero accepted requests against revoked handles,
  the published FNV-1a64 digest `469e542c9397061a`, and every published coverage counter
  (121 generation retirements, 21,007 revocations, 13,773 reclaimed receipts, 205
  in-flight revocations rejected, 1,876 receiver-death rollbacks, 13,359 cancels, etc.).
- Production kernel self-test `boot/kernel/src/caps.rs` runs on every boot and emits:
  `AUXOS_CAPS_SELFTEST status=pass derive=attenuated escalation=rejected depth=bounded
  generation=stale slot=retired revoke=branch sibling=valid reclaim=deferred`.

## Commands

```sh
./build/verify.py verify-caps --out-dir target/verify-out/CAPS
cargo +stable clippy -p auxos-kernel-caps --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-kernel-caps --offline --locked
python3 -B -O boot/qemu/run_caps_test.py --target-dir /tmp/auxos-caps-target
```

## Temporary Scaffolding / Removal Plan

The boot-time self-test is production code (no test-only feature gate) and exercises the
real kernel dependency deterministically. Once `SERV`/`SURFACE` expose Ring-3 capability
syscalls, retire the synthetic boot scenario in favor of user-space service tests while
keeping the contract tests, model differential tests, and QEMU harness. The
`auxos-authority-spec` dev-dependency is test-only and never enters kernel builds.
