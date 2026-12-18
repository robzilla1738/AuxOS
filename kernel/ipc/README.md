# AuxOS Kernel IPC (`kernel/ipc`)

Fixed-capacity, `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` kernel
implementation of AuxOS bounded endpoints, notifications, interrupt delivery, atomic
handle moves, cancellation, backpressure, and the `SPEC` authority transition contract.

## Layout

| Path | Role |
| --- | --- |
| `src/types.rs` | Wire-compatible IDs, handles, rights, bounds, operations, outcomes, and errors. |
| `src/state.rs` | Fixed-capacity tables (`KernelAuthority`), slots/generations, grants, endpoint queues, notification waiters, revocation receipts, interrupt routes. |
| `src/transition.rs` | Exact `SPEC`-equivalent state transitions. |
| `src/extensions.rs` | Notification signaling/waiting/cancel, interrupt bind/mask/unmask/deliver/unbind/status, and error codes. |
| `tests/model_agreement.rs` | Differential replay against `spec/authority` over 10,000 published seeded histories (640,000 transitions, FNV-1a64 digest `469e542c9397061a`). |
| `tests/ipc_contract.rs` | Positive/negative/recovery contract tests for full channels, receiver death, cancellation, revoked in-flight transfers, notifications, and interrupt routes. |

## Published Bounds

Compile-time capacities: 8 tasks, 8 slots per task, 8 objects, 32 grants, 8 endpoint
queue entries, 32 revocation receipts, 4 waiters per notification, 16 interrupt routes.
`KernelAuthority::new(bounds, root_budget)` validates `bounds` and returns
`ModelError::InvalidBounds` when a configured limit exceeds a table capacity or is zero.
The differential corpus runs under the published `SPEC` seeded bounds (5 tasks, 6 slots,
6 objects, 28 grants, depth 4, queue 4, generation 4).

## Behavior and Failure Modes

- `Send` checks endpoint rights/kind, receiver liveness, bounded queue capacity, payload
  transfer rights/depth/grant capacity, and receiver slot availability in that order.
  Failure leaves state and epoch unchanged. A full queue returns `EndpointQueueFull`.
- `Move` marks sender slot `PendingMove` and receiver slot `Reserved` only on commit.
  `Receive` transfers the grant and bumps/retires the sender generation; `CancelSend`,
  receiver `KillTask`, revoked delivery (`TransferRejectedRevoked`), and `ReclaimRevoked`
  restore sender ownership and release reserved receiver slots.
- `Receive` requires endpoint ownership and `READ`; `Send` requires `WRITE` on endpoint
  and `TRANSFER` on payload; revoked payload/send-endpoint branches reject delivery.
- Notifications enforce `SIGNAL` for signalling and `READ` for waiting; pending counts
  are bounded by `u32::MAX`, waiter lists by `MAX_WAITERS`, and overflow returns
  `NotificationOverflow` / `WaitersFull`.
- Interrupt routing requires a live Notification handle with `MANAGE`. Deliveries on
  masked routes return `IrqMasked` and increment `masked_count`; unbound lines return
  `IrqUnrouted`; revoked routes are quarantined (`IrqRevoked`); killing the binding task
  or notification owner unbinds the route.
- The production kernel boots `auxos-kernel-ipc` and runs `ipc::selftest`, emitting:
  `AUXOS_IPC_SELFTEST status=pass queue_full=rejected cancel_ownership=preserved receiver_death=rollback notification_wake=1 interrupt_route=1`.

## Verification Commands

```sh
# Unified pin-gated IPC verification (fmt, clippy, tests, QEMU kernel selftest)
./build/verify.py verify-ipc --out-dir target/verify-out/IPC

# Focused package checks
cargo +stable clippy -p auxos-kernel-ipc --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-kernel-ipc --offline --locked

# Direct QEMU IPC selftest harness
python3 -B -O boot/qemu/run_ipc_test.py --target-dir /tmp/auxos-ipc-target
```

## Temporary Scaffolding / Removal Plan

The embedded kernel self-test (`boot/kernel/src/ipc.rs`) is production code with no
test-only feature gate; it exercises the real kernel dependency during every boot and
remains deterministic for `BOOT`/`VM` verification. When `CAPS`/`SURFACE` expose real
handle/IPC syscalls to Ring-3 processes, the synthetic selftest scenario can be retired
in favor of user-space service tests while keeping the crate contract tests and the
10,000-history model differential test. The dev-dependency on `auxos-authority-spec`
exists only for differential verification and is excluded from kernel builds.
