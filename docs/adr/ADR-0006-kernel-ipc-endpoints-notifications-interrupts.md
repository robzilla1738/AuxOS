# ADR-0006: Bounded Kernel IPC, Notifications, and Interrupt Routing

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `IPC` (Release 0)
- **Owners**: Kernel & IPC Architecture

## Problem

AuxOS must pass typed handles between isolated processes through bounded endpoints,
support notification objects and interrupt-to-notification routes, preserve handle
ownership across full channels, receiver death, and cancelled transfers, and deliver
exactly the same accept/refuse decisions as the executable `SPEC` authority model.
The kernel also needs these tables in a `#![no_std]` zero-allocation form suitable for
the freestanding boot kernel without weakening model fidelity.

## Decision

1. **Fixed-capacity kernel state machine (`kernel/ipc`)**:
   - `auxos-kernel-ipc` is `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), no_std)]`
     with compile-time table capacities: 8 tasks, 8 slots/task, 8 objects, 32 grants,
     8 endpoint queue entries, 32 revocation receipts, 4 notification waiters per
     notification, and 16 interrupt routes. `KernelAuthority::new` rejects bounds that
     exceed these capacities with `InvalidBounds`.
   - All `SPEC` operation variants are implemented with the exact error precedence,
     epoch advancement, generation retirement, budget accounting, in-flight revocation
     rejection, task kill rollback, and deferred reclamation semantics of the reference
     model. Grants, slots, objects, endpoints, revocation receipts, and budgets use
     fixed arrays with ownership-safe compaction; no heap and no panics.
2. **Bounded endpoints and atomic handle moves**:
   - `Send` checks endpoint rights/kind, live receiver, queue capacity first, then payload
     transfer rights, copy depth/grant capacity, and receiver free-slot capacity before
     enqueueing. Receiver free slots are reserved `Reserved` and `Move` payload slots
     become `PendingMove` before the queue entry commits; failed sends leave state and
     epoch untouched.
   - `Receive` is endpoint-owner-only, rejects revoked payload/send-endpoint branches
     without consuming ownership (releasing reserved receiver slots and restoring
     `PendingMove` slots), and on `Copy` mints an attenuated child grant.
   - `CancelSend` restores the sender's pending slot and releases the receiver's
     reserved slot; wrong sender returns `NotMessageSender`; unknown message returns
     `MessageNotFound`. `KillTask` rolls back queued messages where the task is the
     receiver or a dying `Move` sender, preserving sender ownership; `ReclaimRevoked`
     purges revoked in-flight messages and frees/retires revoked slots in epoch order.
3. **Notifications and interrupt delivery (`extensions.rs`)**:
   - Notification objects keep a bounded pending count and an ordered waiter list of at
     most four distinct tasks; `signal_notification` wakes the oldest waiter or
     increments pending (overflow refused), `wait_notification` consumes pending or
     blocks (deduplicating same-task waiter), `cancel_wait` removes a waiter, and
     `WaitersFull` supplies explicit backpressure. Rights are enforced (`SIGNAL` to
     signal, `READ` to wait) and non-notification objects return `WrongObjectKind`.
   - Interrupt lines `0..16` bind only to live Notification objects through a handle
     holding `MANAGE`. `deliver_interrupt` acknowledges active/enabled routes with
     `InterruptDelivery`, counts masked deliveries and refuses with `IrqMasked`, refuses
     unbound/out-of-range lines, quarantines routes whose bound grant was revoked
     (`IrqRevoked`), and unbinds routes when the binding task or notification owner is
     killed. Route counters are observable via `interrupt_status`.
4. **Kernel integration and deterministic verification**:
   - The production freestanding kernel depends on `auxos-kernel-ipc` and runs an IPC
     self-test during bring-up, emitting a single deterministic
     `AUXOS_IPC_SELFTEST status=pass ...` record covering full-channel backpressure,
     cancel ownership preservation, receiver-death rollback, notification wakeup, and
     interrupt masking/unbinding.
   - The differential test replays all 10,000 published seeded 64-step histories
     (640,000 transitions) against `auxos-authority-spec`, comparing every
     `Result<Outcome, ModelError>` and epoch and recomputing the published FNV-1a64
     corpus digest `469e542c9397061a`; zero disagreements are required.

## Rejected Alternatives

- **Heap-backed `Vec`/`VecDeque` kernel state**: Rejected for the Release 0 freestanding
  kernel because it would require a kernel allocator and introduce allocation failure
  paths absent from the `SPEC` model; fixed arrays make bounds explicit and auditable.
- **Delegating IPC semantics to the host `spec/authority` crate at runtime**: Rejected
  because `auxos-authority-spec` uses `alloc` and is the independent reference oracle,
  not the kernel implementation. It is a dev-dependency used only for differential tests.
- **Dropping messages on full queue or dead receiver**: Rejected; silent loss violates
  ownership preservation. Full channels return `EndpointQueueFull`, receiver death rolls
  back pending moves and reservations, and cancelled sends restore sender state.
- **Unbounded notification waiters or auto-dropping overflow waiters**: Rejected;
  bounded waiter capacity returns `WaitersFull` and callers must retry/cancel explicitly.
- **Interrupt routes keyed only by IRQ number without capability lineage**: Rejected;
  binding requires a live Notification handle with `MANAGE`, and revocation/kill
  quarantine or unbind routes so stale authority cannot deliver interrupts.

## Invariant

- Failed model/IPC transitions leave the entire authority state, including epoch and
  queue order, unchanged.
- A `Move` payload slot is never simultaneously `Occupied` in the sender and installed
  in the receiver; it transitions `Occupied -> PendingMove -> (freed sender + Occupied
  receiver)` on receive, or back to `Occupied` on cancel, receiver death, or revoked
  delivery/purge.
- A queued message's receiver reserved slot and sender pending slot exist in exact
  bijection with queue entries (`QueuedTransfer`/Reserved/PendingMove).
- Notifications never accept more than `MAX_WAITERS` distinct waiters; interrupt routes
  never deliver after their bound grant is revoked or their owner/notification dies.
- Across all published traces, the kernel's outcome/error/epoch matches the `SPEC`
  model on every transition and reproduces the published corpus digest.

## Verification Method

- `./build/verify.py verify-ipc --out-dir target/verify-out/IPC`
  - Root `auxos-kernel-ipc` fmt/clippy `-D warnings`, `cargo test` with 5 IPC contract
    tests and 2 differential model-agreement tests (10,000 histories, 640,000
    transitions, digest equality).
  - Boot workspace fmt and nightly kernel clippy `-D warnings`.
  - `boot/qemu/run_ipc_test.py` builds production loader/kernel offline `--locked`,
    checks production isolation, boots QEMU, and requires the exact
    `AUXOS_IPC_SELFTEST status=pass queue_full=rejected cancel_ownership=preserved
    receiver_death=rollback notification_wake=1 interrupt_route=1` record.
- `./build/verify.py verify-r0` reruns IPC, VM, BOOT, and the other Release 0 suites.
- `kernel/ipc/README.md` documents bounds, operations, error behavior, and commands.

## Migration Trigger

Revisit this ADR when:
- `CAPS` promotes this crate's handle/grant tables into the process capability syscall
  ABI and adds per-process address-space attachment for memory-handle IPC.
- `SERV`/`SURFACE` move notifications and interrupt routing to user-space services with
  real kernel wait queues backed by scheduler Blocked/Runnable transitions.
- `SMP` replaces interrupts-disabled single-core mutation with per-object locks or
  ownership sharding and cross-core notification wakeups.
- `WASM`/`AGENT` add typed handoff channels with flow control beyond fixed 8-entry queues.
