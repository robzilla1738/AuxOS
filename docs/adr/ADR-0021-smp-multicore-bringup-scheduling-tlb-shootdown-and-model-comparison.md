# ADR-0021: SMP Multicore Bring-up, Partitioned Scheduling, Cross-Core TLB Shootdown, and Model Comparison

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `SMP` (Release 1)
- **Owners**: Kernel & Architecture

## Problem

SMP requires multicore scheduling, cross-core interrupts, address invalidation, and bounded
synchronization. On at least two cores, the implementation must interleave revoke, map,
transfer, and process exit, show no stale access after quiescence, and compare each authority
decision with the executable model.

## Decision

1. **ACPI MADT discovery + real AP bring-up**:
   - Parse the handoff RSDP -> RSDT/XSDT -> MADT with full ACPI checksums and entry bounds,
     collecting enabled local APIC IDs (BSP at logical CPU 0, APs sorted by APIC ID, bounded
     by `MAX_CPUS = 4`; x2APIC IDs above 255 fail closed).
   - Copy a position-independent 16/32/64-bit trampoline into physical page `0x8000`
     (stack page `0x7000`), temporarily identity-map both pages in the shared kernel page
     tables, write a low-memory GDT/GDTR and boot parameter block (`CR3`, AP stack, logical
     CPU, entry), and send INIT-SIPI-SIPI via the local APIC ICR. The AP transitions through
     real, protected, and long mode, loads per-CPU GDT/TSS and the shared IDT, enables
     SMEP/SMAP/WP/NXE, initializes its local APIC timer, and enters the AP scheduler loop.
   - After all APs acknowledge online, low identity leaves are cleared, a cross-core shootdown
     quiesces them, and the temporary PT frames are freed.
2. **Bounded synchronization and per-CPU kernel state**:
   - `sync::SpinLock<T>` uses test-and-test-and-set atomic acquisition; the frame allocator
     and page-table mutation paths are serialized with spinlocks, and scheduler/event state
     uses explicit scheduler/event locks.
   - Per-CPU GDT, TSS (with per-CPU IST1 double-fault stack), AP idle stacks, current-task
     slots, idle context pointers, and timer-preemption counters are static and bounded.
   - New IDT vectors `33` (reschedule IPI) and `34` (TLB shootdown IPI) have explicit masked
     stubs and EOI handling.
3. **Partitioned multicore scheduler**:
   - Tasks carry a bounded CPU affinity mask. CPUs 0/1 own independent round-robin runnable
     selection on their local timer interrupts, while shared spawn/wait/exit/map operations
     are protected by the scheduler lock and per-task post-switch completion signals.
   - Ring-3 worker tasks (`SMP_WORKER_KIND`) map a user anonymous page, spin long enough for
     timer preemption, and exit; four workers run concurrently (two per core) and are reaped
     with exit-CPU attribution and zero frame leak.
4. **Cross-core address invalidation and process teardown**:
   - `smp::shootdown_page` writes the target VA and sequence, executes local `invlpg`, sends
     vector 34 to all other online CPUs, and waits (bounded) for every target CPU to `invlpg`
     and publish its acknowledgment before returning quiescence to the caller.
   - A kernel supervisor probe page is mapped old (`0x41`), remapped new (`0x42`) with
     shootdown before the AP worker re-reads it, then unmapped with shootdown and an AP PTE
     absence confirmation; intermediate table frames and probe frames are reclaimed.
   - Process teardown switches CR3 to the kernel PML4 before freeing user tables, switches away
     to a scratch saved-RSP slot, and publishes a post-stack-switch signal so a parent/reaper
     only reuses the slot after the exiting CPU no longer uses its kernel stack.
5. **Decision model and interleaved execution**:
   - New `#![forbid(unsafe_code)]`, `no_std` `kernel/smp` crate defines a 16-step deterministic
     authority/IPC script (`ScriptOp`, handles, expected decision tags) tagged with logical
     cores. Host differential tests in `kernel/smp/tests/model_agreement.rs` execute the same
     script against both `auxos-authority-spec::AuthorityModel` and `KernelAuthority`,
     asserting every expected decision matches both models and final epoch/task/object/grant
     counts agree.
   - The live kernel compares each actual `KernelAuthority` decision on two cores against the
     `auxos-kernel-smp` model: setup runs on CPU 0, test decisions alternate cores via an AP
     command mailbox, a real Ring-3 process exit runs on CPU 1 during the transfer queue step
     and is reaped on CPU 1, and TLB map/remap/unmap steps are interleaved with revoke/transfer
     decisions. Serial records are deterministic across cold boots.

## Rejected Alternatives

- **Single-core scheduler with simulated APs**: Rejected; QEMU `-smp 2` brings up real
  secondary CPU state, per-CPU GDT/TSS/APIC timers, and actual user tasks on both cores.
- **Hardcoding APIC IDs instead of ACPI MADT**: Rejected; enabled CPUs are parsed and checksum
  validated from the firmware ACPI tables.
- **Unbounded waits or lock-free stale TLB reuse**: Rejected; all mailbox/reap/TLB waits have
  explicit bounded spin limits, and unmap/remap always shoot down and wait for acknowledgments.
- **Comparing live decisions only to themselves or to an unverified table**: Rejected; the
  table is differentially verified against the `SPEC` executable model and kernel authority
  implementation in host tests before live comparison.
- **Permanent low identity mappings**: Rejected; trampoline pages are removed and released
  after all APs reach long mode.

## Invariant

- On a two-core QEMU machine, both CPUs online from MADT; all existing VM records remain
  unchanged; four CPU-affinity-pinned Ring-3 workers produce preemption observations on both
  CPUs and exit with status 0 on their expected CPUs; frames return to baseline.
- Every one of the 16 scripted authority decisions matches the model with zero mismatches.
- After remap + shootdown acknowledgment, the AP observes the new mapping (`0x42`), not the
  stale `0x41`; after unmap + shootdown, the PTE is absent and no stale access occurs.
- Interleave records contain `revoke`, `map`, `transfer`, and `process_exit` operations across
  both cores, including CPU 1 `exit_cpu` reaping for the concurrent Ring-3 process.
- TLB/mailbox/reap spin loops fail closed on timeouts rather than hanging or reusing state
  without quiescence.

## Verification Method

- `./build/verify.py verify-smp --out-dir target/verify-out/SMP`:
  - root/boot `cargo fmt --check`, root `cargo clippy -p auxos-kernel-smp --all-targets -D
    warnings`, root `cargo test -p auxos-kernel-smp` (model agreement test), nightly kernel
    `cargo clippy ... -D warnings`, then `boot/qemu/run_smp_test.py` (production loader/kernel
    build offline `--locked`, production isolation scan, two cold `-smp 2` QEMU boots with
    exact VM compatibility and deterministic SMP/interleave lines, plus report `smp: 2`,
    interleave sequence 23, operation/cores coverage, TLB/auth/selftest records).
  - `verify-r0` includes SMP with the other verifiers.

## Migration Trigger

Revisit when CPU count exceeds `MAX_CPUS`, x2APIC mode is required, or native hardware
platforms replace QEMU timing/APIC assumptions: make topology limits configurable, add x2APIC
ICR support, replace low-memory vector+identity bootstrap with hardware-backed startup,
and extend the model script with additional concurrent interleavings while retaining the
model-differential and TLB-quiescence checks.
