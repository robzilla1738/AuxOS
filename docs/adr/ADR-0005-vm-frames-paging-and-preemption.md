# ADR-0005: VM Physical Frames, W^X Paging, and Preemptive User Processes

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `VM` (Release 0)
- **Owners**: Kernel & Memory Architecture

## Problem

`BOOT` leaves AuxOS running on UEFI's flat identity page tables with a single kernel
execution context. To earn `VM`, the kernel must own physical frames, build isolated
virtual address spaces with hardware permissions, contain a denied Ring-3 access to the
faulting process only, preempt running user work from a periodic timer, model thread
state, and run a user-mode supervisor over at least two separate processes — without
leaking frames or prior user bytes into reallocated frames.

## Decision

1. **Host-tested pure memory core (`kernel/memory`, root workspace member)**:
   - `auxos-kernel-memory` is `#![forbid(unsafe_code)]` and `#![no_std]` (host tests
     enabled under `cfg(test)`). It encodes x86-64 4 KiB and 2 MiB page-table entries,
     canonical index extraction, and a bounded two-bitmap frame allocator
     (`used` + `usable`) with explicit errors for unaligned, out-of-range, duplicate
     usable marks, never-usable frees, double frees, and out-of-memory.
2. **Physical frames (`boot/kernel/src/memory.rs`)**:
   - Frames are taken only from `Usable` handoff regions after excluding the first
     1 MiB legacy hole (`0x0..0x10_0000`) and within a 4 GiB direct-map window; other
     region kinds stay unavailable. Every allocated frame is zeroed, and freed frames
     are zeroed immediately after the bitmap returns them to the pool (with single-core
     interrupts disabled, so no allocation interleaves); the allocator self-test proves
     pattern → free → realloc yields all-zero bytes while rejecting double free and
     never-usable frees.
3. **Four-level paging and privileges (`boot/kernel/src/paging.rs`)**:
   - Kernel mappings identity-map `.text` (R|X), `.rodata` (R), `.data`+`.bss`
     (R|W, NX), and `.stack` (R|W, NX), leaving the 4 KiB stack guard page unmapped.
   - A 4 GiB higher-half direct map at `0xFFFF_8000_0000_0000` uses 2 MiB supervisor
     NX huge pages, with the LAPIC 2 MiB window marked uncached (PWT|PCD).
   - Each user process gets a fresh PML4 that shares the supervisor-only kernel PD and
     direct-map PDPT entry, while owning a user PD/PDPT/PT subtree for fixed user code
     (`0x4000_0000`, U|R|X), data (`0x4000_1000`, U|R|W|NX), and four stack pages
     (`0x7FFF_0000..0x7FFF_4000`, initial RSP `0x7FFF_4000`, guard page below unmapped).
   - Installation enables EFER.NXE, CR0.WP, SMEP, and SMAP. Kernel/user copies use
     page-table-validated user ranges plus STAC/CLAC windows; user teardown walks only
     private tables, frees every user leaf/PT/PD/PDPT/PML4 frame, and never frees the
     shared kernel tables.
4. **Threads, timer preemption, and context switching (`arch.rs`, `timer.rs`, `sched.rs`)**:
   - GDT adds Ring-3 code/data selectors; IDT adds vector 32 (timer), vector 128
     (`int 0x80`, DPL=3 syscall), and spurious vector 255. Legacy PICs are masked
     through their data ports only (writing ICW1 to command ports reprogrammed the PIC
     and produced spurious vector-0 interrupts during bring-up).
   - A local APIC periodic timer drives round-robin quanta (2 ticks). Each task has a
     static 16 KiB kernel stack, explicit `Runnable`/`Running`/`Blocked`/`Zombie` state,
     TSS RSP0 updated at switches, and an assembly context switch that saves callee
     registers, stores RSP, loads the target CR3, restores the target stack, and returns
     through either the resumed kernel continuation or `auxos_thread_bootstrap`.
   - The kernel runs with interrupts disabled; Ring-3 code starts via `iretq` with
     `IF=1`, `CS=0x2b`, `SS=0x33`, and zeroed GPRs. In 64-bit mode `DS/ES` remain flat and
     are architecturally ignored for address translation.
5. **User-mode supervisor and syscall contract (`user_blob.rs`, `syscall.rs`, `process.rs`)**:
   - Five syscalls: `SYS_LOG(1)`, `SYS_SPAWN(2)`, `SYS_WAIT(3)`, `SYS_EXIT(4)`,
     `SYS_CLOCK(5)`. Only the supervisor starts with `can_spawn`; workers receive
     `NotPermitted` from `SYS_SPAWN`. `SYS_WAIT` blocks the caller and reaps a zombie
     child; death wakes a blocked parent.
   - The Ring-3 supervisor spawns worker A (`kind=1`) and worker B (`kind=2`), waits for
     both, and validates statuses (`0x8000_0001` for contained fault, `0` for clean exit).
     Worker A writes a recognizable byte pattern to its data page, spins, then reads
     kernel address `0x02000000`; the resulting Ring-3 `#PF` (`vec=14`, `err=0x5`,
     `cr2=0x02000000`) terminates only worker A. Worker B first verifies its spawn is
     denied, spins across timer preemptions, logs `worker_b_done`, and exits 0.
   - Kernel event logging buffers per-process records and emits them sorted stably by
     pid at completion so cold-boot serial output is byte-deterministic despite
     scheduling interleavings. `finalize` verifies supervisor status, exactly one
     contained fault, one denied spawn, observed timer preemption, three process data
     frame zero-observations, zero reclaim errors, all thread slots, and the frame
     accounting baseline before reporting success.
6. **Boot/BOOT compatibility**:
   - The production kernel still emits every existing `AUXOS_*` BOOT record and exits
     `0x10` (host exit 33) after the VM sequence passes; the existing malformed-handoff
     and fatal `#UD` negative boots continue to work unchanged.
7. **PORT extension (opt-in feature, see ADR-0013)**:
   - `SYS_CLOCK_NS(6)` exposes monotonic nanoseconds derived from the periodic timer, and
     `SYS_MAP_ANON(7)` maps zeroed anonymous pages for the dedicated unprivileged PORT task kind.
     `SYS_MAP_ANON` rejects zero/oversized requests and non-PORT callers; `USER_READ` joins the
     kernel-memory leaf permissions so ELF read-only segments map `R--` instead of executable or
     writable. The existing five-syscall VM supervisor contract is unchanged; default kernel
     builds omit the `port-runtime` feature and embedded PORT ELF.

## Rejected Alternatives

- **Cooperative scheduling only (`SYS_YIELD`)**: Rejected because the roadmap requires
  timer preemption and a preempted user loop must make progress without cooperation.
- **Identity-map all physical RAM in user address spaces / one global CR3**: Rejected
  because it gives Ring-3 code reachable supervisor or aliased mappings and fails
  per-process isolation; sharing only supervisor kernel tables preserves W^X without
  duplicating kernel page tables per process.
- **Allocate frames without zeroing and rely on user code to initialize**: Rejected;
  stale bytes from a previous process would be readable after reuse. Both free and
  allocation zero every frame and the self-test asserts the pattern disappears.
- **Split `kernel/memory` logic only inside the freestanding binary**: Rejected because
  bitmap exhaustion/double-free/page-table encoding negative cases are best exercised
  on the host under `cargo test` in the strict root workspace lint profile.
- **PIC command-port masking (`outb(0x20, 0xFF)`)**: Rejected after live evidence: it
  entered PIC ICW1 state and produced spurious vector-0 exceptions; only the mask data
  ports may be written (`0x21`/`0xA1`).

## Invariant

- Every frame handed to a page table or user mapping is zeroed, and every frame freed
  by process teardown is zeroed before returning to the pool.
- Kernel `.text` is never writable, kernel data/stack is never executable, the kernel
  stack guard page is not present, and user pages carry U/S bits on every level while
  kernel identity/direct-map entries remain supervisor-only.
- A Ring-3 exception only transitions the faulting task to Zombie, tears down its
  private address space with the kernel CR3 active, wakes its parent, and schedules
  another runnable task; supervisor and unrelated workers continue.
- Only a task with `can_spawn` may create children; a denied spawn is side-effect-free
  and counted.
- Final VM verification requires zero frame leak relative to the post-kernel-setup
  baseline, all process data-frame zero checks passed, and at least one timer preemption.

## Verification Method

- `./build/verify.py verify-vm --out-dir target/verify-out/VM`
  - Boot workspace `cargo fmt --all --check`, kernel clippy (`-D warnings`, nightly
    `-Z build-std`) and `auxos-kernel-memory` fmt/clippy/tests.
  - `boot/qemu/run_vm_test.py` builds production loader/kernel offline `--locked`,
    checks no test-only fault scaffolding leaked into production artifacts, runs two
    cold QEMU boots, and asserts the exact ten deterministic `AUXOS_VM_*` records:
    paging W^X/SMEP/SMAP flags, frame zeroing and negative-free rejection, supervisor
    logs (stable pid order), one `vec=14` fault containment record, worker B spawn
    denial/done, reclaim leak 0 / three zero checks, timer preemption observed, and
    summary pass.
- `./build/verify.py verify-r0` reruns BOOT, VM, and the remaining Release 0 suites on
  the merged image.
- `python3 -B -m unittest discover -s build/tests -v` verifies the pin gate still fails
  before cargo across `verify-vm` and all prior subcommands.

## Migration Trigger

Revisit this ADR when:
- `IPC`/`CAPS` replace embedded VM syscalls with capability-checked endpoint transfers
  and per-process handle tables; user blobs and `SYS_SPAWN` authority move behind those
  interfaces.
- `SMP` requires cross-core TLB shootdown, per-core LAPIC timers, and lock-protected
  allocator/scheduler state instead of the single-core interrupts-disabled model.
- `DMA`/`IO`/`METAL` introduce IOMMU domains, >4 GiB physical memory stages, and
  physical hardware timer/interrupt routing beyond the QEMU LAPIC/firmware profile.
- `SERV` replaces the kernel-side supervisor bootstrap with a restartable user-space
  bootstrap supervisor and bounded service queues.
