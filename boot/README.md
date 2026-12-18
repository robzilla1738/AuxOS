# AuxOS Release 0 — `boot/` (UEFI Handoff, Freestanding Kernel, and Deterministic QEMU Fixture)

`boot/` implements the Release 0 **BOOT** work unit from the AuxOS Roadmap: a real x86-64 UEFI PE/COFF loader (`BOOTX64.EFI`), a versioned `#![no_std]` boot handoff ABI (`auxos-boot-handoff`), a freestanding `x86_64-unknown-none` ELF64 kernel (`KERNEL.ELF`) with custom linker layout, GDT/TSS/IDT exception vectors, and COM1 serial reporting, plus a pinned deterministic QEMU boot verification harness.

Zero third-party crates are required; every artifact builds 100% offline with `--locked` and enforces the repository's strict Rust/Clippy deny lints (`unsafe_op_in_unsafe_fn`, `missing_debug_implementations`, `unreachable_pub`, `clippy::{all, undocumented_unsafe_blocks, unwrap_used, expect_used, panic, todo, unimplemented, dbg_macro}`).

## Crate & Directory Layout

| Path | Target | Role |
| --- | --- | --- |
| `boot/handoff/` | `no_std` (host-testable) | Versioned `#[repr(C)]` `BootHandoff` ABI, pure `#![no_std]` SHA-256, and strict pre-dereference & placement validation (`validate`, `validate_kernel_placement`, `validate_raw`). |
| `boot/kernel/` | `x86_64-unknown-none` | Freestanding ELF64 kernel (`linker.ld`), COM1 16550 serial driver, GDT + TSS (IST1 double-fault stack) + 256-vector IDT with Ring-3 code/data selectors, handoff & placement validation, live `.text`+`.rodata` SHA-256 self-check, `#BP` self-test, physical-frame allocator, W^X 4-level paging + direct map, per-process user address spaces, per-CPU GDT/TSS/APIC timers, ACPI MADT discovery and INIT-SIPI-SIPI AP bring-up, partitioned multicore Ring-3 scheduling with CPU affinity, cross-core TLB shootdown IPIs, thread state, Ring-3 syscall/supervisor workflow, fault containment, and QEMU shutdown. |
| `boot/uefi-loader/` | `x86_64-unknown-uefi` | Minimal zero-dependency UEFI PE/COFF loader (`BOOTX64.EFI`): loads `\EFI\AUXOS\KERNEL.ELF`, validates & maps `PT_LOAD` segments, computes raw-ELF and loaded `.text`+`.rodata` SHA-256 measurements, discovers ACPI RSDP + GOP framebuffer + dynamically sized coalesced UEFI memory map, calls `ExitBootServices`, and jumps to `_start` with `rdi = &handoff`. |
| `boot/qemu/` | Python 3.10+ stdlib | Pinned QEMU machine profile (`machine.json`) and end-to-end live verification harnesses: `run_boot_test.py` (`BOOT`), `run_vm_test.py` (`VM`), `run_ipc_test.py` (`IPC`), `run_caps_test.py` (`CAPS`), `run_smp_test.py` (`SMP`, two-core cold boots of multicore scheduling, TLB shootdown quiescence, interleaved revoke/map/transfer/process-exit and model comparison), `run_port_test.py` (`PORT`, cold boots of the opt-in `port-runtime` kernel embedding the unprivileged Rune CPU text scene), and `run_surface_test.py` (`SURFACE`, native grant inspector + unrelated peer with host semantic fixture comparison). |

## `BootHandoff` ABI v1 Contract

All wire structs in `auxos-boot-handoff` are `#[repr(C)]` with zero implicit padding and raw integer discriminants (`u32`) so untrusted bytes can be validated without Rust undefined behavior.

- `BootHandoff`: 256 bytes, 8-byte aligned (`magic = b"AUXOSBT0"`, `abi_version = 1`, `total_size = 256`).
- `MemoryRegion`: 24 bytes, 8-byte aligned (`base`, `length`, `kind_raw`, `reserved = 0`).
  - Region kinds: `Usable (1)`, `AcpiReclaimable (2)`, `Reserved (3)`, `KernelAndModules (4)`, `Framebuffer (5)`, `BootloaderReclaimable (6)`.
- `FramebufferInfo`: 32 bytes, 8-byte aligned (`base`, `size`, `width`, `height`, `stride_pixels`, `pixel_format_raw`).
- Integrity & measurement digests (FIPS 180-4 SHA-256, canonical little-endian serialization):
  - `kernel_sha256 = SHA-256(raw KERNEL.ELF bytes)`
  - `kernel_loaded_sha256 = SHA-256(loaded immutable .text + .rodata bytes)` (independently recomputed by the kernel from live memory `[__text_start..__rodata_end)`)
  - `memory_map_checksum = SHA-256(canonical MemoryRegion[0..memory_map_len])`
  - `boot_measurement = SHA-256("AUXOS-BOOT-MEASUREMENT-V1\0" || kernel_sha256 || kernel_loaded_sha256 || abi_version || flags || rsdp_addr || kernel_phys_base || kernel_phys_size || framebuffer || memory_map_checksum)`
  - `header_checksum = SHA-256(canonical BootHandoff fields preceding header_checksum)`
- **Pre-dereference & placement boundaries**: `validate_raw` validates pointer nullness, alignment, and non-overlap with `[__kernel_start, __kernel_end)`, then validates `magic`, `abi_version`, `total_size`, `reserved0`, `flags`, `header_checksum`, `boot_measurement`, and `memory_map_ptr` bounds/non-overlap strictly **before** dereferencing `memory_map_ptr`. It then verifies `memory_map_checksum`, region alignment/non-overlap, `kernel_phys_base..+size == __kernel_start..__kernel_end`, and that a `KernelAndModules` region covers the kernel.

## Kernel Linker Layout (`boot/kernel/linker.ld`)

Linked statically (`-C code-model=small -C relocation-model=static --no-pie --build-id=none`) at physical/virtual identity address `0x0200_0000` (32 MiB — clear of legacy `< 1 MiB` RAM and OVMF's `0x0080_0000..0x0178_0000` firmware volumes):

| Section | ELF `PT_LOAD` Flags | Alignment | Contents |
| --- | --- | --- | --- |
| `.text` (`.text.boot` first) | `R \| X` (`5`) | 4 KiB | `_start` trampoline, exception stubs, kernel code |
| `.rodata` | `R` (`4`) | 4 KiB | Read-only constants, `AUXOS_EXC_STUBS` table |
| `.data` (including `.got`) | `R \| W` (`6`) | 4 KiB | Initialized mutable data (including `GDT` and `TSS`) |
| `.bss` (`NOLOAD`) | `R \| W` (`6`) | 4 KiB | Zero-initialized static tables (`IDT`, `DOUBLE_FAULT_STACK`, `BREAKPOINT_HITS`) |
| `.stack` (`NOLOAD`) | `R \| W` (`6`) | 4 KiB | 4 KiB guard page (`__stack_guard_start..__stack_guard_end`, verified all-zero during `BOOT`, unmapped once `VM` enables kernel paging) + 64 KiB boot stack (`__stack_bottom..__stack_top`) |

## Serial Line Grammar (COM1, 115200 8N1)

Every line emitted by the kernel or loader uses space-delimited `TAG key=value ...` tokens (no embedded spaces in values):

- Positive boot sequence:
  - `AUXOS_BOOT_RECORD version=1 arch=x86_64 abi=1`
  - `AUXOS_MACHINE arch=x86_64 vendor=<str> family=<u32> model=<u32> stepping=<u32> smep=<0|1> smap=<0|1> nx=<0|1>`
  - `AUXOS_KERNEL_LAYOUT start=<hex> text=<hex>..<hex> rodata=<hex>..<hex> data=<hex>..<hex> bss=<hex>..<hex> stack_guard=<hex>..<hex> stack=<hex>..<hex> end=<hex>`
  - `AUXOS_HANDOFF abi=1 flags=<hex> rsdp=<hex> kernel_phys=<hex>..<hex> fb_base=<hex> fb_size=<hex> fb_w=<u32> fb_h=<u32> fb_stride=<u32> fb_fmt=<none|rgb888|bgr888>`
  - `AUXOS_MEASUREMENT kernel_sha256=<64hex> kernel_loaded_sha256=<64hex> boot_measurement=<64hex> mmap_sha256=<64hex>`
  - `AUXOS_MEMORY_SUMMARY regions=<n> usable_regions=<n> total_bytes=<u64> usable_bytes=<u64> acpi_bytes=<u64> reserved_bytes=<u64> kernel_bytes=<u64> fb_bytes=<u64> boot_reclaim_bytes=<u64>`
  - `AUXOS_MEMORY_REGION index=<n> base=<hex> len=<hex> kind=<kind>` (one per region)
  - `AUXOS_IDT_SELFTEST status=pass bp_hits=1`
  - Kernel IPC integration self-test (production kernel): `AUXOS_IPC_SELFTEST status=pass queue_full=rejected cancel_ownership=preserved receiver_death=rollback notification_wake=1 interrupt_route=1`
  - Kernel CAPS integration self-test (production kernel): `AUXOS_CAPS_SELFTEST status=pass derive=attenuated escalation=rejected depth=bounded generation=stale slot=retired revoke=branch sibling=valid reclaim=deferred`
  - SMP topology/bring-up records (production kernel; on `-smp 2` the selftest records follow):
    - `AUXOS_SMP_TOPOLOGY cores=<n> bsp_apic_id=<id>`
    - `AUXOS_SMP_BRINGUP status=pass cores=<n> online=<n> low_trampoline_unmapped=1`
    - Two-core selftest records: `AUXOS_SMP_SCHED status=pass tasks=4 cpu0_tasks=2 cpu1_tasks=2 preemptions_cpu0=observed preemptions_cpu1=observed frame_leak=0`, 23 deterministic `AUXOS_SMP_INTERLEAVE seq=<n> core=<0|1> op=<model|map|transfer|revoke|admit|process_exit> detail=<token>` lines, `AUXOS_SMP_TLB status=pass old=0x41 new=0x42 remap_observed=1 stale_access=0 shootdowns=2 acks=complete unmapped_quiesced=1 frames_reclaimed=1`, `AUXOS_SMP_AUTH status=pass decisions=16 mismatches=0 model=auxos-kernel-smp cores=2`, and `AUXOS_SMP_SELFTEST status=pass cores=2 interleave=revoke,map,transfer,exit model_match=1 no_stale_access=1 frame_leak=0`.
  - VM sequence (production kernel, deterministic across cold boots):
    - `AUXOS_VM_PAGING status=pass kernel_wx=1 stack_guard_unmapped=1 user_isolation=1 nx=1 smep=1 smap=1`
    - `AUXOS_VM_FRAMES status=pass zeroed_reuse=pass double_free=rejected unusable_free=rejected leak=0`
    - Per-process events emitted in stable pid order (program order within each pid): `AUXOS_VM_USER pid=1 msg=supervisor_start`, `AUXOS_VM_USER pid=1 msg=supervisor_verified`, `AUXOS_VM_FAULT pid=2 vec=14 err=0x5 cr2=0x2000000 action=terminated`, `AUXOS_VM_USER pid=3 msg=worker_b_spawn_denied`, `AUXOS_VM_USER pid=3 msg=worker_b_done`
    - `AUXOS_VM_RECLAIM status=pass process_zero_checks=3 leak=0`
    - `AUXOS_VM_SCHED status=pass timer_preemption=observed thread_states=pass`
    - `AUXOS_VM_SUMMARY status=pass supervisor=user_mode processes=3 fault_contained=1 spawn_denied=1 reclamation=complete`
  - Optional PORT sequence (only when built `--features port-runtime`; default BOOT/VM builds emit none):
    - Unprivileged `AUXOS_PORT_*` lines from the native Rune scene (allocator/sync/JSON/text/clock/frame hash/GPU rejection+recovery/runtime pass), plus `AUXOS_PORT_KERNEL status=pass pid=4 entry=0x40000000 stack_pages=512 frame_leak=0`.
    - The existing `AUXOS_VM_*` records and `AUXOS_BOOT_READY status=ok` are unchanged.
  - Optional SURFACE sequence (only when built `--features surface-runtime`; default BOOT/VM builds emit none):
    - `AUXOS_SURFACE_FRAME`/`SNAPSHOT`/`SCRIPT`/`FIXTURE`/`SEMANTIC`/`DISPLAY`/`INPUT`/`POLICY`/`REVOKE`/`RUNTIME` records from the unprivileged native grant inspector and unrelated `AUXOS_SURFACE_PEER` progress/done records, plus `AUXOS_SURFACE_KERNEL status=pass inspector_pid=4 peer_pid=5 entry=0x40000000 stack_pages=512 peer_exit=0 inspector_exit=0 preemptions=observed frame_leak=0`.
    - The existing `AUXOS_VM_*` records and `AUXOS_BOOT_READY status=ok` are unchanged.
  - `AUXOS_BOOT_READY status=ok`
- Malformed handoff rejection:
  - `AUXOS_HANDOFF_REJECTED reason=<HandoffError::as_code()> handoff_ptr=<hex>`
- Exception or Rust panic:
  - `AUXOS_PANIC reason=<exception_name> vec=<n> rip=<hex> cs=<hex> rflags=<hex> rsp=<hex> err=<hex> cr2=<hex>`
  - `AUXOS_PANIC reason=rust_panic rip=0x0 err=0x0 [file=<path> line=<n>]`
- Pre-handoff UEFI loader abort:
  - `AUXOS_LOADER_ERROR reason=<code_str>`

## Reproducible Offline Build & Verification Commands

Run all commands from `/Users/robert/Desktop/AuxOS/boot` with isolated `--target-dir` outside the repository:

```bash
cd /Users/robert/Desktop/AuxOS/boot

# 1. Formatting and strict Clippy across all crates, targets, and test features
cargo +stable fmt --all -- --check
cargo +stable clippy -p auxos-boot-handoff --all-targets --offline --locked --target-dir /tmp/auxos-boot-target/clippy -- -D warnings
cargo +stable clippy -p auxos-uefi-loader --target x86_64-unknown-uefi --offline --locked --target-dir /tmp/auxos-boot-target/clippy -- -D warnings
cargo +stable clippy -p auxos-uefi-loader --features test-malformed-handoff --target x86_64-unknown-uefi --offline --locked --target-dir /tmp/auxos-boot-target/clippy-fault -- -D warnings
cargo +nightly clippy -p auxos-boot-kernel -Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem --target x86_64-unknown-none --offline --locked --target-dir /tmp/auxos-boot-target/clippy -- -D warnings
cargo +nightly clippy -p auxos-boot-kernel --features test-fatal-exception -Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem --target x86_64-unknown-none --offline --locked --target-dir /tmp/auxos-boot-target/clippy-fault -- -D warnings

# 2. Host unit tests for BootHandoff ABI and SHA-256
cargo +stable test -p auxos-boot-handoff --offline --locked --target-dir /tmp/auxos-boot-target/host

# 3. Production UEFI PE/COFF loader (BOOTX64.EFI, zero test features)
cargo +stable build -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --release --offline --locked \
  --target-dir /tmp/auxos-boot-target/prod

# 4. Production freestanding x86-64 kernel ELF (KERNEL.ELF, zero test features)
cargo +nightly build -p auxos-boot-kernel \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target x86_64-unknown-none --release --offline --locked \
  --target-dir /tmp/auxos-boot-target/prod

# 5. Full deterministic live QEMU UEFI verification suite
#    (2 consecutive cold boots + 7 malformed-handoff negative boots + 1 fatal #UD exception boot)
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_boot_test.py \
  --target-dir /tmp/auxos-boot-target \
  --report /tmp/auxos-boot-target/report.json

# 6. VM verification suite (2 cold boots, exact deterministic VM evidence, frame/paging/fault checks)
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_vm_test.py \
  --target-dir /tmp/auxos-vm-target \
  --report /tmp/auxos-vm-target/report.json

# 7. Unified pin-gated VM verifier (also includes auxos-kernel-memory tests/clippy/fmt)
/Users/robert/Desktop/AuxOS/build/verify.py verify-vm \
  --out-dir /tmp/auxos-vm-verify

# 8. IPC QEMU selftest and unified pin-gated IPC verifier
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_ipc_test.py \
  --target-dir /tmp/auxos-ipc-target \
  --report /tmp/auxos-ipc-target/report.json
/Users/robert/Desktop/AuxOS/build/verify.py verify-ipc \
  --out-dir /tmp/auxos-ipc-verify

# 9. CAPS QEMU selftest and unified pin-gated CAPS verifier
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_caps_test.py \
  --target-dir /tmp/auxos-caps-target \
  --report /tmp/auxos-caps-target/report.json
/Users/robert/Desktop/AuxOS/build/verify.py verify-caps \
  --out-dir /tmp/auxos-caps-verify

# 10. SMP two-core QEMU verification (ACPI MADT AP bring-up, multicore scheduling,
#     interleaved revoke/map/transfer/process exit, TLB shootdown quiescence, model match)
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_smp_test.py \
  --target-dir /tmp/auxos-smp-target \
  --report /tmp/auxos-smp-target/smp-report.json
/Users/robert/Desktop/AuxOS/build/verify.py verify-smp \
  --out-dir /tmp/auxos-smp-verify

# 11. PORT native userspace text/CpuPainter verification (builds pinned Rune ELF, port kernel,
#     audits linked symbols, runs 2 cold QEMU boots)
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_port_test.py \
  --target-dir /tmp/auxos-port-target \
  --report /tmp/auxos-port-target/port-report.json
/Users/robert/Desktop/AuxOS/build/verify.py verify-port \
  --out-dir /tmp/auxos-port-verify

# 12. SURFACE native grant inspector + unrelated peer verification (cold QEMU boots,
#     host semantic fixture comparison, display/input/fence checks)
python3 -B -O /Users/robert/Desktop/AuxOS/boot/qemu/run_surface_test.py \
  --target-dir /tmp/auxos-surface-target \
  --host-fixture-dir /tmp/auxos-rune-run1 \
  --report /tmp/auxos-surface-target/surface-report.json
/Users/robert/Desktop/AuxOS/build/verify.py verify-surface \
  --out-dir /tmp/auxos-surface-verify
```

The `port-runtime` kernel build requires the userspace ELF path in
`AUXOS_PORT_USER_ELF`; it is produced by `runtime/auxos/tools/build_port.py` offline from the
pinned Rune revision. Default BOOT/VM builds do not set this feature and keep their exact serial
records and lockfile unchanged.

### QEMU Exit Codes (`isa-debug-exit`, `iobase=0xf4`, `iosize=0x04`)

QEMU computes the host process exit code as `(value << 1) | 1`:

| Code Written | Host Exit | Meaning |
| --- | --- | --- |
| `0x10` | `33` | Clean boot complete (`AUXOS_BOOT_READY status=ok`) |
| `0x11` | `35` | Malformed handoff rejected safely (`AUXOS_HANDOFF_REJECTED reason=...`) |
| `0x12` | `37` | CPU exception panic reported (`AUXOS_PANIC reason=<vec_name> ...`) |
| `0x13` | `39` | Rust panic / stack guard corruption (`AUXOS_PANIC reason=...`) |
| `0x14` | `41` | UEFI loader error (`AUXOS_LOADER_ERROR reason=...`) |
| `0x15` | `43` | VM bring-up/verification failed (`AUXOS_VM_FAIL reason=...`) |

## Architecture Decision Records (ADRs)

### ADR-BOOT-01: Identity-Mapped Kernel at `0x0200_0000` with Static Small Code Model
- **Problem**: `x86_64-unknown-none` defaults to `code-model=kernel` (top 2 GiB virtual addresses) and PIE, while Release 0 `BOOT` runs on UEFI's identity-mapped page tables prior to the `VM` task bringing up higher-half virtual address spaces. EDK2/OVMF also occupies `0x0080_0000..0x0178_0000` for its PEI/DXE firmware volumes.
- **Rejected alternatives**: (1) Building a throwaway higher-half page-table builder inside `uefi-loader` (duplicates `VM`'s responsibility and enlarges the loader TCB); (2) Linking at `0x0100_0000` (collides with OVMF DXE volume).
- **Invariant**: Kernel ELF segments are static, identity-mapped, page-aligned, non-overlapping W^X `PT_LOAD` segments at `0x0200_0000` allocated as `EfiLoaderCode` (executable under strict EDK2 NX policies). The kernel independently verifies its own linked bounds against `BootHandoff` and requires a `KernelAndModules` region covering `[__kernel_start, __kernel_end)`.
- **Verification**: `run_boot_test.py` asserts `AUXOS_KERNEL_LAYOUT start..end == AUXOS_HANDOFF kernel_phys` and exact page alignment on live QEMU boots, and tests `kernel_overlap_map` rejection.
- **Migration trigger**: When `VM` introduces kernel higher-half virtual mappings, `VM` maps `[__kernel_start, __kernel_end)` into the higher half with per-segment W^X permissions (`R|X`, `R`, `R|W`) and unmaps `[__stack_guard_start, __stack_guard_end)`.

### ADR-BOOT-02: Raw-Integer Discriminants, Two-Stage Integrity Checks, and Honest Measurement Scope
- **Problem**: A corrupted, truncated, or mismatched boot handoff may contain invalid enum discriminants, a bogus `memory_map_ptr`, or mismatched loaded image bytes, causing Rust UB or page faults if validated naively.
- **Rejected alternatives**: (1) Placing Rust `enum` fields directly in `#[repr(C)] BootHandoff` (UB on invalid bit patterns); (2) Covering `BootHandoff` and `MemoryRegion[]` with a single combined checksum (forces dereferencing `memory_map_ptr` before validating the header).
- **Invariant**: Every wire discriminant is a plain `u32` validated explicitly; `header_checksum` detects header corruption/truncation strictly before `memory_map_ptr` is dereferenced; `memory_map_checksum` detects region-table corruption; and the kernel independently hashes live `[__text_start..__rodata_end)` against `kernel_loaded_sha256`. **Threat-model honesty**: unkeyed SHA-256 detects corruption, truncation, and loader/memory inconsistencies and produces a deterministic measurement digest (`boot_measurement`) for external/harness cross-checking or future TPM PCR extension; cryptographic authentication against a compromised firmware or loader requires UEFI Secure Boot + signed boot metadata in Release 1 `UPDATE`.
- **Verification**: Host unit tests cover every `HandoffError` branch including unmapped `memory_map_ptr = 0x1000`; live QEMU negative tests verify 7 malformed handoff modes including `loaded_measurement_mismatch` and `kernel_overlap_map` against unmodified production `KERNEL.ELF`.
- **Migration trigger**: Bump `BOOT_HANDOFF_ABI_VERSION` to `2` for breaking layout changes; add hardware measured-boot TPM/Secure Boot attestation in Release 1 `UPDATE`.

### ADR-BOOT-03: Assembly Exception Trampolines with Dedicated IST1 Double-Fault Stack
- **Problem**: Unstable `extern "x86-interrupt"` does not expose the exception vector uniformly across all 32 architectural traps/faults and has soft-float ABI caveats on `x86_64-unknown-none`.
- **Rejected alternatives**: (1) Per-vector `abi_x86_interrupt` functions; (2) Handling `#DF` on the active kernel stack.
- **Invariant**: `global_asm!` stubs (wrapped in `.pushsection`/`.popsection`) push uniform `(vector, error_code)` and all 15 GPRs onto a 16-byte-aligned SysV AMD64 frame before calling `auxos_exception_dispatch`; `#DF` (vector 8) switches to TSS `IST1` (`DOUBLE_FAULT_STACK`, 16 KiB in `.bss`). Note: while `BOOT` runs on UEFI's flat RW identity map, the 4 KiB `.stack` guard page is checked all-zero during boot; hardware non-present guard-page faulting begins when `VM` builds page tables.
- **Verification**: Every production boot executes a live `int3` (`#BP`) trap and verifies `iretq` recovery (`AUXOS_IDT_SELFTEST status=pass bp_hits=1`); the test-only fatal exception boot executes `ud2` (`#UD`) and verifies `AUXOS_PANIC reason=invalid_opcode vec=6` with RIP inside `fault_kernel`'s own `.text` and exit `37`.
- **Migration trigger**: Extend IDT vectors `32..255` when `VM`/`IPC` bring up APIC/timer/device interrupts.

## `unsafe` Boundary Invariant Audit (Roadmap Section 10)

Every `unsafe` block, `unsafe fn`, `unsafe extern "C"` declaration, and `global_asm!` block carries an explicit `// SAFETY:` invariant comment:

| Location | Mechanism | Invariant |
| --- | --- | --- |
| `handoff/src/lib.rs` (`validate_raw`) | Raw pointer dereference + `slice::from_raw_parts` | Null, alignment, and kernel-span disjointness checked before dereferencing `ptr`; full header & SHA-256 `header_checksum` plus map-span disjointness verified before dereferencing `memory_map_ptr`. |
| `kernel/src/main.rs` (`_start` `global_asm!`, `unsafe extern "C"`, `kernel_main`) | Boot stack setup, BSS clear, linker symbol bounds, `init_gdt_and_idt`, `validate_raw`, immutable `.text`+`.rodata` & guard slice reads | Single-core Ring 0 entry with interrupts masked (`cli`); `.pushsection`/`.popsection` preserves assembler state; contiguous `[__text_start..__rodata_end)` and `[__stack_guard_start..__stack_guard_end)` mapped readable for `'static` kernel lifetime. |
| `kernel/src/arch.rs` (`global_asm!`, `unsafe extern "C"`, `init_gdt_and_idt`, `read_cr2`, `run_breakpoint_selftest`, `cpuid`) | Exception stubs + `AUXOS_EXC_STUBS`, `lgdt`/`ltr`/`lidt`, `cr2`, `int3`, `cpuid`, static table init | Single-core Ring 0 init with interrupts masked; `int3` uses default `asm!` options (neither `nomem` nor `nostack`) so stack frame push and `BREAKPOINT_HITS` write are visible to LLVM; `rbx` preserved across `cpuid`. |
| `kernel/src/serial.rs` (`unsafe fn outb`/`inb`, `exit_machine`, `halt_forever`) | Ring 0 x86-64 I/O port instructions (`0x3F8..=0x3FD`, `0xF4`), `cli; hlt` | `outb`/`inb` are `unsafe fn` called only for COM1 with single-core Ring 0 exclusivity; `0xF4` targets Release 0 QEMU `isa-debug-exit` followed by `cli; hlt`. |
| `uefi-loader/src/uefi.rs` & `main.rs` | `unsafe extern "efiapi" fn` UEFI FFI calls, zeroed `AllocatePages`, `copy_nonoverlapping`, loaded `.text`+`.rodata` read, `jmp` to kernel | All protocol fn pointers are `unsafe extern "efiapi" fn`; every page allocation is zero-initialized via `ptr::write_bytes` before constructing `&mut` references/slices; source (`AllocateAnyPages`) and destination (`AllocateAddress`) are disjoint; no `BootServices` call occurs after `ExitBootServices`. |
| `kernel/src/layout.rs` | `unsafe extern "C"` linker symbols | Only address-of reads of page-aligned linker section boundaries; never dereferenced as mutable data. |
| `kernel/src/memory.rs` | `FrameBitmap` access under `SpinLock`, direct-map frame zero/fill/read | Frame bitmap is exclusively guarded by the synchronized `FRAME_POOL` spinlock across cores; `phys` is a validated managed frame; boot identity map is active before direct-map activation and the 4 GiB supervisor direct map after. |
| `kernel/src/paging.rs` | page-table read/write under `PAGING_LOCK`, CR3 load, frame teardown, low/probe mapping helpers, INVLPG | Page-table frames are exclusively owned allocated 4 KiB frames accessed through the active physical mapping under the paging spinlock or early-boot ownership; `index < 512`; teardown frees only private user tables/leaves and keeps the active kernel CR3 while running; probe/low mappings are shot down before release. |
| `kernel/src/arch.rs` | per-CPU `set_kernel_stack`/GDT/TSS, EFER/CR0/CR4, shared IDT/GDT asm, exception stubs, vectors 33/34 | Per-CPU TSS update only at interrupts-disabled context-switch boundaries; CPUID-reported SMEP/SMAP only; every gate offset points to the non-null stubs table; exception frame matches 15-GPR + vector/error + iret layout. |
| `kernel/src/timer.rs` | LAPIC MMIO writes/reads, MSR read/write, legacy PIC mask data ports, IPI ICR sends | LAPIC is mapped uncached writable supervisor `0xFEE0_0000` in the direct map; BSP masks legacy PIC; per-CPU LAPIC init/IPI sends run with bounded delivery-status spins. |
| `kernel/src/sched.rs` | context switch asm, per-CPU current/idle slots, raw task/event stacks under locks, `iretq` user entry, off-CPU exit signal | Shared task/event access is guarded by `SCHED_LOCK`/`EVENT_LOCK`; stack tops are 16-byte aligned inside static 16 KiB kernel stacks mapped RW-NX; `iretq` clears all GPRs and uses validated user CS/DS/RSP; TSS RSP0 matches the scheduled task on its CPU; exit signal publishes only after switching away from the old stack. |
| `kernel/src/uaccess.rs` | STAC/CLAC, user copy/write | Caller proves `[addr, addr+len)` has present user leaves with required permissions via the current PML4 before any copy; AC window is bounded and closed immediately. |
| `kernel/src/user_blob.rs` | `global_asm!` embedded Ring-3 blobs | Position-independent instructions plus RIP-relative messages in `.rodata.user`, copied to RX user pages; only Ring-3 instructions, `int 0x80`, and user stack. |
| `kernel/src/syscall.rs`, `process.rs`, `vm.rs`, `main.rs` | Exception vector dispatch, handoff/measurement reads, `_start` boot asm | Existing boot-boundary checks unchanged; syscall vector frame pointer is the live kernel-stack interrupt frame; VM orchestration uses single-core interrupts-disabled kernel state. |
| `kernel/src/ipc.rs`, `kernel/src/caps.rs` | None | **Zero `unsafe` blocks.** Call the `#![forbid(unsafe_code)]` `auxos-kernel-ipc` and `auxos-kernel-caps` state machines during kernel bring-up. |
| `kernel/src/smp.rs` | AP low trampoline `global_asm!`, low-memory boot info/GDT writes, `auxos_ap_entry`, probe read, inline AP worker STI/CLI, TLB shootdown handler, authority engine | Trampoline copied verbatim to reserved low page with temporary identity mappings removed after online; per-CPU stacks/APIC IDs fixed arrays; boot info/APIC MMIO accesses use volatile; TLB shootdown waits bounded acknowledgments; probe page unmapped and shot down before free; AP worker enables interrupts only for IPI servicing and disables before returning. |
| `kernel/src/sync.rs` | `SpinLock<T>` `UnsafeCell` guard access | Exclusive guard ownership after atomic compare-exchange acquire; release on drop; no interrupt handler acquires the same lock recursively. |
| `kernel/memory/src/lib.rs`, `kernel/ipc/src/*.rs`, `kernel/caps/src/lib.rs`, `kernel/smp/src/lib.rs`, `handoff/src/sha256.rs`, `uefi-loader/src/elf.rs` | None | **Zero `unsafe` blocks.** (`kernel/memory`, `kernel/ipc`, `kernel/caps`, and `kernel/smp` are `#![forbid(unsafe_code)]`; `kernel/ipc` and `kernel/smp` dev-dependencies on `auxos-authority-spec` are test-only for differential verification.) |

## Isolation of Test-Only Fault Scaffolding

Per `START-HERE.md`, production builds contain **zero** fault injection or test bypasses:

- `auxos-uefi-loader` feature `test-malformed-handoff` is disabled by default; `run_boot_test.py` compiles it exclusively into `<target-dir>/test-fault`, scans production `BOOTX64.EFI` bytes to confirm absence of `FAULT.TXT`/`BADMAGIC`, and runs all 7 negative boots against the **unmodified production `KERNEL.ELF`**.
- `auxos-boot-kernel` feature `test-fatal-exception` is disabled by default; `run_boot_test.py` compiles it exclusively into `<target-dir>/test-fault` and verifies `#UD` exception reporting against the **unmodified production `BOOTX64.EFI`** and `fault_kernel`'s own ELF `.text` span.
- `boot/qemu/run_vm_test.py` reuses the production artifacts, rechecks production isolation (no `FAULT.TXT`/`BADMAGIC` markers in `BOOTX64.EFI` and differing fault variants), and runs two deterministic cold boots asserting the exact `AUXOS_VM_*` evidence suite; `kernel/memory` host tests cover allocator/page-entry negative cases, and `test-only` VM failure injection features are not present.
- Removal plan: Once `CAPS`/`IPC` provide capability-backed process control and fault reporting, the embedded VM supervisor blob and `SYS_SPAWN` path are retired in favor of the user-space supervisor service; `test-fatal-exception` can be retired or moved into a dedicated kernel integration test image while retaining `test-malformed-handoff` as a permanent negative boot-loader fixture.
