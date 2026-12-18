# AuxOS AArch64 (QEMU virt / UTM ARM64) Port Readiness Notes

Status: **readiness assessment and staged port plan; only the runtime target scaffold
exists — no AArch64 kernel, loader, image, or user ELF has been built or booted.**
The scaffold is `runtime/auxos/aarch64-auxos-user.json` plus
[docs/AARCH64_TARGET.md](AARCH64_TARGET.md) (Step 7 input only). This document is
planning/engineering notes only. It does not modify `planning/`, the seven verbatim
handoff files, or `planning/state.json`, and it claims no physical qualification.

Scope: native AArch64 boot of the AuxOS UEFI loader + freestanding kernel under
emulated QEMU `virt` and native-virtualized UTM ARM64 on Apple Silicon. The existing
x86-64 VM developer-preview track (`docs/VM_PREVIEW.md`, ADR-0064) remains the only
working boot target and must stay green at every step. Any AArch64 result is
QEMU-emulated or UTM-virtualized evidence only; it is never a physical `METAL`/`G0`/
`G1` pass.

The portable-board contract already exists on the qualification side:
`platform/qualification/interfaces/portable_board_interface.json` defines
`aarch64_psci_board_v1` with `uefi_aarch64_handoff` / `device_tree_psci_handoff`
handoffs (EL1/EL2, PSCI `smc`/`hvc`, GICv2/v3/v4, positive `timer_frequency_hz`),
`mmio_16550`/`mmio_pl011` serial (forbidding `io_16550`/`amt_sol`), page sizes
4 KiB/16 KiB/64 KiB, and `emulated_qualifies_physical: false`. The kernel/loader/image
side does not yet satisfy it.

## 1. Current state: what is x86-64-only

### 1.1 Loader, ELF acceptance, and build targets

- `boot/uefi-loader/src/elf.rs:10,86` hardcodes `EM_X86_64 = 62` and rejects any other
  machine with `elf_not_x86_64_exec`; `parse_kernel_elf` also requires `ET_EXEC`,
  `p_paddr == p_vaddr`, `p_paddr >= 0x0010_0000`, and one contiguous non-writable
  immutable span (`elf.rs:131,187-216`). An AArch64 kernel (`EM_AARCH64 = 183`) cannot
  load.
- The loader builds only for `x86_64-unknown-uefi` (`build/verify.py:1229,1253,1283,1311`;
  `build/build_vm_preview.py:54-55,204-205,230-231`; `build/pins.lock.json` host
  `required_targets` has `x86_64-unknown-uefi` only, no `aarch64-unknown-uefi`).
- `boot/uefi-loader/src/main.rs:42,97-157` writes diagnostics via x86 port I/O to
  COM1 (`0x3F8`) and aborts through QEMU `isa-debug-exit` port `0xF4` followed by
  `cli; hlt`. AArch64 `virt` has no legacy I/O port space and no ISA bus/`isa-debug-exit`;
  the primary console is memory-mapped PL011 (`0x09000000` on QEMU virt, possibly a
  16550 MMIO UART on other boards, discovered from DT/ACPI). Exit/halt needs a portable
  path (semihosting for the QEMU drill, PSCI `SYSTEM_OFF`/`CPU_SUSPEND`, UTM halt plus
  serial markers).
- The final transfer is x86-specific (`boot/uefi-loader/src/main.rs:1233-1241`): the
  handoff pointer is passed in `rdi` and the code does `cli; jmp entry`. On AArch64 the
  handoff pointer belongs in `x0` (or an agreed register), with `DAIF` masked and an
  explicit DSB/ISB/instruction-cache barrier before branching.
- The loader packs the A/B kernel paths `\EFI\AUXOS\KERNEL_A.ELF`/`KERNEL_B.ELF` with
  legacy `\EFI\AUXOS\KERNEL.ELF` fallback (`main.rs:55-68,443-456`) and packages a
  `BOOTX64.EFI` boot path (`build/vm_image.py:4-13,303,739`). AArch64 UEFI removable-media
  boot requires `\EFI\BOOT\BOOTAA64.EFI` in the ESP/ISO; the loader also needs a
  UEFI-aarch64 target build and AArch64 boot-entry assembly.
- `boot/uefi-loader/src/uefi.rs` is mostly ABI-neutral (`extern "efiapi"` is correct
  for AArch64 UEFI), but has x86 compile-time offset assertions and a 64-bit
  `Status`/pointer layout that should be re-checked under
  `aarch64-unknown-uefi` (same pointer width, EFIAPI stack/register conventions).

### 1.2 Handoff ABI v1 lacks everything an AArch64 kernel needs

`boot/handoff/src/lib.rs` defines ABI v1 (`BOOT_HANDOFF_ABI_VERSION = 1`, line 17;
`BootHandoff` 256 bytes, line 158; flags only `HAS_RSDP`/`HAS_FRAMEBUFFER`,
lines 26-32). It carries magic/version/flags, memory map, RSDP, kernel span,
framebuffer, and SHA-256 measurements, but it has:

- no `arch` discriminant (`x86_64` vs `aarch64`) and no entry/ABI convention;
- no exception level (`EL1`/`EL2`) or EL2-to-EL1 drop parameters;
- no PSCI conduit (`smc`/`hvc`) or PSCI function IDs, and no CPU MPIDR table;
- no GIC version (v2/v3/v4), distributor/redistributor/CPU-interface MMIO bases, or
  interrupt/PPI/SGI numbers;
- no generic-timer frequency (`CNTFRQ_EL0`) or selected timer PPI;
- no UART descriptor (MMIO vs I/O, base, width, clock, register shift, PL011 vs 16550);
- no DTB/FDT physical address/size (and `validate_header` only knows ACPI RSDP flags);
- no page-size/granule field or cache/memory-attribute assumptions.

`BootHandoff` validation (`validate_header`, `validate`, `validate_kernel_placement`)
is arch-neutral in arithmetic but its test fixture (`lib.rs:634-683`) assumes x86
addresses and a 256-byte v1 header. Any v2 layout change must update the checksum
domains, `boot_measurement` domain string, size/align asserts, the loader writer
(`main.rs:1096-1116`), and the kernel reader/tests together. `PAGE_SIZE` is fixed at
4096 (`lib.rs:20`), while the portable-board AArch64 contract allows 4 KiB/16 KiB/64 KiB
pages; v1 should explicitly pin 4 KiB (QEMU virt/edk2 default) and reject or negotiate
other granules.

### 1.3 Kernel entry, linker address, and early environment

- `boot/kernel/src/main.rs:60-83` starts with x86 `global_asm!`: `cli; cld`, handoff
  from `rdi`, `lea rsp, [rip + __stack_top]`, `rep stosb` BSS clear, `call
  kernel_main`. There is no AArch64 `_start` (mask `DAIF`, set `SP`, preserve `x0`,
  clear BSS with 64-bit stores, branch to `kernel_main`).
- `boot/kernel/linker.ld:2,18` links the kernel identity-mapped at **32 MiB
  (`0x0200_0000`)** so the UEFI loader can `AllocateAddress` that exact physical base.
  On QEMU virt / UTM ARM64 RAM starts at **`0x4000_0000` (1 GiB)**; `0x0200_0000` is
  outside RAM or firmware/peripheral space, so fixed-address allocation fails or
  conflicts. An AArch64 linker script needs a base inside RAM clear of firmware, e.g.
  `0x4020_0000`, with the loader/kernel agreeing on the same load contract.
- `boot/kernel/src/arch.rs` is wholly x86-64: GDT/TSS/IST, 256-entry IDT, x86
  `ExceptionFrame` (`arch.rs:152`), 32 exception stubs + `iretq`, breakpoint selftest
  via `int3`, CPUID (`read_cpu_info`), EFER.NXE/RDMSR/WRMSR, CR0.WP and CR4 SMEP/SMAP.
  `boot/kernel/src/main.rs:160,180-201` runs `arch::run_breakpoint_selftest()` and
  prints `arch=x86_64`, `AUXOS_MACHINE` CPUID fields, and SMEP/SMAP/NX. AArch64 needs a 2 KiB-aligned
  `VBAR_EL1` vector table (EL1/EL0 sync/IRQ/FIQ/SError), ESR_EL1/FAR_EL1/ELR_EL1/SPSR_EL1
  parsing, MIDR_EL1/MPIDR_EL1 identification, and a `brk #0` selftest.
- UEFI on AArch64 may hand off with the MMU/caches in firmware-chosen state and
  identity mappings. The kernel cannot assume clean caches, a disabled MMU, or that
  firmware page tables cover the new kernel/MMIO/framebuffer. Early boot must define
  cache maintenance (`dc civac`/`ic iallu` + `dsb`/`isb`) and either run briefly on
  firmware mappings for step 2 or install its own tables before touching new mappings.

### 1.4 Framebuffer, MMIO, and memory model

- `boot/kernel/src/memory.rs:15,18,20` assumes one 4 GiB direct map at
  `0xFFFF_8000_0000_0000` over 2 MiB huge pages and reserves below 1 MiB legacy x86
  memory. `boot/kernel/src/paging.rs:17,263-300` hardcodes x86 4-level PML4/PDPT/PD/PT
  indices, 2 MiB direct-map leaves, and marks only `LAPIC_PHYS_BASE = 0xFEE0_0000`
  uncached.
- `boot/kernel/src/fb.rs:46-69` rejects any framebuffer whose base/end is above
  `memory::MAX_PHYS_BYTES` (4 GiB). The handoff `FramebufferInfo` has no cache/device
  attribute or MMIO-mapping request. On AArch64 QEMU/UTM GOP framebuffers and device
  BARs can live above 4 GiB or in MMIO windows disjoint from RAM; each must be mapped
  device/normal-non-cacheable explicitly rather than assumed to be inside a RAM direct
  map.
- `boot/kernel/src/uaccess.rs:1-33` uses x86 SMAP `stac`/`clac`; AArch64 user copies
  need PAN/PSTATE handling (`PAN`/`AT S1E1R` or controlled PAN windows) and the same
  validated user-range checks. `paging::write_cr3`/`invlpg`
  (`paging.rs:498-506,593-598`) become TTBR0/TTBR1 writes, ASID/TLBI maintenance, and
  `dsb ish`/`isb` barriers.

### 1.5 Interrupts, timer, and SMP

- `boot/kernel/src/timer.rs` is a local-APIC periodic timer (`MSR_APIC_BASE = 0x1B`,
  APIC MMIO at `0xFEE0_0000`, ICR IPIs) plus legacy 8259 PIC masking via ports
  `0x21`/`0xA1`. It has no GIC or generic-timer support.
- `boot/kernel/src/arch.rs:25-31` fixes vectors: timer 32, reschedule IPI 33, TLB
  shootdown IPI 34, syscall 128. AArch64 uses GIC SGIs/PPIs and EL1 generic timer
  interrupts (`CNTP_*` PPI 30 on GICv2/v3; `CNTV_*` if running virtualized), plus an
  EL1 exception vector interface; EOI goes to GIC (`EOIR`/`ICC_EOIR1_EL1`), not LAPIC.
- `boot/kernel/src/smp.rs` is x86-specific: parses ACPI MADT at fixed LAPIC base,
  copies a 16→32→64-bit real-mode trampoline to physical `0x8000`, and starts APs
  with INIT-SIPI-SIPI fixed-delivery IPIs (`0x0000_4500`/`0x0000_0608`,
  `smp.rs:23-24,140-209,512-610`). AArch64 must discover MPIDR affinities from
  DT (`/cpus`) or ACPI MADT GICC/GICR and bring APs up with **PSCI `CPU_ON`**
  (SMC/HVC conduit from the handoff/DT), passing entry point and `context_id`, then
  initialize each CPU's GIC interface/PPI, VBAR, TTBR/MAIR/TCR, and stack.
- Cross-core TLB shootdown (`TLBI VAE1` + SGI) and reschedule IPIs need a GIC SGI
  implementation instead of LAPIC ICR writes; the existing bounded spin/timeout model
  and `MAX_CPUS` scheduling contract can stay arch-neutral.

### 1.6 Syscalls, context switch, scheduler, and user blobs

- Syscalls are `int 0x80` (IDT vector 128, DPL=3; `arch.rs:25-31,502-503`) and
  `syscall.rs:185-193` reads `rax/rdi/rsi/rdx/r10` from the x86 frame. The runtime
  emits `int 0x80` via `runtime/auxos/std-shim/src/auxos_sys.rs:35-53`. AArch64 uses
  `svc #0` from EL0 (`ESR_EL1.EC = 0x15`), with a documented register convention
  (e.g. `x8` syscall number, `x0..x3` args, result in `x0`, matching a common
  `syscall_result(number, arg0..arg3)` layer) and an EL0-vector save/restore path.
- `boot/kernel/src/sched.rs:204-231` has x86 `auxos_switch_context` (callee-saved
  GPRs, `mov cr3, rdx`), `enter_user` uses `iretq` with x86 CS/DS selectors
  (`sched.rs:628-665`), and idle sleeps are `sti; hlt; cli` (`sched.rs:711,889`).
  AArch64 needs save/restore of `x19..x30`/SP/ELR/SPSR (and scheduler metadata),
  TTBR0 switch for per-process address spaces, `eret` to EL0 with `SPSR_EL1 = 0x0`
  (EL0t), `SP_EL0`, and `wfi` idle with IRQ unmasking.
- User ELFs are x86-only in three places: `boot/kernel/src/port_user.rs:244` requires
  ELF machine `62`; `runtime/auxos/user.ld` is fine (base `0x40000000`, page-aligned
  RX/R/RW sections), and although the AArch64 target spec scaffold
  `runtime/auxos/aarch64-auxos-user.json` now exists (see
  [AARCH64_TARGET.md](AARCH64_TARGET.md), unbuilt/unbooted),
  `runtime/auxos/tools/build_port.py:662-690` still hardcodes `x86_64-auxos-user`, and
  its `cfg_matches` (`build_port.py:99-107`) assumes `target_arch = "x86_64"` while
  filtering Rune crate target cfg sections.
- `runtime/auxos/src/main.rs:43-53` `_start` is x86 asm (`and rsp,-16; call
  auxos_port_main; ud2`). `runtime/auxos/std-shim/src/arch.rs` re-exports
  `core::arch::x86_64` and defines only `is_x86_feature_detected`; AArch64 needs a
  matching `aarch64` shim/feature macro (or cfg-gated equivalents) and an AArch64
  target JSON. All embedded blobs (`AUXOS_PORT_USER_ELF`, `AUXOS_SURFACE_USER_ELF`,
  `AUXOS_VM_USER_ELF`) are compiled for x86-64 today.

### 1.7 Storage, networking, and input devices

- `boot/kernel/src/block.rs:1-16,221-445` and `boot/kernel/src/net.rs:1-66` discover
  virtio through legacy PCI configuration mechanism #1 (`0xCF8`/`0xCFC`) and require a
  legacy **I/O BAR0** (device IDs `0x1001`/`0x1000`), using x86 `in`/`out`; modern
  `0x1042`/`0x1041` devices without a legacy I/O BAR are explicitly rejected
  (`block.rs:437`). AArch64 `virt` has no PCI I/O port space: PCIe config is **ECAM**
  MMIO (from ACPI MCFG/DT ranges), and virtio devices are virtio-mmio (QEMU virt slots
  around `0x0a000000`) or modern virtio-pci over ECAM with 64-bit MMIO BARs and
  `VIRTIO_F_VERSION_1` capability-based common/notify/device config. Both block and
  net need a modern transport; the x86 legacy path should remain behind cfg/transport
  selection.
- `boot/kernel/src/input.rs` and `mouse.rs` are i8042 PS/2 port drivers (`0x60`/`0x64`,
  scan-code set 1, auxiliary mouse). Native AArch64 QEMU/UTM has no i8042/PS/2. The
  preview input path must become a transport abstraction: keep PS/2 for x86, add
  **virtio-input** (`virtio-keyboard-device` / `virtio-mouse-device` or tablet,
  evdev key/button/relative/absolute events) and, if the UTM ARM64 profile exposes
  USB HID instead of virtio-input, a bounded USB HID path (verify UTM's actual device
  tree before committing). The protected approval band and polled `SYS_KEY_READ`/
  `SYS_MOUSE_READ` semantics should stay unchanged above the transport.
- `boot/kernel/src/fb.rs` presentation surface is portable in logic, but depends on
  the AArch64 framebuffer MMIO mapping described above and on the handoff descriptor.

### 1.8 Machine profiles, test harnesses, image packaging, and pins

- `boot/qemu/machine.json` is x86-only: `qemu-system-x86_64`, machine `q35`, CPU
  `qemu64,+smap,+smep`, x86 edk2 firmware (`edk2-x86_64-code.fd`,
  `edk2-i386-vars.fd`), `isa-debug-exit` at `0xf4` with x86 exit codes, and expected
  serial `arch=x86_64`. `boot/qemu/run_boot_test.py` and the sibling
  `run_{vm,smp,port,surface,caps,ipc}_test.py` harnesses build only the x86 targets
  (`run_vm_test.py` expects x86 fault markers such as `vec=14 err=0x5 cr2=...`, paging
  SMEP/SMAP/NX, and `AUXOS_MACHINE arch=x86_64`).
- `build/verify.py:1144-1383` (`execute_verify_boot`) runs fmt/clippy/tests only for
  `x86_64-unknown-uefi` and `x86_64-unknown-none`; there is no AArch64 build, clippy,
  QEMU run, or subcommand. `TASK_INPUTS["BOOT"]`/`["VM"]` only cover `boot/`, which is
  fine, but a future AArch64 verifier needs an explicit input set and isolated
  `target/verify-out/<TASK_ID>/` output.
- `build/vm_image.py:4-13,303,739` hardcodes `BOOTX64.EFI` for both FAT and ISO and
  documents/emits x86 names; its deterministic GPT/FAT32/El Torito tests
  (`build/tests/test_vm_image.py`) do not cover `BOOTAA64.EFI` or an architecture field
  in the report.
- `build/build_vm_preview.py:54-55,204-205,230-231` hardcodes loader/kernel relative paths and target
  triple directories (`x86_64-unknown-uefi/...`, `x86_64-unknown-none/...`).
- `build/pins.lock.json` pins only x86 QEMU binary/version/edk2 firmware hashes,
  `x86_64-unknown-uefi` as a required host target, and x86 handoff/build inputs; it has
  no `qemu-system-aarch64`, AArch64 edk2 firmware/vars hashes, or
  `aarch64-unknown-uefi` target pin. `external_crates_allowed` is 0 and offline builds
  must stay dependency-free.
- ADR-0064's migration trigger explicitly anticipates a future AArch64 port adding a
  native UTM profile while keeping the x86-64 UTM-emulation path documented. A new ADR
  should be added before implementation (out of scope for this notes-only file).

## 2. Staged implementation plan (x86-64 VM preview green at every step)

Each step ends with the existing x86 gates green:
`python3 -B build/build_vm_preview.py --out-dir target/vm-preview`,
`python3 -B build/tests/test_vm_image.py`,
`python3 -B verify/vm_preview/tests/test_drill.py`,
`python3 -B verify/vm_preview/tests/test_new_ui.py`,
`python3 -B build/verify.py verify-boot` and
`python3 -B build/verify.py verify-vm` (plus `verify-smp`, `verify-port`,
`verify-surface` when touched). Never edit `planning/`; all logs/reports go under
`target/verify-out/<TASK_ID>/`.

### Step 0 — HAL/architecture module extraction behind cfg gates with pure interfaces

Goal: make architecture boundaries explicit without changing x86 behavior or output.

- Split `boot/kernel/src/arch.rs` into `arch/mod.rs` (portable contract) plus
  `arch/x86_64/` (current GDT/TSS/IDT/CPU code moved verbatim) and
  `arch/aarch64/` (compiled only under `cfg(target_arch = "aarch64")`). Keep the
  contract small and pure where possible:
  - `arch::init()`, `arch::cpu_info()`, `arch::breakpoint_selftest()`,
    `arch::exit_machine(code)`/`halt_forever()`;
  - exception delivery: an arch-neutral `TrapFrame` view or `TrapEvent { kind, vector/ec,
    address, error }` consumed by `sched`/`syscall`, with arch assembly owning the raw
    register save area;
  - `arch::switch_context(old, new, address_space, signal)` and
    `arch::enter_user(entry, stack)` as the only assembly context boundary;
  - `arch::timer` / interrupt controller contract (init BSP/AP, arm periodic tick,
    EOI, send IPI/SGI, current CPU id);
  - memory backend contract (`address_space` create/map/switch/destroy, direct-map
    `phys_to_virt`, device MMIO map) with x86 PML4 implementation unchanged.
- Move port I/O and MMIO register access into `boot/kernel/src/io.rs` (or
  `arch/io.rs`) so no core module contains inline `in`/`out`/MSR/CR asm. Move
  `serial.rs` behind a `serial` interface with an x86 16550 IoPort backend and an
  AArch64 PL011/mmio16550 backend selected at build time or runtime from handoff.
- Add `cfg(target_arch = "x86_64")`/`cfg(target_arch = "aarch64")` gates only around
  arch-specific implementations; avoid dead stubs in the production x86 graph.
- Add host-side unit tests for pure helpers (handoff validation, ELF parsing with
  arch parameter, syscall policy) and keep kernel self-test evidence byte-identical on
  x86.

Exit gate: x86 `verify-boot`, `verify-vm`, `verify-port`, `verify-surface`, `verify-smp`
green with unchanged serial markers and hashes; `cargo clippy` x86 zero warnings; no
behavior change in `boot/qemu/run_*_test.py`.

### Step 1 — Handoff ABI v2 and loader (x86 still boots through v2)

Goal: define a single versioned handoff that can describe both architectures and
platform devices.

- Extend `boot/handoff/src/lib.rs`:
  - Bump to `BOOT_HANDOFF_ABI_VERSION = 2` (or keep explicit v1 compatibility and
    have the loader emit v2; simplest is a lockstep v2 with retained v1 struct/decoder
    only if needed for fixtures). Add `arch_raw` (`X86_64 = 1`, `AARCH64 = 2`), boot
    protocol/entry mode, exception level, PSCI conduit + function IDs, GIC version and
    distributor/redistributor/CPU-interface bases, timer frequency/PPI/SGI numbers,
    UART kind/base/clock/width/reg-shift, DTB/FDT base+size (plus `HAS_DTB` flag),
    page size/granule, and a bounded platform-info block with zeroed reserved fields.
    Add flags (`HAS_DTB`, `HAS_GIC`, `HAS_PSCI`, `HAS_TIMER`, `HAS_UART`) to
    `HANDOFF_KNOWN_FLAGS`; reject unknown/arch-inconsistent combinations. Keep
    `MemoryRegion`/`FramebufferInfo` wire sizes stable or version them explicitly.
  - Update `size_of`/`align_of` compile-time asserts, measurement domain
    (`AUXOS-BOOT-MEASUREMENT-V2\0` or include new fields in both header/measurement
    hashes), and validation (arch-specific required fields, DTB bounds/alignment,
    GIC/PSCI/UART invariants, 4 KiB page-size pin or explicit granule check).
  - Extend `/tests` with x86 and AArch64 fixtures, negative cases for every new field,
    and stable checksum vectors.
- Update `boot/uefi-loader`:
  - `main.rs` writes v2 handoff with `arch_raw` from cfg, discovers firmware config
    tables: ACPI RSDP (existing) and `EFI_FDT_TABLE_GUID` FDT blob on AArch64/DT boots;
    copy the FDT into loader-owned pages before `ExitBootServices` and record its
    physical range in the memory map/handoff (or keep it as reserved/ACPI-reclaimable
    only if firmware guarantees it; copying is safer). Read GOP framebuffer as today.
  - Add `boot/uefi-loader/src/arch.rs` for entry transfer: x86 `cli; jmp` with `rdi`,
    AArch64 `msr daifset, #0xf`, DSB/ISB, branch with `x0 = handoff_addr`; cache
    clean/invalidate the loaded kernel segments and handoff on AArch64 before transfer.
  - `elf.rs` takes an expected machine (`EM_X86_64` on x86 loader, `EM_AARCH64 = 183`
    on AArch64 loader) and keeps all existing layout/measurement checks; fail with
    `elf_not_matching_arch_exec`.
  - `uefi.rs` recompiles under `aarch64-unknown-uefi`; keep load path
    `\EFI\AUXOS\KERNEL.ELF`. Loader abort/serial diagnostics use UEFI ConOut or an
    arch-selected early UART (x86 COM1, AArch64 PL011/mmio UART selected from config
    table/FDT or a build-time diagnostic default) rather than port `0x3F8`.
  - Keep malformed-handoff test feature and fault fixtures working; add AArch64
    variants (bad arch, mismatched arch, missing DTB/GIC/PSCI/timer/UART, bad FDT
    bounds).
- Update `boot/kernel/src/main.rs` to validate v2, print
  `AUXOS_BOOT_RECORD ... arch=x86_64` (x86 output unchanged except ABI version/marker
  fixtures updated intentionally), and consume new fields on AArch64 only.

Exit gate: x86 `verify-boot`, `verify-vm`, `verify-smp` green with v2 handoff; host
handoff tests cover both architectures; loader clippy passes on `x86_64-unknown-uefi`
(and, once pinned, `aarch64-unknown-uefi`).

### Step 2 — Minimal AArch64 kernel boot to serial

Goal: first native AArch64 boot under QEMU `virt` (and later UTM) printing handoff
and layout evidence, without MMU/GIC/SMP yet.

- Add `boot/kernel/linker-aarch64.ld` (base in RAM, e.g. `0x4020_0000`, same W^X
  PHDR layout and symbols `__kernel_start`…`__stack_top`); update `build.rs` to select
  the linker script from `CARGO_CFG_TARGET_ARCH`. Keep `linker.ld` unchanged for x86.
- Add AArch64 entry asm (in `arch/aarch64/entry.rs` or `main.rs` cfg): mask `DAIF`,
  preserve handoff pointer, set SP to `__stack_top` (16-byte aligned), clear BSS with
  `stp xzr,xzr`, call `kernel_main`, halt.
- Build with `cargo +nightly -Z build-std=core,compiler_builtins ... --target
  aarch64-unknown-none` (or a pinned custom JSON); add clippy/fmt entries later.
- Implement early serial (`serial/pl011.rs` + mmio 16550 from handoff descriptor),
  using the handoff UART base (default QEMU virt PL011 `0x09000000`) and correct
  MMIO access width. Define exit behavior: QEMU semihosting only when enabled for
  tests, otherwise PSCI `SYSTEM_OFF`/`WFI` halt, with serial markers as authoritative
  evidence (no `isa-debug-exit` assumption).
- Minimal boot path validates v2 handoff, checks kernel loaded hash, prints
  `AUXOS_BOOT_RECORD arch=aarch64`, `AUXOS_MACHINE arch=aarch64 midr=...`,
  `AUXOS_KERNEL_LAYOUT`, `AUXOS_HANDOFF`, memory regions, and a new
  `AUXOS_AARCH64_EARLY status=ok` marker; x86 path and markers unchanged. Skip GDT/
  IDT/CPUID/SMAP selftests on AArch64 and replace them with arch-appropriate minimal
  checks (VBAR install later in step 5; early traps print ESR/FAR/ELR/SPSR if needed).
- Create initial `boot/qemu/machine-aarch64.json` profile (QEMU `virt`, pinned
  qemu-system-aarch64, AArch64 edk2 firmware, PL011 serial, memory/smp settings) and
  a minimal `run_boot_test_aarch64.py` (or arch-parameterized harness) that builds and
  boots this image under QEMU with a timeout, captures serial, and asserts markers.

Exit gate: x86 gates green; AArch64 QEMU cold boot reaches `AUXOS_AARCH64_EARLY
status=ok` deterministically twice, with pinned firmware and report under
`target/verify-out/<TASK_ID>/`.

### Step 3 — MMU and paging

Goal: own AArch64 page tables with W^X, user isolation, and device mappings.

- Add AArch64 paging backend in `arch/aarch64/paging.rs` (or `paging/aarch64.rs`)
  implementing the step 0 contract:
  - 4 KiB granule, 4-level/48-bit VA layout with `TTBR0_EL1` for user low addresses
    and `TTBR1_EL1` for kernel/direct map; separate ASIDs per process; `MAIR_EL1`
    entries for Device-nGnRnE (GIC, PL011, PCIe ECAM, virtio-mmio), Normal WB
    cacheable (RAM/direct map), Normal non-cacheable/WT for framebuffer if required;
    `TCR_EL1` sizes/attributes, `SCTLR_EL1` M/C/I/WXN clear, `T0SZ/T1SZ`.
  - Kernel section mappings with exact permissions: `.text` RX (PXN=0, UXN=1),
    `.rodata` R-NX, `.data/.bss/stack` RW-NX, stack guard left unmapped; direct map
    normal WB supervisor-only; explicit `map_device_region()` for GIC/UART/ECAM/
    virtio/framebuffer, rejecting overlaps with RAM/usable memory; physical window
    sized from the memory map (not hardcoded 4 GiB) with a clear upper bound.
  - `phys_to_virt` switches from identity to TTBR1 direct map after activation;
    `create_user_space`, `map_user_page`, `destroy_user_space`, `lookup_user_leaf`
    preserve ELF W^X and user/supervisor isolation with AArch64 AP/UXN/PXN bits;
    `install_kernel_space` performs `dsb ish; isb; msr ttbr0/ttbr1/mair/tcr/sctlr;
    tlbi vmalle1; dsb ish; isb`.
  - User-access helpers: implement PAN-safe copy windows (or documented PAN
    disable/restore) and `DC ZVA`/explicit zeroing for frame zeroing with correct
    cache maintenance; memory allocator `MAX_PHYS_BYTES` becomes configurable from
    the handoff/memory map, `LOW_MEMORY_RESERVED` becomes arch-neutral (1 MiB is
    harmless on virt but not required).
- Extend `paging` selftests with AArch64 equivalents: text/rodata/data permissions,
  guard unmapped, direct-map attributes, device MMIO mapping, user page
  execute/read/write isolation, teardown accounting; keep an x86 LAPIC-specific test
  behind cfg and substitute a portable device-mapping test on AArch64.
- `fb.rs` maps/uses the handoff framebuffer through the new device/framebuffer
  mapping path instead of assuming `< 4 GiB` direct-map coverage.

Exit gate: AArch64 boot installs kernel space and passes paging selftest plus
`AUXOS_AARCH64_MMU status=pass`; x86 `verify-vm` paging selftest markers unchanged;
QEMU cold boot twice identical.

### Step 4 — Timer, GIC, PSCI, and SMP

Goal: preemptive ticking and multi-core bring-up on AArch64 using GIC + generic timer
+ PSCI.

- Implement `arch/aarch64/gic.rs`: GICv2 MMIO distributor/CPU interface first (QEMU
  `virt` default) and GICv3 redistributor + `ICC_*_EL1` system-register interface
  selected from handoff/DT; per-CPU init, priority/PMR, enable timer PPI and SGIs,
  acknowledge/EOI (`IAR`/`EOIR` or `ICC_IAR1_EL1`/`ICC_EOIR1_EL1`), bounded timeout
  error handling. Reject unsupported GIC version with structured reason rather than
  guessing.
- Implement generic timer: read `CNTFRQ_EL0` (validate against handoff
  `timer_frequency_hz`), program EL1 physical timer (`CNTP_CTL_EL0`/`CNTP_TVAL_EL0`/
  `CNTP_CVAL_EL0`, PPI 30) or virtual timer if appropriate; calibrate ~1 ms tick
  using counter frequency (not the x86 fixed LAPIC count); maintain `TICKS`/
  `monotonic_ns` API and `sleep_ms` with `wfi`; handle EL2 entry by dropping to EL1
  with documented `HCR_EL2`/`CNTHCTL_EL2`/`CNTVOFF_EL2` setup or rejecting unsupported
  EL2 state explicitly.
- Implement PSCI platform layer: dispatch `PSCI_VERSION`, `SYSTEM_OFF`,
  `CPU_ON`, `CPU_OFF`, `AFFINITY_INFO` via SMC or HVC from handoff, with validated
  conduit and return-code checks; add `arch/aarch64/psci.rs`.
- Rework `smp.rs` into a portable core (CPU discovery table + scheduler/IPI/TLB
  protocol) with x86 backend (ACPI MADT + INIT-SIPI-SIPI trampoline) and AArch64
  backend (DT `/cpus`/ACPI MADT MPIDR discovery + PSCI `CPU_ON(target_cpu,
  entry, context_id)`), per-CPU stacks, VBAR/TTBR/GIC CPU init on AP entry,
  SGI-based reschedule and TLB shootdown (`TLBI VAE1`/`TLBI VMALLE1` with DSB/ISB
  and acknowledgment). Keep the existing x86 low-trampoline mapping logic x86-only.
- Selftests: timer preemption, EOI, SGI/IPI round trip, AP online/affinity/TLB
  shootdown, bounded timeout paths; emit `AUXOS_AARCH64_TIMER`, `AUXOS_AARCH64_GIC`,
  `AUXOS_AARCH64_SMP` evidence; x86 SMP harness markers stay unchanged.

Exit gate: AArch64 QEMU boot with `smp=1` and a multi-core profile reaches timer
preemption and SMP selftests deterministically; x86 `verify-smp` and `verify-vm`
green.

### Step 5 — Syscalls, scheduler, context switch, and user test

Goal: unprivileged EL0 user process with syscalls, faults, preemption, and reclamation.

- Implement AArch64 exception vectors (`VBAR_EL1`, 2 KiB aligned): EL1h/EL0 sync,
  IRQ, FIQ, SError; save/restore full integer frame including `x0..x30`, `SP_EL0`,
  `ELR_EL1`, `SPSR_EL1`; decode ESR_EL1 (EC `0x15` SVC64, `0x20` instruction abort,
  `0x24` data abort) and FAR_EL1 for user faults; route IRQ to GIC/timer/scheduler;
  route SVC to a portable syscall dispatcher.
- Define the AArch64 syscall ABI consistently (recommend `x8` = syscall number,
  `x0..x3` = arguments, `x0` = result, same syscall numbers/semantics as x86) and
  keep `syscall.rs` policy logic arch-neutral. Update fault records/evidence so user
  data/instruction faults terminate only the faulting process and account frames;
  marker fields become arch-appropriate (`ec/fsc/far`) while x86 `vec/err/cr2` output
  remains unchanged on x86.
- Implement AArch64 context switch: save/restore `x19..x30`, `SP`/saved kernel SP,
  `ELR_EL1`/`SPSR_EL1` for new user threads, switch `TTBR0_EL1` with ASID/TLBI
  maintenance, return to kernel stack; `enter_user` sets `SPSR_EL1=EL0t`, `ELR_EL1=
  entry`, `SP_EL0=user_rsp`, clears registers, `eret`; idle uses `wfi` with IRQs
  enabled. Replace `sti/hlt/cli` asm in sched/sleep with arch calls.
- Port `port_user.rs` ELF loader: accept `EM_AARCH64 = 183` on AArch64 (and reject
  mismatch), keep W^X/page-alignment/overlap/entry checks and `PORT_IMAGE_START =
  0x40000000` layout; ensure user page mappings use AArch64 permissions. Build a
  minimal AArch64 test user ELF (PORT runtime or a small dedicated arch test blob)
  and run a user-mode selftest with `SYS_LOG`/`SYS_EXIT`/`SYS_MAP_ANON`/`SYS_WAIT`,
  spawn denial, user fault containment, process zero checks, and frame reclamation.
- Keep `runtime/auxos` full desktop port for step 7; at step 5 validate with a
  minimal freestanding AArch64 user binary or the existing test ELF path.

Exit gate: AArch64 QEMU boot reaches `AUXOS_BOOT_READY status=ok` and passes a user
ring (EL0) syscall/fault/reclaim selftest deterministically twice; x86 `verify-vm`,
`verify-port`, `verify-surface` green unchanged.

### Step 6 — Virtio-mmio/PCIe ECAM, modern virtio, virtio-input, and storage

Goal: VM preview devices on AArch64 without legacy x86 I/O ports.

- Add a transport abstraction for virtio (common queue/feature/status logic shared
  between transports):
  - `virtio-mmio` transport for QEMU `virt` slots (`0x0a000000` region, stride 0x200,
    discover from DT/ACPI or bounded scan with version check), modern virtio 1.0
    (`VIRTIO_F_VERSION_1`), 4 KiB device config/queue PFN split.
  - `virtio-pci` modern transport over PCIe **ECAM** MMIO: parse ACPI MCFG or DT
    `pci` ranges, enumerate bus/dev/fn via ECAM (no `0xCF8/0xCFC`), find vendor
    `0x1AF4` modern IDs (`0x1042` block, `0x1041` net, `0x1052` input), parse PCI
    capabilities for common/notify/device config, map 64-bit BARs uncached, enable
    memory space + bus mastering, negotiate modern features and queue addresses
    (32/64-bit DMA-safe host physical addresses; no IOMMU/SMMU in v1 profile).
  - Preserve existing legacy x86 PCI I/O BAR path behind `cfg(target_arch =
    "x86_64")`/transport selection so x86 QEMU/UTM behavior and evidence stay
    unchanged.
- Port `block.rs` to the shared virtio queue/transport (modern `virtio-blk`), keep
  AuxFS single-outstanding 512-byte request semantics and deterministic timeouts;
  verify raw GPT image AuxFS mount and persistence on AArch64 QEMU.
- Port `net.rs` only to the same modern transport boundary if/when network wiring is
  enabled; keep it rejected/absent otherwise as today (no claim of network support in
  VM preview).
- Add virtio-input driver (`virtio-input` event queue, device config selectors,
  evdev key codes mapping to existing `KEY_UP/DOWN/LEFT/RIGHT`/ASCII/F1-F8/mouse
  buttons/relative and absolute axes). Refactor `input.rs`/`mouse.rs` into a
  transport-neutral input event layer with x86 i8042 PS/2 and AArch64 virtio-input
  backends; probe DT/PCIe for keyboard/mouse/tablet and degrade gracefully with
  `AUXOS_VM_MOUSE status=unavailable reason=...` if absent. If the UTM ARM64
  profile exposes USB HID rather than virtio-input, add a bounded USB HID/xHCI
  transport only behind the same event interface and document the UTM device facts
  observed from its DTB.
- Keep framebuffer presentation (`fb.rs`) transport-neutral; AArch64 GOP/ramfb
  framebuffer mapping uses step 3 device mapping and the handoff descriptor.

Exit gate: AArch64 QEMU boots the desktop preview (or headless VM evidence) with
`AUXOS_VM_STORAGE status=present` on raw image and keyboard/mouse markers; x86
`verify-vm`, `verify-port`, `verify-surface` green, image tests pass.

### Step 7 — Runtime target and build_port AArch64 support

Goal: unprivileged Rune desktop/user runtime ELF builds for AArch64 offline.

- The target spec scaffold `runtime/auxos/aarch64-auxos-user.json` already exists
  (mirrors the x86 custom target: `arch: "aarch64"`, LLVM target
  `aarch64-unknown-none`, derived data layout, `panic-strategy: abort`, static non-PIE,
  `linker: rust-lld`, `stack-probes: none`, no external crates; documented in
  [AARCH64_TARGET.md](AARCH64_TARGET.md)). It has not been used to build a user ELF;
  keep `runtime/auxos/user.ld` (same `0x40000000` VA slot) unless a true AArch64
  relocation need appears, and land the remaining Step 7 build_port/cfg/_start/syscall/
  std-shim work below.
- Update `runtime/auxos/tools/build_port.py`: add `--arch`/target selection
  (default `x86_64` unchanged), choose target JSON/linker/target triple/ELF path from
  arch, update `cfg_matches` to evaluate `target_arch = "aarch64"` cfg sections
  correctly (not hardcoded x86), keep pinned Rune/bytemuck tree hashes and offline
  staging behavior, and record target/arch/ELF machine in `port-build.json`.
- Update `runtime/auxos/src/main.rs` `_start` with cfg: AArch64 align `sp` to 16,
  zero frame pointer optional, `bl auxos_port_main`, `brk #0`/halt. Update
  `runtime/auxos/std-shim/src/auxos_sys.rs` with `svc #0` AArch64 path using the
  shared register convention and keep x86 `int 0x80` path unchanged. Update
  `std-shim/src/arch.rs` with cfg-gated `aarch64` module/feature macro (and any
  `is_x86_feature_detected` call sites used by Rune crates); audit Rune vendor crates
  for unguarded x86-only cfg/asm/intrinsics and record required no_std patches.
- Update `runtime/auxos/tools/build_port.py`/`runtime/auxos/src/vm_*` only where
  arch assumptions exist; the desktop logic (640×400 frame, syscalls) stays shared.
- Build all three runtime ELFs (`auxos-port-runtime`, `auxos-vm-desktop`,
  `auxos-surface`/`SURFACE` as present) for both targets; verify ELF headers
  (machine `EM_AARCH64`, entry/segments) via a host test.

Exit gate: both x86 and AArch64 runtime ELFs build offline from the same pinned
inputs; x86 VM preview artifacts and hash reproducibility unchanged; AArch64 ELF
loads/runs on QEMU via step 5 loader.

### Step 8 — Image `BOOTAA64.EFI`, machine profile, and QEMU/UTM drill

Goal: bootable AArch64 UEFI raw/ISO deliverables and verified emulated/virtualized
evidence.

- Update `build/vm_image.py` with an explicit architecture/boot-name option
  (default x86 unchanged): ESP path `/EFI/BOOT/BOOTAA64.EFI` and ISO9660 path
  `BOOTAA64.EFI;1` for AArch64, `/EFI/AUXOS/KERNEL.ELF` unchanged, GPT/FAT32/El
  Torito layout deterministic, report adds `arch` and loader boot path. Add
  `build/tests/test_vm_image.py` cases for `BOOTAA64.EFI`, deterministic rebuilds,
  FAT 8.3 name handling, ISO directory entries, and overlap/geometry validation.
- Update `build/build_vm_preview.py` to accept `--arch {x86_64,aarch64}` (default
  x86 current paths/output names) and select loader/kernel target directories,
  features, embedded ELF env (`AUXOS_VM_USER_ELF` built for matching arch), loader/
  kernel linker scripts, and image boot name; keep x86 artifact structure and reports
  byte-compatible by default.
- Add `boot/qemu/machine-aarch64.json` (and document separate `qemu-aarch64-virt`
  TCG vs `utm-aarch64` profile fields): `qemu-system-aarch64`, `-machine virt`,
  CPU/GIC version, memory/smp, pinned AArch64 edk2 code/vars firmware, PL011 serial
  stdio, semihosting/PSCI exit policy, timeout, and UTM notes (native Hypervisor.framework
  ARM64 virtualization, UEFI boot, raw GPT image as writable virtio drive, serial
  console, device model inspection via DTB; no emulated x86 `isa-debug-exit`).
- Add/parameterize a QEMU AArch64 harness (`boot/qemu/run_boot_test_aarch64.py` or
  profile-driven shared helper) that verifies pinned firmware hashes, builds loader
  (`aarch64-unknown-uefi`) + kernel (`aarch64-unknown-none`), runs two cold boots,
  checks production isolation (no test-only fault scaffolding), captures serial, and
  asserts arch-specific expected markers:
  - `AUXOS_BOOT_RECORD version=2 arch=aarch64`, `AUXOS_MACHINE arch=aarch64 ...`,
    handoff ABI/EL/PSCI/GIC/timer/UART/DTB fields, memory map, measurement;
  - `AUXOS_AARCH64_MMU/TIMER/GIC/SMP` selftests, `AUXOS_BOOT_READY status=ok`,
    VM paging/frames/user fault/reclaim/preemption markers;
  - preview markers for storage/input/framebuffer as applicable; no `AUXOS_PANIC`,
    `AUXOS_VM_FAIL`, `AUXOS_HANDOFF_REJECTED`, `AUXOS_VM_PREVIEW_FAIL`.
  - Determinism: serial evidence identical across two cold boots; reports label
    `environment: "qemu-emulated-aarch64"` (and UTM reports
    `"utm-virtualized-aarch64"`), never `physical`.
- Add UTM ARM64 drill documentation/checklist: build image, create native ARM64 VM
  with UEFI boot, attach raw image writable (virtio), boot to serial/desktop,
  verify keyboard/mouse/storage, record UTM/QEMU/firmware versions and DTB device
  inventory; do not claim physical qualification.
- Optionally extend `verify/vm_preview/drill.py` with an arch/profile option for
  framebuffer screendump and key injection on QEMU AArch64; keep x86 drill default
  and expected counts unchanged.

Exit gate: QEMU AArch64 two cold boots pass deterministic markers and image test
suite includes AArch64; UTM ARM64 manual/scripted drill produces a report under
`target/verify-out/<TASK_ID>/utm-aarch64/` with honest environment labeling; x86
`verify-vm` and `verify-boot` remain green.

### Step 9 — Pins, toolchain, and verification wiring

Goal: reproducible pin gate for both architectures without weakening x86 gates.

- Extend `build/pins.lock.json` (and `build/verify.py` validation/tests) with:
  - `required_targets` additions: `aarch64-unknown-uefi` for `rust_host` (stable
    UEFI loader) and any required AArch64 kernel target/component (nightly
    `rust-src` for `aarch64-unknown-none` build-std); keep existing x86 targets.
  - pinned `qemu-system-aarch64` binary path/version and AArch64 edk2 code/vars
    file hashes (record actual Homebrew/Boat paths; if absent on a host, fail with an
    explicit pin error rather than silently skipping — or mark AArch64 pin section
    host-gated only if that is the existing pin policy, documented).
  - AArch64 machine profile/build input references if hashed; keep
    `external_crates_allowed: 0` and offline lockfile hash semantics.
  - Update `check_pins` validation schema (additive fields or schema version bump;
    keep old manifest layout accepted if already released) and pin-gate tests.
- Add `build/verify.py` AArch64 verification command(s), e.g. `verify-aarch64-boot`
  (loader fmt/clippy `aarch64-unknown-uefi`, kernel clippy `aarch64-unknown-none`,
  handoff tests, AArch64 QEMU harness) and `verify-aarch64-vm` (runtime ELF build,
  image `BOOTAA64`, VM harness/drill), writing isolated reports under
  `target/verify-out/AARCH64_*/`. Keep `verify-boot`/`verify-vm` x86 contracts
  unchanged; do not add AArch64 requirements to existing x86 task gates unless the
  task explicitly expands scope.
- Update `TASK_INPUTS`/`BASE_BUILD_INPUTS` cleanly for new inputs (`boot`, `runtime/
  auxos`, `build`, pins) without editing planning inputs.
- Add a new ADR (e.g. `docs/adr/ADR-0065-aarch64-qemu-virt-utm-port.md`) with
  Problem/Decision/Rejected Alternatives/Invariant/Verification Method/Migration
  Trigger before merging implementation; update `docs/VM_*` docs to point to this
  track while preserving ADR-0064 scope.
- Record toolchain/firmware/QEMU/UTM versions and hashes in AArch64 reports.

Exit gate: `check-pins` validates both architecture pins; `verify-aarch64-boot` and
`verify-aarch64-vm` pass from clean offline builds; existing `verify-boot`,
`verify-vm`, `verify-base`, `verify-port`, `verify-surface`, `verify-smp` remain green;
x86 VM preview build and drill unit tests unchanged.

## 3. Concrete file-by-file touch list

Existing files to modify (all changes gated by `cfg(target_arch)`/profile options so
x86 defaults are byte/behavior compatible):

| Path | Planned change |
| --- | --- |
| `boot/handoff/src/lib.rs` | ABI v2 struct/flags/fields (arch, EL, PSCI, GIC, timer, UART, DTB/FDT, page size), validation/checksums/measurement domain, dual-arch fixtures/tests |
| `boot/uefi-loader/src/main.rs` | v2 handoff writer, FDT config-table discovery/copy, arch entry transfer, arch serial/exit, framebuffer/GOP discovery retained |
| `boot/uefi-loader/src/elf.rs` | Arch-selected ELF machine check (`EM_X86_64` / `EM_AARCH64`), retain layout/immutable-span checks |
| `boot/uefi-loader/src/uefi.rs` | Re-verify UEFI ABI layout/offsets under `aarch64-unknown-uefi`; add FDT config-table GUID and any needed boot services wrappers |
| `boot/uefi-loader/Cargo.toml` | If needed, target-independent build; no external deps |
| `boot/kernel/build.rs` | Select linker script by target arch (`linker.ld` x86, `linker-aarch64.ld` AArch64) |
| `boot/kernel/linker.ld` | Keep x86 layout (`0x0200_0000`) unchanged |
| `boot/kernel/src/main.rs` | Arch entry cfg, arch init/serial/exit, v2 handoff reporting, AArch64 marker/selftest guards, keep x86 boot sequence/markers |
| `boot/kernel/src/arch.rs` (split) | Keep x86 code moved to `arch/x86_64/`; add `arch/mod.rs` contract and `arch/aarch64/` modules (entry, vectors/traps, CPU info, GIC, generic timer, PSCI, context switch) |
| `boot/kernel/src/paging.rs` | Extract portable address-space API; x86 backend preserves PML4/direct-map/LAPIC behavior; wire AArch64 MMU backend and device mapping |
| `boot/kernel/src/memory.rs` | Configurable physical window/page size from handoff, arch-neutral low-memory reservation, direct-map activation |
| `boot/kernel/src/timer.rs` | Extract timer/EOI/IPI contract; x86 LAPIC implementation moved/gated; AArch64 generic timer + GIC hookup |
| `boot/kernel/src/smp.rs` | Split portable CPU discovery/sync from x86 MADT/INIT-SIPI/trampoline; AArch64 DT/ACPI MPIDR + PSCI CPU_ON + SGI TLB/reschedule |
| `boot/kernel/src/serial.rs` | Serial trait/macros; x86 16550 I/O backend; AArch64 PL011/mmio16550 backend; portable exit/halt |
| `boot/kernel/src/syscall.rs` | Arch-neutral syscall result dispatch; AArch64 SVC frame/register convention; keep x86 frame semantics |
| `boot/kernel/src/sched.rs` | Arch context-switch/enter-user/idle hooks, TTBR0 switch, AArch64 user fault record mapping, scheduler logic unchanged |
| `boot/kernel/src/uaccess.rs` | PAN-safe AArch64 copy path; keep x86 STAC/CLAC path unchanged; validate range logic shared |
| `boot/kernel/src/port_user.rs` | Accept arch-matching ELF machine (`62`/`183`), retain W^X/user-slot checks, embed per-arch blobs |
| `boot/kernel/src/layout.rs` | Keep linker symbol layout contract shared; verify AArch64 linker symbols match selftests |
| `boot/kernel/src/fb.rs` | Use mapped framebuffer/device API instead of `<4 GiB` direct-map assumption; keep pixel scaling/approval-safe presentation |
| `boot/kernel/src/input.rs`, `mouse.rs` | Refactor to event interface; retain i8042 PS/2 backend; add virtio-input (and USB HID if UTM requires) backend |
| `boot/kernel/src/block.rs` | Shared virtio modern queue logic; keep legacy PCI I/O BAR x86 path; add virtio-mmio/modern virtio-pci ECAM transport; AuxFS semantics unchanged |
| `boot/kernel/src/net.rs` | Move legacy I/O BAR path behind x86 transport; add modern transport boundary (network remains unwired/unsupported in preview) |
| `boot/kernel/src/caps.rs`, `ipc.rs`, `process.rs`, `sync.rs`, `uaccess.rs`, `vm.rs`, `user_blob.rs`, `layout.rs` | Audit for x86 assumptions; most are portable, keep syscall/fault ABI hooks arch-neutral |
| `runtime/auxos/src/main.rs` | `_start` cfg for AArch64 (`and sp`/`bl`/`brk`); shared runtime logic unchanged |
| `runtime/auxos/std-shim/src/auxos_sys.rs` | `svc #0` AArch64 syscall path matching common register ABI; x86 `int 0x80` unchanged |
| `runtime/auxos/std-shim/src/arch.rs` | Cfg-gated AArch64 re-export/feature macro; audit `is_x86_feature_detected` users |
| `runtime/auxos/tools/build_port.py` | `--arch`/target selection, target JSON/linker/triple/ELF path, cfg_matches AArch64 correctness, report target/arch |
| `runtime/auxos/user.ld` | No change expected (shared 0x40000000 slot); revisit only if AArch64 linker relocation requires |
| `build/vm_image.py` | `BOOTAA64.EFI`/arch option in FAT32 ESP and ISO, report arch metadata; x86 default output unchanged |
| `build/build_vm_preview.py` | `--arch` selection, target relative paths, embedded ELF env, loader/kernel build commands, report arch; x86 default unchanged |
| `build/pins.lock.json` | Add AArch64 target pins, qemu-system-aarch64 version/path, aarch64 edk2 firmware hashes, machine/profile inputs |
| `build/verify.py` | Validate additive pins, AArch64 fmt/clippy/build/QEMU verification subcommands and reports; keep existing x86 gates |
| `boot/qemu/run_boot_test.py` and `run_{vm,smp,port,surface,caps,ipc}_test.py` | Parameterize shared QEMU helpers by machine profile/arch expected markers; keep x86 defaults and expected serial lines intact |
| `build/tests/test_vm_image.py` | Add AArch64 `BOOTAA64.EFI`/report/determinism tests |
| `verify/vm_preview/drill.py` (optional) | Arch/profile option for AArch64 screendump/keys; x86 defaults unchanged |
| `docs/VM_PREVIEW.md`, `docs/VM_TESTING.md`, `docs/VM_ROADMAP.md`, `docs/VERIFICATION_MATRIX.md` | Update cross-references once implementation/evidence lands (not changed by this notes-only task) |

New files to add:

- `boot/kernel/linker-aarch64.ld`
- `boot/kernel/src/arch/mod.rs` and `arch/x86_64/*`, `arch/aarch64/*` (entry, trap/vector,
  gic, timer, psci, paging, uart) if splitting files rather than cfg-inline
- `boot/kernel/src/virtio/` (or equivalent shared queue/transport modules) and
  `boot/kernel/src/input/` backends
- `boot/uefi-loader/src/arch.rs` (entry transfer/cache maintenance) and optional
  `boot/uefi-loader/src/fdt.rs` (FDT bounds/prop parsing if needed)
- `boot/qemu/machine-aarch64.json`
- `boot/qemu/run_boot_test_aarch64.py` (or shared profile runner) and AArch64 VM test
  harness/drill entry
- `docs/adr/ADR-0065-aarch64-qemu-virt-utm-port.md` (follow-up ADR)
- AArch64 verification tests/fixtures under `build/tests/` or dedicated harness path
  (reports always under `target/verify-out/`)

Do not touch: `planning/` verbatim handoff files, `planning/state.json`, or existing
x86 machine/profile contracts in ways that break current evidence.

## 4. Test and evidence requirements

All evidence must be produced from clean revisions with pinned inputs and stored under
`target/verify-out/<TASK_ID>/` (or the existing `target/vm-preview/` / `VM_PREVIEW`
paths for x86 preview runs). No self-implementation is marked `passed` in
`planning/state.json`; independent clean-revision verification signs off.

Per-step minimum evidence:

1. **x86 regression (every step):**
   - `build/verify.py check-pins`, `verify-boot`, `verify-vm`, and touched task
     verifiers (`verify-smp`, `verify-port`, `verify-surface`) pass; x86 clippy with
     `-D warnings` and fmt pass; handoff host tests pass.
   - `build/build_vm_preview.py` builds loader/kernel/runtime/image offline; image
     hash/report deterministic; `test_vm_image.py`, `test_drill.py`, `test_new_ui.py`
     pass; x86 QEMU boot/VM expected serial markers unchanged.
2. **Handoff/loader:** dual-arch host unit tests for v2 layout, checksums, measurement,
   every negative field/flag/arch/FDT-bounds case; loader clippy for both UEFI targets;
   malformed-handoff negative QEMU boot still yields `AUXOS_HANDOFF_REJECTED`/loader
   error on x86; AArch64 loader errors are captured with structured reason markers.
3. **AArch64 QEMU boot:** pinned `qemu-system-aarch64` + pinned edk2 AArch64 firmware
   hashes; two cold boots with identical serial evidence; markers cover boot record
   (`arch=aarch64`, ABI v2), machine/MIDR, handoff fields (EL/PSCI/GIC/timer/UART/
   DTB), memory summary/regions, measurement digests, layout, MMU/paging selftest,
   timer/GIC/SMP (if enabled), user syscall/fault/reclaim/preemption, and VM preview
   storage/input/framebuffer where applicable; no panic/fail/handoff-rejected markers;
   report labels `environment: "qemu-emulated-aarch64"` and `emulated_qualifies_physical:
   false`.
4. **UTM ARM64 drill:** record UTM version, host macOS/Apple Silicon, QEMU backend
   version, firmware version/hash, DTB device inventory (CPU topology, GIC version,
   timer freq, PL011 UART, PCIe ECAM/virtio-mmio/virtio-pci/framebuffer/input/storage
   devices), image hash, cold boot count, serial capture hash, and manifest labels
   `environment: "utm-virtualized-aarch64"`. Verify boot to serial and interactive
   preview (keyboard/mouse/storage/framebuffer) manually or via UTM-compatible
   harness; never label as physical or as `G0`/`G1`.
5. **Portable-board interface alignment:** validate generated AArch64 handoff/report
   fields against `platform/qualification/interfaces/portable_board_interface.json`
   (`aarch64_psci_board_v1`: EL1/EL2, PSCI smc/hvc, gicv2/v3/v4, positive
   `timer_frequency_hz`, mmio_16550/mmio_pl011, no io_16550/amt_sol, page size allowed)
   with host tests; document which fields are emulated/QEMU-profile values.
6. **Evidence placement/format:** JSON reports include task, status, architecture,
   environment, machine profile, qemu/firmware/toolchain versions and hashes,
   artifact SHA-256s, serial log hashes, expected-marker comparison, and cold-boot
   determinism result. Logs stay out of tracked source tree (`target/verify-out/...`).

## 5. What remains blocked without physical AArch64 hardware

Emulated QEMU `virt` and native-virtualized UTM ARM64 are not physical boards and do
not satisfy the portable-board interface's physical qualification rules
(`emulated_qualifies_physical: false`; common required artifacts `board_probe`,
`firmware_probe`, `memory_map`, `serial_boot_log`, `boot_trace`; board/firmware/serial
provenance; `minimum_cold_boots_for_qualification: 2`). Without an attached AArch64
reference machine, the following stay explicitly deferred/open:

- Real board/firmware probes (`board_id`, manufacturer/model/revision, firmware
  model/version/build hash, measured boot) and physical serial capture at 115200 8N1
  with `panic_frames_dropped` accounting; QEMU/UTM logs are virtual-console evidence
  only.
- Physical qualification matrix rows for AArch64 (`aarch64_psci_board_v1`) and any
  `METAL`/`G0`/`G1`/`G2`/FLEET physical pass; no emulation or virtualization result
  can promote to a physical pass.
- Real hardware diversity: GICv3/GICv4 and ITS, PSCI conduit differences (`smc` on
  bare metal vs `hvc` under hypervisor), EL2/virtualization configurations, firmware
  UEFI vs DT boot paths on real boards, 16 KiB/64 KiB memory granules (v1 plan pins
  4 KiB; board contract allows larger pages), cache-coherency/errata behavior, CPU
  topology/affinity, reset/power-cycle behavior, and real firmware memory maps.
- Physical device drivers and trust boundaries: real display/GPU, USB HID controllers,
  NVMe/SATA/AHCI and other storage, SMMU/IOMMU/DMA isolation, real network NICs,
  power management/suspend/resume/power-cut, TPM/secure boot/measured boot trust
  anchors, and physical failure/recovery rigs (see ADR-0045–0050 physical blockers).
- UTM's device model is a virtualization profile, not a hardware profile; its
  actual device set (virtio-mmio vs modern PCIe, virtio-input vs USB HID, GOP/ramfb
  behavior) must be observed and documented per UTM/firmware version, and still does
  not qualify physical hardware.

Revisit physical qualification only when an AArch64 reference board and serial/rig
hardware are available; until then keep x86-64 VM preview and AArch64 QEMU/UTM as
explicitly virtual developer/preview targets with honest environment labels.
