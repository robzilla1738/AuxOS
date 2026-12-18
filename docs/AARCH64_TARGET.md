# AArch64 Runtime Target Scaffolding

Status: **scaffolding only**. This change adds the custom AArch64 runtime target
specification (`runtime/auxos/aarch64-auxos-user.json`) and this document. No
AArch64 kernel, loader, image, or user ELF has been built or booted, and no
physical AArch64 hardware qualification is claimed. It is one input to Step 7 of
[docs/AARCH64_PORT_NOTES.md](AARCH64_PORT_NOTES.md); the x86-64 VM developer
preview ([docs/VM_PREVIEW.md](VM_PREVIEW.md), ADR-0064) remains the only working
boot target.

## 1. Target specification choices

`runtime/auxos/aarch64-auxos-user.json` mirrors
`runtime/auxos/x86_64-auxos-user.json` and is derived from the nightly builtin
`aarch64-unknown-none` target spec (`rustc +nightly --print target-spec-json -Z
unstable-options --target aarch64-unknown-none`), with the same AuxOS userspace
policy overrides that the x86 target makes.

| Field | Value | Why |
| --- | --- | --- |
| `arch` | `aarch64` | Enables `cfg(target_arch = "aarch64")` in the staged Rune crates and std-shim. |
| `llvm-target` | `aarch64-unknown-none` | LLVM's bare-metal AArch64 hard-float triple, the same triple rustc's builtin target uses. (`aarch64-unknown-none-elf` is not a rustc target name; `llvm-target` is an LLVM triple but the builtin spelling is the safe match.) |
| `cpu` | `generic` | Baseline ARMv8-A with no microarchitecture-specific errata/scheduling. |
| `data-layout` | `e-m:e-p270...-Fn32` (exact builtin) | Little-endian 64-bit, 64-bit pointers; copied verbatim from the builtin `aarch64-unknown-none` spec so custom `build-std` `core`/`alloc` and staged crates share one layout. `p270`/`p272` are LLVM address-space pointer widths used by rustc; `Fn32` is macro/fn-pointer alignment metadata from the builtin. |
| `features` | `+v8a,+strict-align,+neon` | Matches the builtin hard-float target: baseline ARMv8-A integer, FP/Advanced SIMD (NEON), and strict unaligned-access rules so generated code stays correct even if the kernel keeps `SCTLR_EL1.A` (alignment check) set. `+neon` implies the baseline `fp-armv8` FP/SIMD state the kernel context switch must save (`q0..q31`, `FPCR`, `FPSR`). |
| `disable-redzone` | `true` | AArch64 has no red zone; matches the builtin spec and the x86 AuxOS target. |
| `max-atomic-width` | `64` | Baseline ARMv8-A provides 64-bit atomics without LSE/outline-atomics helpers; no `__aarch64_ldxr_16`/libatomic dependency is introduced in a freestanding user ELF. Matches the x86 target's conservative value. |
| `panic-strategy` | `abort` | No unwinding tables or personality runtime (`#![no_std]` user runtime). |
| `relocation-model` | `static` | Non-PIE, fixed user-image slot (`0x40000000` in `runtime/auxos/user.ld`). |
| `code-model` | `small` | User ELF lives in the low 4 GiB slot; matches the x86 static layout intent. |
| `linker` / `linker-flavor` | `rust-lld` / `gnu-lld` | In-tree LLD, no external linker required; same as x86. |
| `os` | `none` | Freestanding; matches x86 and produces `target_os = "none"`. |
| `plt-by-default`, `position-independent-executables`, `static-position-independent-executables` | `false` | Static fixed-address ELF, no PLT/GOT indirection requirement. |
| `stack-probes` | `{"kind": "none"}` | Same choice as the x86 AuxOS target: avoid `__rust_probestack` references in the freestanding binary. |
| `target-pointer-width` | `64` | 64-bit user pointers. |

Not set (same as x86): `crt-static` (defaults appropriately for a `none` target
with no CRT objects), `env`/`vendor` (bare-metal defaults from the
`unknown-none` triple), and `default-uwtable` (off by default, avoiding
`.eh_frame` generation; `user.ld` discards `.eh_frame*` anyway).

## 2. What remains to port before this target builds and boots

The target JSON only tells rustc what code to generate. The rest of Step 7 and
earlier boot steps in [docs/AARCH64_PORT_NOTES.md](AARCH64_PORT_NOTES.md) are
still unimplemented:

1. **User linker script (`runtime/auxos/user.ld`)** — currently architecture
   neutral in layout (entry `_start`, RX text, R rodata, RW data/BSS, base
   `0x40000000`, page-aligned segments) and expected to work unchanged. Revisit
   only if AArch64 relocation/section needs (e.g. `.got.plt`, `.rela.dyn`,
   `.text.boot` alignment) appear; it is not modified by this scaffolding step.
2. **`_start` entry assembly** — both `runtime/auxos/src/main.rs` and
   `runtime/auxos/src/vm_desktop.rs` currently emit x86 asm:
   `and rsp, -16; call auxos_port_main; ud2` (and `auxos_vm_main`). An
   `#[cfg(target_arch = "x86_64")]` / `#[cfg(target_arch = "aarch64")]` split is
   required; the AArch64 branch should align `sp` to 16 bytes, zero `x29`/`x30`
   as needed, `bl auxos_port_main` (or `auxos_vm_main`), and trap/halt with
   `brk #0` or an infinite loop after return. The kernel's `enter_user` must
   enter `_start` at EL0 with a 16-byte-aligned `SP_EL0`.
3. **Syscall ABI (`runtime/auxos/std-shim/src/auxos_sys.rs`)** — currently hardcodes
   `int 0x80` with `rax/rdi/rsi/rdx/r10`. The AArch64 path needs `svc #0`
   with an agreed register convention (recommended by the port notes: `x8` =
   syscall number, `x0..x3` = args, result in `x0`), and the kernel's
   `syscall.rs`/exception vectors must implement the same convention and syscall
   numbers. The x86 path must remain byte-for-byte unchanged.
4. **`std-shim/src/arch.rs`** — currently re-exports `core::arch::x86_64` and
   defines only `is_x86_feature_detected!`. Add a cfg-gated `aarch64` module
   re-exporting `core::arch::aarch64::*` and a matching feature-detection macro
   (stable result false unless a feature protocol exists), and audit all staged
   Rune crates for unguarded x86-only `cfg`/asm/intrinsics.
5. **`runtime/auxos/tools/build_port.py`** — hardcodes `x86_64-auxos-user`,
   `x86_64-auxos-user/release`, and `RUST_TARGET_PATH` assumptions. It must gain
   `--arch {x86_64,aarch64}` (default `x86_64` unchanged), select the target
   JSON (`aarch64-auxos-user.json`), target triple/output directory, and record
   target/arch/ELF machine in `port-build.json`. Its `cfg_matches()` currently
   assumes `target_arch = "x86_64"` and filters all non-x86 cfg sections; it must
   evaluate Rune target `cfg(...)` expressions for `target_arch = "aarch64"`,
   `target_os = "none"`, and absence of `target_family`/`unix` correctly so
   AArch64-specific crate sections are retained and x86-only ones dropped.
   Not edited by this scaffolding step.
6. **Kernel, loader, handoff, image, input, and display** — all earlier port
   steps remain open per `docs/AARCH64_PORT_NOTES.md`:
   - handoff ABI v2 (arch discriminant, EL/PSCI/GIC/timer/UART/DTB, page size);
   - loader ELF machine `EM_AARCH64 = 183`, `aarch64-unknown-uefi` build,
     `BOOTAA64.EFI` packaging, PL011/MMIO serial and entry transfer in `x0`
     with `DAIF` masked and cache maintenance;
   - kernel AArch64 entry/linker base in RAM, `VBAR_EL1`, AArch64 context switch
     (`x19..x30`, FP/SIMD state, `TTBR0_EL1`/ASID, `eret` to EL0), `svc #0`
     dispatch, PAN-safe user copies, TTBR0/TTBR1 paging + device mappings;
   - `port_user.rs` accepting `EM_AARCH64` and user page permissions;
   - GIC/generic timer/PSCI/SMP, virtio-mmio/modern virtio-PCI over ECAM,
     virtio-input (or UTM USB HID if required), framebuffer device mapping and
     PL011 console;
   - `build/vm_image.py` / `build/build_vm_preview.py` arch selection, QEMU
     AArch64 machine profile and harness, pin updates, ADR-0065.

## 3. Incremental build and test plan

This scaffolding can be validated without an AArch64 sysroot:

```sh
# Validate JSON syntax.
python3 -m json.tool runtime/auxos/aarch64-auxos-user.json >/dev/null

# Confirm rustc parses the custom target spec (no build, no sysroot needed).
export PATH="/private/var/folders/98/j36zgdnd0h507whjl16gxl780000gp/T/opencode/auxos-rust-bin:$PATH"
rustc +nightly -Z unstable-options --print cfg --target runtime/auxos/aarch64-auxos-user.json
```

**Cannot be built yet:** `build_port.py` still hardcodes the x86 target and the
AArch64 `_start`/syscall/std-shim/`cfg_matches` work is not landed. Even if
invoked manually, `cargo +nightly -Z build-std=core,alloc --target
aarch64-auxos-user` requires the nightly `rust-src` component for the AArch64
target (the builtin target is tier 2 `core`-only and a custom JSON needs its
`build-std` source), and the staged Rune crates still include x86-only cfg/asm
paths until Step 7's cfg audit lands. Do not claim an AArch64 ELF builds or boots
until a clean offline build and QEMU/UTM run exist.

Once the kernel/loader/user-runtime support and `rust-src` are available, the
intended commands (matching `docs/AARCH64_PORT_NOTES.md` Steps 7–9 and the x86
flow in `docs/VM_PREVIEW.md`) are:

```sh
OUT=target/verify-out/AARCH64_PORT
mkdir -p "$OUT"

# 1. Build the AArch64 user desktop ELF once build_port.py accepts --arch aarch64.
python3 -B runtime/auxos/tools/build_port.py \
  --arch aarch64 \
  --bin auxos-vm-desktop \
  --output "$OUT/auxos-vm-desktop.elf" \
  --work-dir "$OUT/stage" \
  --target-dir "$OUT/user-target" \
  --report "$OUT/port-build.json"

# 2. Build the AArch64 kernel (linker-aarch64.ld) embedding that ELF.
( cd boot && AUXOS_VM_USER_ELF="$PWD/../$OUT/auxos-vm-desktop.elf" \
  cargo +nightly build -p auxos-boot-kernel --features vm-preview \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target aarch64-unknown-none --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

# 3. Build the AArch64 UEFI loader.
( cd boot && cargo +stable build -p auxos-uefi-loader \
  --target aarch64-unknown-uefi --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

# 4. Package BOOTAA64.EFI raw/ISO images with the arch option (after vm_image.py update).
python3 -B build/vm_image.py \
  --arch aarch64 \
  --loader "$OUT/target/aarch64-unknown-uefi/release/auxos-uefi-loader.efi" \
  --kernel "$OUT/target/aarch64-unknown-none/release/auxos-boot-kernel" \
  --raw "$OUT/auxos-vm-preview-aarch64.img" \
  --iso "$OUT/auxos-vm-preview-aarch64.iso" \
  --report "$OUT/image-report.json"

# 5. Run the AArch64 QEMU virt harness (after it is added) twice cold for determinism.
python3 -B boot/qemu/run_boot_test_aarch64.py \
  --image "$OUT/auxos-vm-preview-aarch64.img" \
  --out-dir "$OUT/qemu-aarch64"
```

Operator checks for the target spec alone:

```sh
python3 -m json.tool runtime/auxos/aarch64-auxos-user.json
rustc +nightly -Z unstable-options --print cfg --target runtime/auxos/aarch64-auxos-user.json
```

Expected `cfg` output includes `target_arch="aarch64"`, `target_os="none"`,
`target_pointer_width="64"`, `target_endian="little"`, and
`target_has_atomic` up to `"64"`, with no `target_family`/`unix` cfg.

## 4. Honest scope statement

- No AArch64 ELF has been compiled from this target JSON in this change; the
  only validation is `python3 -m json.tool` and `rustc --print cfg` parsing the
  spec (see validation notes in the task report).
- No AArch64 kernel boot has been tested under QEMU `virt` or UTM ARM64.
- Any future AArch64 result is QEMU-emulated or UTM-virtualized evidence
  (`emulated_qualifies_physical: false`) and never a physical `METAL`/`G0`/`G1`
  pass. `planning/` and the seven verbatim handoff files are untouched.
