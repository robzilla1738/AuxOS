# ADR-0064: VM-First Bootable Preview and Physical-Gate Deferral

- **Status:** Accepted for the current no-physical-hardware period
- **Scope:** `vm-preview` kernel feature (`boot/kernel/src/{fb,input,mouse,block,net,rng,
  cap_table,auxfs_ro,port_user,sched,syscall}.rs`), UEFI loader A/B slot selection
  (`boot/uefi-loader`), `runtime/auxos/src/vm_*.rs`, `build/{auxfs,vm_image,
  build_vm_preview}.py`, `verify/vm_preview/`, and the `AuxOS VM Developer Preview`
  deliverables
- **Related:** `AGENTS.md` §1–§2, `planning/START-HERE.md`, `docs/adr/ADR-0013-*.md`,
  `docs/adr/ADR-0048-*.md`, `docs/adr/ADR-0049-*.md`, `docs/VERIFICATION_MATRIX.md`

## Problem

The AuxOS roadmap gates `METAL`, `G0`, and `G1` require real physical x86-64 board
firmware, native serial capture, physical peripherals, and physical failure rigs. This
environment has no attached reference workstation (it is an Apple Silicon host with
Boat/QEMU virtual machines only). Repeating those blocked verifications cannot produce
an operating-system artifact that a person can actually boot and interact with.

Spending further effort only on the physical gate matrix leaves no usable deliverable.
At the same time, the existing kernel already boots in QEMU UEFI, runs isolated Ring-3
processes, and includes the native Rune CPU paint path. The missing pieces for a usable
VM preview are bounded software work: UEFI framebuffer presentation, keyboard input,
an interactive unprivileged scene, and a deterministic UEFI image packager.

## Decision

1. **Defer physical-hardware acceptance for now.** `METAL`, `G0`, `G1` and the physical
   rows of `G1` remain open and blocked. No physical test is marked complete, no
   emulation or simulation result is promoted to a physical pass, and
   `planning/state.json` is not modified.
2. **Add a separate VM-first developer-preview track** whose acceptance is explicitly
   virtual-machine scope and never claims physical qualification:
   - `vm-preview` kernel feature boots the production freestanding kernel, passes the
     existing VM/IPC/CAPS/SMP self-tests, and then launches an unprivileged Ring-3
     desktop runtime instead of exiting through QEMU `isa-debug-exit`.
   - The kernel owns a bounded UEFI GOP framebuffer path. `SYS_PRESENT` validates a
     contiguous userspace BGRA8 frame, scale-fits it into the linear framebuffer, and
     never maps device memory into userspace.
   - The kernel exposes polled PS/2 i8042 keyboard/mouse input (`SYS_KEY_READ`,
     `SYS_MOUSE_READ`, scan-code set 1), an idle-as-halt timer sleep (`SYS_SLEEP_MS`),
     legacy virtio-blk (`SYS_BLK_*`) with AuxFS v2 and a read-only `desktop.elf` parser,
     legacy virtio-net status/MAC probe (`SYS_NET_INFO`), hardware-only entropy with
     fail-closed timer fallback (`SYS_RANDOM = 15`, Capability Random), and per-task
     capability handles (`cap_table`, 7 use-only grants, marker `handles=7`) gating
     preview syscalls 8–16. The UEFI loader parses a strict ASCII `BOOT.CFG`, boots
     `KERNEL_A.ELF`/`KERNEL_B.ELF`, and falls back per boot with `AUXOS_LOADER_*`
     markers (no OS-driven slot switching, signing, or rollback floor).
   - `runtime/auxos/src/vm_desktop.rs` runs unprivileged, paints the windowed desktop
     with the bundled Rune text/CPU paint stack, gates workspace access behind a
     passphrase setup/unlock screen and encrypted `VaultFs` envelopes (PBKDF2-HMAC-
     SHA256 default 120,000 clamped 10,000..=250,000, XChaCha20-Poly1305 101-byte `auth`
     record, random per-write nonce seeds from `SYS_RANDOM`), wires effect approvals
     (`DraftApply`/`SnapshotRestore`, Deny default, one-shot, TTL), encrypted persistent
     audit, chunked snapshots, and a manifest launcher overlay, draws a preview
     protected approval band above untrusted content, and logs bounded `AUXOS_VM_*`
     markers for headless verification. The remaining service/network-policy/display-
     protocol/upgrade models are library-only; there is no live TCP/IP stack, service
     supervisor process, separate app-process launch, agent/model/collaboration runtime,
     or multi-user/key-recovery flow.
   - `build/vm_image.py` (with `build/auxfs.py`) deterministically packages the
     production loader, A/B slot kernels + `BOOT.CFG`, and preview kernel into a
     GPT/FAT32 UEFI raw disk image with a 32 MiB AuxFS v2 partition at LBA 131072
     (97 MiB total) and an El Torito-EFI ISO for UTM, QEMU, or Boat. Outputs are
     reproducible byte-for-byte from fixed inputs.
3. **Keep the original roadmap and graph untouched.** This is a new deliverable, not a
   rewrite of the seven verbatim handoff files. Physical gates can be resumed later
   without rewriting the preview work.

## Rejected Alternatives

- **Marking QEMU/emulation evidence as `G0`/`G1` passed.** Rejected: violates
  `AGENTS.md` §2 and the roadmap's "a simulator cannot establish hardware qualification".
- **Only publishing the static SVG desktop preview.** Rejected: the user needs a real
  bootable OS artifact with kernel execution and live keyboard interaction, not another
  design mockup.
- **Adding a Linux userspace/VM shim instead of booting the AuxOS kernel.** Rejected:
  the deliverable should exercise the actual kernel and Ring-3 isolation path.
- **Making physical hardware a prerequisite for any usable output.** Rejected: a VM
  preview is honest, useful, and provides a proving ground for display/input and image
  packaging while hardware is unavailable.

## Invariants

- VM preview builds never write `planning/state.json` and never claim a physical pass.
- All device/geometry/frame bounds are validated before touching user memory or the
  framebuffer; user pointers are read only through SMAP-safe `copy_from_user`.
- The protected approval band is drawn last by preview layout code in the Ring-3
  runtime and must not overlap untrusted UI primitives; this is preview design intent,
  not a kernel/compositor-enforced or hardware-trusted prompt.
- Framebuffer writes remain keyboard/frame driven; no arbitrary userspace physical
  memory access is granted.
- Image generation is offline and uses only Python standard-library code.
- Preview feature code is kept out of the default production build graph unless
  explicitly enabled.

## Verification Method

Pins are refreshed to the actual host in `build/pins.lock.json`: Python **3.15**
(min 3.10; use `python3`), Apple clang **21.0.0**, **ld-27037.1**, SDK **27.0/26A425**,
QEMU **11.1.4**, EDK2 `edk2_i386_vars` SHA-256 `4139...`; `verify.py` probes Darwin
tools through `xcrun --sdk macosx`. All verification is offline.

- `python3 -B runtime/auxos/tools/build_port.py --bin auxos-vm-desktop ...`
- Kernel build with `--features vm-preview` and embedded `AUXOS_VM_USER_ELF`; full
  offline wrapper `python3 -B build/build_vm_preview.py --out-dir target/vm-preview`.
- `python3 -B build/vm_image.py --loader ... --kernel ... --kernel-b ... --boot-slot a|b
  --raw ... --iso ...` followed by **15** tests in `build/tests/test_vm_image.py`.
- Host module runner `python3 -B verify/vm_preview/run_module_tests.py`: **165 passed /
  16 modules** (`vm_crypto`, `vm_session`, `vm_effects`, `vm_supervisor`, `vm_upgrade`,
  `vm_app_manifest`, `vm_net_policy`, `vm_fs_proto`, `vm_display_proto`,
  `vm_storage_service`, `vm_storage_client`, `vm_audit`, `vm_snapshot`,
  `vm_snapshot_store`, `vm_vault`, `vm_launcher`).
- Python tests **43** (`verify/vm_preview/tests/test_drill.py` 25 + `test_new_ui.py` 18);
  build verifier tests **26/26** (`build/tests/test_verify.py` with pinned PATH wrapper);
  workspace Rust tests **301 passed across 44 members**.
- QEMU OVMF boots via `python3 -B build/verify.py vm-preview --out-dir
  target/verify-out/VM_PREVIEW --modes both` (plus `--extended` for entropy fail-closed,
  virtio-net present/absent, and A/B raw+ISO drills; `repro-vm-preview` for two isolated
  build hash comparisons): screendump pixel checks, injected PS/2 keyboard/mouse, serial
  markers, lock setup/unlock + wrong-passphrase rejection, encrypted persistence with
  plaintext-canary scan, terminal digest markers, Draft/snapshot-restore approval modal,
  snapshot save/restore, persistent audit load, apps overlay, `AUXOS_VM_DESKTOP
  status=ready`, focus/grant/counter/frame-hash changes, and `AUXOS_LOADER_*` slot
  fallback markers. Reports record `qualification=vm_preview_only`,
  `physical_status=blocked`, `full_task_passed=false`.
- Boat Linux VM can rebuild/reproduce the same artifacts on a clean x86-64 host; no
  recorded clean-machine double-build proof exists beyond the `repro-vm-preview`
  subcommand.
- Existing `SURFACE`/`PORT` tests remain unchanged and continue to exercise their
  scripted physical-fixture semantics independently.

## Migration Trigger

Revisit this decision when a physical x86-64 reference workstation with serial capture
and the G1 peripheral/power-cut rigs is available. At that point retain the VM preview
as a fast developer/regression target, resume `METAL` → `G0` → `G1` physical evidence
capture under independent review, and only record ledger passes after clean-revision
verification. If a future AArch64 port lands, add a native UTM virtualization profile
while keeping this x86-64 UTM-emulation path documented.
