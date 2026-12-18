# AuxOS VM Developer Preview

Status: **VM-only developer preview track**. This is not a `G0`/`G1` pass and does not
claim physical hardware qualification. Physical `METAL`/`G0`/`G1` evidence remains open
and blocked because no physical reference workstation or peripheral rigs are attached.
The planning ledger stays untouched at 26/64 with `ready: ["METAL"]`.

The preview is a real bootable x86-64 UEFI operating-system image: the production
AuxOS freestanding kernel runs its VM/IPC/CAPS/SMP self-tests, boots an unprivileged
Ring-3 Rune CPU desktop on the UEFI GOP framebuffer with polled PS/2 keyboard and
mouse input, and stores an encrypted workspace on a crash-consistent AuxFS v2
partition in the raw disk image. The desktop is a clean, flat, windowed shell with a
local lock screen, eight apps, approval-gated drafts and snapshot restores, persistent
audit, and a system-owned protected approval band.

## What it contains

### Boot chain, loader, and kernel

- **UEFI loader (`boot/uefi-loader`):** builds `BOOTX64.EFI`, measures the raw and
  loaded immutable kernel `.text`+`.rodata` SHA-256, builds `BootHandoff` v1, captures
  the GOP framebuffer and ACPI RSDP, calls `ExitBootServices`, and jumps to the
  kernel. Images carry dual kernel slots `\EFI\AUXOS\KERNEL_A.ELF` and
  `KERNEL_B.ELF` plus a strict 20-byte `\EFI\AUXOS\BOOT.CFG`
  (`auxboot v1\nactive=a|b\n`). The loader picks the active slot and falls back to
  the other slot for that boot only on any pre-`ExitBootServices` failure, emitting
  `AUXOS_LOADER_CFG`, `AUXOS_LOADER_SLOT active=... selected=... fallback=0|1`,
  `AUXOS_LOADER_SLOT_FAIL`, and `AUXOS_LOADER_ERROR reason=both_slots_failed`
  (exit 41 via `isa-debug-exit`). Legacy `KERNEL.ELF` images still boot as slot A.
  OS-driven slot switching, persistent fallback state, trial counters, and rollback
  are not yet wired; see [VM_AB_SLOTS.md](VM_AB_SLOTS.md).
- **Kernel (`boot/kernel`, feature `vm-preview`):** runs paging/frame/IPC/CAPS/SMP
  self-tests, validates handoff measurements, initializes the desktop preview
  subsystems, and launches one unprivileged `VM_PREVIEW_KIND` (7) task with
  `can_spawn = false`. Preview failures emit failure markers and exit via
  `exit_machine(EXIT_VM_FAILED)`; `run_vm_preview` requires the task to reach
  `Zombie` with status 0, zero reclaim errors, and no frame leak.
- **Kernel presentation/input/storage/entropy/network:**
  - `boot/kernel/src/fb.rs` — bounded UEFI GOP linear framebuffer validation
    (4-byte-aligned base, stride/size/direct-map bounds) and scale-fit BGRA8
    presentation; framebuffer memory is never mapped to Ring 3.
  - `boot/kernel/src/input.rs` — polled i8042 PS/2 keyboard translation (scan-code
    set 1): printable ASCII/shift, arrows, `Esc`/`Backspace`/`Tab`/`Enter`/`Space`,
    and `F1`–`F8` (`0x3B..0x42` → `0x201..0x208`).
  - `boot/kernel/src/mouse.rs` — polled i8042 auxiliary PS/2 mouse driver (relative
    motion, buttons). `SYS_MOUSE_READ` packs events with a fixed `0x4D4F55` marker in
    the upper bits so success values cannot collide with negative syscall errors.
  - `boot/kernel/src/block.rs` — polled legacy virtio-blk PCI driver (legacy I/O
    BAR0, one synchronous 512-byte request, bounded polling, DMA/used-ring checks;
    transitional QEMU/UTM virtio-blk-pci supported; modern MMIO-only `0x1042`
    devices without a legacy I/O BAR are rejected). It disables MSI-X, programs only
    the legacy queue PFN register (not the virtio-MMIO-only `0x28` GuestPageSize
    register), and writes the PCI command register as a 16-bit word.
  - **Syscalls:** `SYS_PRESENT=8`, `SYS_KEY_READ=9`, `SYS_SLEEP_MS=10` (≤1000 ms),
    `SYS_BLK_INFO=11`, `SYS_BLK_READ=12`, `SYS_BLK_WRITE=13`, `SYS_MOUSE_READ=14`,
    `SYS_RANDOM=15` (1..=256 bytes), `SYS_NET_INFO=16` (packed flags/MAC), plus the
    base syscalls 1–7. Each preview syscall requires a live use grant in the calling
    task's capability handle table (`cap_table.rs`: generation-tagged handles,
    grant/lookup/revoke, selftest). `VM_PREVIEW_KIND` receives exactly 7 use-only
    grants: `BlockRead`, `BlockWrite`, `DisplayPresent`, `InputRead`, `Clock`,
    `Random`, `Net`. Boot logs
    `AUXOS_VM_CAPS status=pass handles=7 selftest=ok`.
  - **Hardening:** SMAP `AC` is cleared on every kernel entry (`arch.rs`) so a Ring-3
    task cannot leave `AC` set across a trap; user copies use SMAP-safe `stac`/`clac`
    windows; `SYS_LOG` accepts at most 240 bytes of UTF-8 and rejects Unicode control
    characters (including `< 0x20` and `0x7F`) plus `U+2028`/`U+2029`.
  - **Entropy (`rng.rs`):** hardware entropy from CPU `RDRAND` when advertised and
    bounded retries succeed, else a legacy virtio-rng-pci device (`0x1005`, legacy
    I/O BAR0), hashed into a SHA-256 stream. If no hardware source is available, boot
    logs `AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0`
    and secret generation fails closed (`SYS_RANDOM` returns `WouldBlock`; desktop
    setup reports `AUXOS_VM_LOCK status=error mode=setup reason=no_entropy`). Keys,
    salts, and nonces are never derived from the timer diagnostic fallback.
  - **Network (`net.rs`):** polled legacy virtio-net driver for `0x1000` or
    transitional `0x1041` with a legacy I/O BAR, negotiating only MAC/status, with
    polled `send_frame`/`recv_frame` helpers and bounded DMA queues. Boot logs
    `AUXOS_VM_NET status=present mac=... link=up|down` or
    `status=absent reason=...` (boot continues). `SYS_NET_INFO` requires `Capability`
    `Net`; return bits: bit 0 = present, bit 1 = link up, bits 8..56 = 6-byte MAC;
    absent/faulted returns 0, missing grant returns `NotPermitted`. See
    [VM_NET.md](VM_NET.md). There is no live TCP/IP stack or socket syscall; the
    offline deny-by-default `vm_net_policy` is a library module only.

### Desktop, lock screen, and encrypted workspace

`runtime/auxos/src/vm_desktop.rs` renders a 640×400 desktop with
`runtime/auxos/src/vm_theme.rs` (daylight-sky light default, midnight-dark optional,
reserved high-contrast palette; see [VM_DESIGN.md](VM_DESIGN.md) for exact geometry
and tokens).

- **Shell:** 24 px frosted menu bar with `AuxOS`, active app label, decorative menu
  labels, centered `N notes · M files` pill, `Apps` button, `Net off` chip, `AuxFS`
  status dot/label, and elapsed clock; six desktop icons; overlapping movable
  496×276 windows with 26 px title bars, close/minimize/maximize, four cascade slots
  (up to 4 visible); centered dock with 8 app icons; and the 28 px system-owned
  protected approval band at `y = 372..400` (clicks at `y >= 372` are rejected,
  pointer clamped above it). The PS/2 pointer supports left-click selection and
  title-bar drag, and auto-hides after 2 s idle or on keyboard input.
- **Lock/setup screen:** first boot requires setting a passphrase (8–128 printable
  ASCII, confirmed); later boots require unlocking. The `auth` record is 101 bytes
  (`AUXAUTH1`, 16-byte salt, iteration count, 24-byte nonce, wrapped key, tag),
  stored raw outside the vault. Key derivation is PBKDF2-HMAC-SHA256 with default
  120,000 iterations (decoded records accepted only within 10,000..=250,000). The
  data key is wrapped and files are sealed with XChaCha20-Poly1305. `VaultFs` stores
  every user workspace file (notes, `settings.cfg`, drafts, terminal files,
  `audit.log`, snapshots) as a name-bound authenticated envelope. All randomness
  comes from kernel `SYS_RANDOM`; setup fails closed with `no_entropy` without
  hardware entropy. Passphrase buffers are zeroized; wrong-passphrase attempts use
  the `vm_session` lockout state machine (3 free attempts, then 30 s lockouts
  doubling to 300 s); malformed or unreadable `auth` records fail closed into the
  locked corrupt-auth state and cannot be overwritten by setup. Corrupt/tampered
  workspace files are surfaced as errors and never silently overwritten or
  auto-repaired. There is no manual lock/logout UI or auto-lock after unlock yet.
- **Apps:** Home, Notes, Files, Terminal, Draft, Settings, System, and Grant, with
  `F1`–`F8` shortcuts and `Esc` closing the top window:
  - **Home** overview (`On disk` / `In memory`, widget cards for Notes, Terminal,
    Draft, Grant).
  - **Notes** `.md` editing with autosave (700 ms idle plus switches/close/`Esc`),
    corrupt-file read-only handling, and default `welcome.md`/`ideas.md`.
  - **Files** workspace browser with human-readable sizes, measured ellipsis
    truncation, wrapped preview text, and `Enter` opening `.md` files in Notes.
  - **Terminal** bounded offline shell: `help`, `ls`, `cat`, `write`,
    `echo ... > file`, `snap save/list/restore/delete`, `apps`, `about`, `tasks`,
    `date`, `uptime`, `clear`. `snap save` writes generation-tagged encrypted chunks
    plus a verified index (`vm_snapshot_store` over `vm_snapshot` `AUXSNAP1` codec);
    `snap restore` only proposes an approval-gated effect.
  - **Draft** deterministic offline draft from up to 6 notes; `Enter`/`Space`
    proposes a `draft_apply` effect for `draft.md`, applied only after approval;
    `x`/`X` clears the in-memory draft.
  - **Settings** light/dark toggle persisted to encrypted `settings.cfg` and preview
    status rows (storage, input, isolation, network).
  - **System** five tabs: `Tasks` (static preview registry, not processes), `Grants`
    (preview capability list, network denied offline), `Effects` (request counts and
    decided effect list), `Audit` (full-width persistent action audit and effect
    audit), and `Snapshots` (`S` saves next `sN`, `Up`/`Down` selects, `Enter`
    proposes restore).
  - **Grant** revocable live document-grant demo (`Tab` focus, `Enter` activate,
    `R` revoke/restore; denied reads increment while the unrelated counter continues).
- **Approval modal:** Draft apply and Snapshot restore proposals are reviewed in a
  modal card `[96, 56, 448, 244]` with origin, kind, summary, target, digest/detail,
  preview, and `Deny` / `Approve` buttons. `Deny` is focused by default; `Tab`/
  `Left`/`Right` toggles focus, `Enter` activates, `Esc` denies; pending requests
  expire after 60 s. Applying a draft writes `draft.md`; approving a snapshot restore
  replaces non-protected workspace files while preserving `auth`, `settings.cfg`,
  `audit.log`, `snap_*`, and `*.elf`.
- **Persistent audit:** actions are recorded to encrypted `audit.log` through
  `vm_audit` (bounded CRC-protected lines, up to 128 entries/64 KiB, strict parse or
  longest-valid-prefix recovery); boot emits
  `AUXOS_VM_AUDIT status=loaded entries=N discarded=N`.
- **Apps overlay:** opened from the menu-bar `Apps` button or Terminal `apps` command
  (`Up`/`Down`/`Enter`/`Esc`, or click). `vm_launcher` lists the 8 built-in preview
  views plus any validated `app_<name>.manifest` packages stored in the workspace
  (`vm_app_manifest`); installed entries are shown honestly as preview-only
  manifests with no separate process launch (`AUXOS_VM_LAUNCH status=not_launched`),
  and invalid manifests stay visible as unavailable entries.
- **Theme:** flat daylight-sky light palette and midnight-dark palette with pastel
  card tints, translucent chrome tokens, no neon gradients, glows, shadows, or blur.

### AuxFS v2 persistence and app loading

- **Raw image layout:** the deterministic raw image `auxos-vm-preview.img` is **97
  MiB** (101,711,872 bytes): GPT with a 48 MiB FAT32 EFI System Partition starting
  at 1 MiB and a **32 MiB AuxFS v2 data partition at LBA 131072** (65,536 sectors),
  plus backup GPT slack. The ISO is ~19 MiB (19,947,520 bytes) El Torito EFI.
- **AuxFS v2 (`runtime/auxos/src/auxfs.rs`, `build/auxfs.py`):** magic
  `AUXFS2\0\0`, 512-byte sectors, dual primary/backup superblocks with CRC-32,
  32-sector metadata redo journal (commit header + 18-sector metadata payload) with
  generation matching, CRC-protected metadata and directory entries, allocation
  bitmap, 256 KiB extents, per-file extent lists, up to 64 files, 8 MiB max file
  (32 extents), deletion/overwrite extent reclaim, and ordered copy-on-write
  metadata commit so a crash before commit leaves old metadata intact and a committed
  journal is replayed idempotently. Desktop `write_vault_file` caps user workspace
  writes (notes, settings, drafts, terminal files) at 16 KiB of plaintext per file;
  snapshots are chunked at 4 KiB up to 64 chunks (256 KiB serialized cap).
- **App loading from disk:** the wrapper packs the unprivileged `desktop.elf` ELF
  into the raw AuxFS partition as an initial file (`report.json` records
  `auxfs_files: ["desktop.elf"]`). At launch the kernel's read-only parser
  (`boot/kernel/src/auxfs_ro.rs`) validates primary/backup superblocks, journal
  replay/generation selection, full metadata CRC and bitmap/extent consistency, and
  streams `desktop.elf` through the bounded ELF loader. Missing, invalid, or absent
  storage falls back to the ELF embedded in the kernel, emitting
  `AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason=... fallback=embedded`
  on parse/validation failures and `AUXOS_VM_APP_LOAD source=disk|embedded ...
  bytes=...` on success. Raw boot loads from disk; ISO boot loads the embedded copy.
- **ISO CD boot:** the kernel has no CD block driver, so storage is reported absent
  and the desktop uses the in-memory workspace fallback. The lock screen and
  encryption still run in memory (a fresh workspace must be set up each boot), and
  notes/settings/drafts/terminal writes are lost on reset. The drill skips reboot
  persistence for ISO.
- **Image packager:** `build/vm_image.py` produces deterministic GPT/FAT32 `.img`
  and El Torito EFI `.iso` images from the loader (and optional distinct slot B
  kernel) plus a `schema=auxos.vm_image.report.v1` JSON report that includes slot
  hashes, `boot_slot`, `boot_cfg_sha256`, raw AuxFS data offset/size/superblock/
  partition hashes, and `auxfs_files`. `--auxfs-file NAME=PATH` places initial
  AuxFS files. `build/build_vm_preview.py` wraps the runtime ELF, loader, kernel,
  and image build in one command.

### Wired and library-only modules

Wired into the desktop/kernel preview path: `auxfs`, `vm_theme`, `vm_vault`,
`vm_crypto`, `vm_session`, `vm_vault_fs`, `vm_audit`, `vm_effects`, `vm_snapshot`
(codec used by `vm_snapshot_store`), `vm_snapshot_store`, `vm_launcher`,
`vm_app_manifest` (manifest parser used by the launcher), `vm_supervisor` (static
preview service registry shown in System Tasks; not an OS process supervisor),
`vm_terminal`, `vm_editor`, and `vm_assistant`. Kernel modules: `fb`, `input`,
`mouse`, `block`, `rng`, `net` (boot probe/status and syscall info), `auxfs_ro`,
`cap_table`.

Library-only / not yet wired into Ring-3 service processes:

- `vm_storage_service.rs` + `vm_storage_client.rs` + `vm_fs_proto.rs` — storage RPC
  protocol/service/client with chunked writes carrying a `Write offset`, tested with
  in-process host transport; no kernel mailbox, AuxFS adapter, or service process is
  wired yet.
- `vm_display_proto.rs` — display protocol model only; presentation is still the
  kernel `SYS_PRESENT` path.
- `vm_net_policy.rs` — offline/deny-by-default per-app network policy model; not
  wired to the kernel net driver and no live TCP/IP stack exists.
- `vm_upgrade.rs` — A/B boot state model (`BootState`, `SlotMeta`, trial budget,
  anti-downgrade floor, tight decode/CRC invariants); not integrated with the
  loader's `BOOT.CFG` or slot switching yet.

AArch64 planning is in [AARCH64_PORT_NOTES.md](AARCH64_PORT_NOTES.md) with target
scaffolding only in `runtime/auxos/aarch64-auxos-user.json` and
[AARCH64_TARGET.md](AARCH64_TARGET.md); no AArch64 kernel, loader, image, or user ELF
has been built or booted.

## Build (offline)

Requirements: pinned Rust toolchains (`stable` 1.99.1 and `nightly`
1.102.0-nightly), a pinned Rune source tree (for the VM desktop user ELF), pinned
`bytemuck` 1.25.2 source, Python 3.10+ (pinned Python 3.15 for the canonical pin
gate), and QEMU/EDK2 firmware as pinned in `build/pins.lock.json`. All outputs belong
under an isolated output directory such as `target/vm-preview/`. Use the pinned
toolchain/QEMU wrapper on `PATH` and `python3` resolving to Python 3.15 when running
`build/verify.py` pin checks.

`build/build_vm_preview.py --out-dir target/vm-preview` wraps all steps below
(passing `--rune-source` / `--bytemuck-source` / `--rune-vendor-dir` when needed),
packs `desktop.elf` into AuxFS, and writes `report.json`. The explicit steps remain:

```sh
OUT=target/vm-preview
mkdir -p "$OUT"

# 1. Build the interactive unprivileged runtime ELF (pinned Rune/bytemuck offline).
python3 -B runtime/auxos/tools/build_port.py \
  --bin auxos-vm-desktop \
  --output "$OUT/auxos-vm-desktop.elf" \
  --work-dir "$OUT/stage" \
  --target-dir "$OUT/user-target" \
  --report "$OUT/port-build.json"

# 2. Build the production UEFI loader (A/B slot aware).
( cd boot && cargo +stable build -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

# 3. Build the preview kernel with the embedded user ELF fallback.
( cd boot && AUXOS_VM_USER_ELF="$PWD/../$OUT/auxos-vm-desktop.elf" \
  cargo +nightly build -p auxos-boot-kernel --features vm-preview \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target x86_64-unknown-none --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

# 4. Package deterministic raw GPT/AuxFS image and El Torito EFI ISO.
#    --auxfs-file ships desktop.elf on the AuxFS partition; the packager
#    writes KERNEL_A.ELF, KERNEL_B.ELF, and BOOT.CFG (default slot B = slot A).
python3 -B build/vm_image.py \
  --loader "$OUT/target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi" \
  --kernel "$OUT/target/x86_64-unknown-none/release/auxos-boot-kernel" \
  --auxfs-file "desktop.elf=$OUT/auxos-vm-desktop.elf" \
  --raw "$OUT/auxos-vm-preview.img" \
  --iso "$OUT/auxos-vm-preview.iso" \
  --report "$OUT/image-report.json"
```

Unit checks, module tests, and drills are described in [VM_TESTING.md](VM_TESTING.md).

## Run in UTM (Apple Silicon)

UTM cannot hardware-virtualize x86-64 on Apple Silicon, so choose x86-64 **emulation**.
The kernel is small, but emulation is slower than KVM.

1. Create a new VM: **Emulate** → **x86_64** (leave **Use Hypervisor** off) → **UEFI Boot** enabled.
2. Give it 2–4 GB RAM and 1–2 CPUs.
3. In **Settings → QEMU**, enable **Force PS/2 controller**. UTM disables the PS/2
   controller by default in favor of USB input; this preview uses the emulated PS/2
   keyboard and PS/2 auxiliary mouse, so this setting is required for both typing and
   pointer clicks. Use UTM's capture-cursor mode and click inside the VM window to send
   input.
4. **Entropy requirement:** workspace setup requires hardware entropy (`RDRAND` or a
   virtio-rng device). If the VM CPU exposes `RDRAND`, no extra device is needed; if
   boot logs `AUXOS_VM_ENTROPY status=degraded source=timer-fallback`, add a
   virtio-rng device to the VM configuration (QEMU `-device virtio-rng-pci,addr=0x4`).
   Without it, setup fails closed with `Kernel entropy unavailable; workspace cannot
   be created` (`reason=no_entropy`).
5. Prefer attaching `target/vm-preview/auxos-vm-preview.img` as a writable raw drive
   (virtio) so the encrypted AuxFS workspace persists across reboot. Attaching
   `target/vm-preview/auxos-vm-preview.iso` as a CD/DVD image boots read-only with the
   embedded desktop ELF and an in-memory workspace (fresh encryption setup each boot).
6. Start the VM. The serial console (if enabled by the UTM configuration) prints
   `AUXOS_LOADER_CFG status=ok active=a`,
   `AUXOS_LOADER_SLOT active=a selected=a fallback=0`,
   `AUXOS_VM_MOUSE status=present`, `AUXOS_VM_STORAGE status=present sectors=...`,
   `AUXOS_VM_ENTROPY status=ready source=...`, `AUXOS_VM_NET status=present|absent ...`,
   `AUXOS_BOOT_READY status=ok`, `AUXOS_VM_CAPS status=pass handles=7 selftest=ok`,
   `AUXOS_VM_APP_LOAD source=disk|embedded ...`,
   `AUXOS_VM_PREVIEW status=booting mode=interactive`,
   `AUXOS_VM_DESKTOP status=start width=640 height=400`, the lock marker
   `AUXOS_VM_LOCK status=locked mode=setup|unlock`, workspace markers
   (`AUXOS_VM_AUDIT`, `AUXOS_VM_WORKSPACE storage=persistent|memory notes=...`), and
   `AUXOS_VM_DESKTOP status=ready mode=interactive storage=... notes=...`.
   The UTM display shows the lock screen first; create or enter the passphrase, then
   use the `F1`–`F8` app keys, desktop icons, dock, `Apps` menu, or mouse.

## Run in QEMU (OVMF)

For persistence, attach the raw image writable. Work on a copy if you want to keep the
canonical build output unchanged, and copy the UEFI vars template because firmware
writes to it:

```sh
cp target/vm-preview/auxos-vm-preview.img /tmp/auxos-vm-work.img
cp /opt/homebrew/share/qemu/edk2-i386-vars.fd /tmp/auxos-vm-vars.fd
qemu-system-x86_64 \
  -machine q35 -cpu qemu64,+smap,+smep -m 512M \
  -drive if=pflash,format=raw,readonly=on,file=/opt/homebrew/share/qemu/edk2-x86_64-code.fd \
  -drive if=pflash,format=raw,file=/tmp/auxos-vm-vars.fd \
  -device virtio-rng-pci,addr=0x4 \
  -drive if=virtio,format=raw,file=/tmp/auxos-vm-work.img \
  -display none -serial stdio -monitor none -net none
```

`-cpu qemu64` has no `RDRAND`, so `-device virtio-rng-pci,addr=0x4` supplies
hardware entropy; the fixed PCI address keeps OVMF's virtio-blk discovery stable. For
an ISO boot use
`-drive if=none,id=cd0,media=cdrom,format=raw,readonly=on,file=target/vm-preview/auxos-vm-preview.iso -device ide-cd,drive=cd0,bootindex=1`
instead of the virtio drive; the CD is read-only and runs with the embedded desktop
ELF and in-memory workspace. For a visible window use `-display cocoa` (or `-vnc :1`)
instead of `-display none`; QEMU's PS/2 keyboard and mouse are enabled by default.
To exercise the virtio-net probe, use `-netdev user,id=n0 -device
virtio-net-pci,netdev=n0,addr=0x3` instead of `-net none` (see [VM_NET.md](VM_NET.md));
the desktop still has no live network stack and shows `Net off`.

## Headless interactive verification

`verify/vm_preview/drill.py` boots an image under QEMU OVMF with virtio-rng pinned at
`addr=0x4`, checks serial markers, captures stable framebuffer screendumps through the
QEMU monitor, injects PS/2 keyboard and mouse events, and asserts state transitions
and frame changes. It runs 20 screenshots in raw mode (`lock-setup`, `home`, `notes`,
`files`, `terminal`, `terminal-snap`, `draft-proposed`, `draft-applied`, `settings`,
`system`, `system-effects`, `system-audit`, `system-snapshots`, `grant`,
`mouse-home`, `apps-overlay`, `lock-unlock`, `persisted`,
`snapshot-restore-proposed`, `snapshot-restored`) and 16 in ISO mode (everything
through `apps-overlay`; no persistence reboot). The flow:

1. Fresh boot locks in setup mode (`AUXOS_VM_LOCK status=locked mode=setup`); the
   driver types `auxostest`, confirms it, submits, and waits for
   `AUXOS_VM_LOCK status=setup reason=created`, `status=unlocked mode=setup
   attempts=0`, and the ready marker.
2. Opens/raises apps with `F2`–`F8` (`Notes` → `Files` → `Terminal` → `Draft` →
   `Settings` → `System` → `Grant`), capturing frames.
3. Terminal: `write hello helloauxos` (digest marker, no plaintext), then
   `snap save s1` (`AUXOS_VM_SNAPSHOT status=saved name=s1 bytes=... chunks=...`).
4. Draft: `Enter` proposes `draft_apply` effect id 1; `Tab`, `Enter` approves and
   applies `draft.md`; a second `Enter` proposes id 2, denied with `Esc`.
5. Settings `Enter` toggles the theme; System cycles `Tab` through Grants, Effects,
   Audit, and Snapshots.
6. Grant sequence `Tab`, `Enter`, `R`, `Tab`, `Enter` (5 reported keys) with exact
   state fragments; title-bar pointer drag moves Grant; pointer click on the Home
   dock icon opens Home; click on the menu-bar Apps button opens the launcher overlay
   (`AUXOS_VM_APPS status=open entries=8 builtin=8 installed=0`) and `Esc` closes it.
7. Raw mode only: reboots the same writable disk copy into unlock mode; wrong
   passphrase is rejected (`bad_passphrase attempts=1`) without ready/workspace
   markers; correct passphrase unlocks (`unlocked mode=unlock attempts=1`), loads
   audit (`entries>0 discarded=0`), verifies `cat hello` and `cat draft.md` decrypt,
   overwrites `hello` with `other`, runs `snap restore s1` (proposes
   `snapshot_restore`, requires approval), approves with `Tab`/`Enter`, verifies
   `AUXOS_VM_SNAPSHOT status=restored name=s1 files=...` and `cat hello` matches the
   snapshot. The driver scans the raw image bytes before boot, after boot 1, and
   after reboot and requires the plaintext canaries `helloauxos` and
   `# Draft\n\n## ideas.md` to be absent throughout.

```sh
# Unit checks (stdlib only, use pinned python3 3.15 for build/verify pin gate):
python3 -B build/tests/test_vm_image.py                            # 15 tests
python3 -B -m unittest discover -s verify/vm_preview/tests         # 43 tests (25+18)
python3 -B verify/vm_preview/run_module_tests.py                   # 165 tests, 16 modules
python3 -B -m unittest build.tests.test_verify                     # 26 tests (pinned env)

# Local macOS QEMU raw drill (local defaults: Homebrew QEMU + edk2 firmware):
python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.img --mode raw \
  --out-dir target/verify-out/VM_PREVIEW/local-raw \
  --report target/verify-out/VM_PREVIEW/local-raw/report.json \
  --timeout 120

# ISO drill (Linux/KVM OVMF 4M shown; adjust firmware paths on other hosts):
python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.iso --mode iso --kvm \
  --qemu /usr/bin/qemu-system-x86_64 \
  --code-firmware /usr/share/OVMF/OVMF_CODE_4M.fd \
  --vars-template /usr/share/OVMF/OVMF_VARS_4M.fd \
  --out-dir target/verify-out/VM_PREVIEW/boat-iso \
  --report target/verify-out/VM_PREVIEW/boat-iso/report.json \
  --timeout 120

# Extended drills (also run automatically by build/verify.py vm-preview --extended):
python3 -B verify/vm_preview/entropy_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/entropy --report target/verify-out/VM_PREVIEW/extended/entropy/report.json
python3 -B verify/vm_preview/net_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/net --report target/verify-out/VM_PREVIEW/extended/net/report.json
python3 -B verify/vm_preview/ab_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/ab-raw --report target/verify-out/VM_PREVIEW/extended/ab-raw/report.json
python3 -B verify/vm_preview/ab_drill.py --image target/vm-preview/auxos-vm-preview.iso \
  --out-dir target/verify-out/VM_PREVIEW/extended/ab-iso --report target/verify-out/VM_PREVIEW/extended/ab-iso/report.json

# Pin-gated entry points:
./build/verify.py check-pins
./build/verify.py vm-preview --modes both --extended
./build/verify.py repro-vm-preview
```

Expected core drill markers: `VM_PREVIEW_DRILL status=pass mode=raw screenshots=20
keys=5 persistence=1 report_sha256=...` and `mode=iso screenshots=16 keys=5
persistence=0 ...`. `keys=5` is the reported Grant key-sequence length, not total
injected keystrokes. `entropy_drill.py` passes with virtio-rng (hardware entropy
ready) and verifies the without-rng case degrades and fails closed with
`reason=no_entropy`; `net_drill.py` passes with a netdev
(`status=present ... link=up`, non-zero unicast MAC) and without one (`status=absent`,
boot ready); `ab_drill.py` passes 8/8 cases for raw and ISO (clean active A/B,
missing/invalid slot fallback, malformed config, legacy `KERNEL.ELF`, both-invalid
exit 41).

Final build artifact SHA-256 values observed in this workspace (rebuild to reproduce;
`report.json` carries the same image/kernel/loader and slot hashes):

| Artifact | SHA-256 |
| --- | --- |
| `auxos-vm-desktop.elf` | `f7fb04ac0ebf2cb97441c44b2afde68cc23d9d02ffe2150ff8fc3f7b28108484` |
| `auxos-uefi-loader.efi` | `6fc3c9695eeb81c1f72fc2e2f58315ec1d3cf6cf5119f3a14d8a4f2339b2609a` |
| `auxos-boot-kernel` | `3459d3206980c224ae7e1c33a1156c35762a79242eaf74aab90fd1747341b2c0` |
| `auxos-vm-preview.img` | `39c52660caa998d001cc0b866bc4118505c2de57f584d85372dcd3bbbe14a63a` |
| `auxos-vm-preview.iso` | `6306a35ba82b7658af782c49c424c7d73551760d7a9d17ee8ee3e4c7cfee871f` |

Two isolated builds via `./build/verify.py repro-vm-preview` matched byte-for-byte
(`byte_identical=true`) with these same hashes, and `./build/verify.py vm-preview
--modes both --extended` passed with `qualification=vm_preview_only`,
`software_only=true`, `physical_status=blocked`, `full_task_passed=false`.

Reports and logs belong under `target/verify-out/VM_PREVIEW/`; see
[VM_TESTING.md](VM_TESTING.md) for all markers, assertions, counts, and artifact paths.

## Scope and limits

- VM-only verification; no physical hardware qualification, no `METAL`/`G0`/`G1`
  pass, and no writes to `planning/state.json` or the verbatim handoff files. The
  ledger stays at 26/64 with `ready: ["METAL"]`.
- A/B support is loader-side per-boot selection and fallback only. OS-driven slot
  switching, persistent fallback state, trial budgets, rollback, anti-downgrade,
  signed boot metadata, and `vm_upgrade` integration are not wired yet. The ESP and
  kernel/user ELF are unsigned (no chain of trust or Secure Boot).
- AuxFS v2 provides journaled metadata crash consistency, dual superblocks, CRC-32,
  bitmaps, extent reclaim, and up to 64 files/8 MiB each on a 32 MiB partition, but
  has no permissions/ACLs, fsck, encryption at the filesystem layer (encryption is
  the `VaultFs` envelope layer above it), or multi-process locking. ISO boot is
  read-only with an in-memory workspace.
- The `vm-preview` desktop is a single unprivileged Ring-3 process; the protected
  approval band, pointer clamp, and lock screen are painted/enforced inside that
  process, not by a separate compositor or hardware-trusted input path.
- Storage, display, and network service splits are library modules only; the desktop
  is not yet a set of isolated Ring-3 services. The supervisor shown in System Tasks
  is a static preview registry, not a process supervisor. Installed app manifests are
  listed honestly but are not launched as separate processes.
- No live TCP/IP stack, sockets, agent/model execution, or collaboration; the Draft
  app is deterministic and offline. Network policy is an offline deny-by-default
  model only.
- No manual lock/logout UI or automatic idle lock after unlock; lock-screen setup and
  unlock and encrypted `VaultFs` are wired, but session idle-timeout state is not
  driven while unlocked.
- Input is emulated PS/2 keyboard and auxiliary mouse only. Mouse support is
  left-click selection (overlay/buttons, windows, dock/desktop icons) and title-bar
  dragging with close/minimize/maximize; there is no wheel, right-click, resize, or
  other drag gesture. Physical USB/HID, display, NVMe/NIC drivers, hardware entropy
  guarantees, IOMMU, power-cut, TPM, Secure Boot, and AArch64 boot remain open under
  the original roadmap; AArch64 has only planning notes and an unbuilt target
  scaffold.
