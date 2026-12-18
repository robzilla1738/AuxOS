# AuxOS VM Preview Testing

This workflow verifies the VM-only developer preview. It is not `METAL`/`G0`/`G1`
qualification, makes no physical-hardware claim, and never writes
`planning/state.json` or the planning ledger. All build and verification outputs stay
under `target/vm-preview/` and `target/verify-out/VM_PREVIEW/`.

## Environment and pins

Use `python3` resolving to the pinned Python **3.15** when running `build/verify.py`
pin-gated commands (the pin gate rejects other major.minor versions); Python 3.10+
stdlib is the minimum for scripts. The pinned build/verification tools are Rust stable
**1.99.1**, Rust nightly **1.102.0-nightly** (`build-std` + `rust-src`), QEMU
**11.1.4**, and the EDK2 x86-64 code / i386 vars images recorded in
`build/pins.lock.json`. This workspace uses a local wrapper on `PATH` for the pinned
toolchain/QEMU binaries as needed; `./build/verify.py check-pins` verifies the active
environment against `build/pins.lock.json` (including QEMU 11.1.4 and firmware
hashes). All verification commands run 100% offline.

## Build preview artifacts (offline)

`python3 -B build/build_vm_preview.py --out-dir target/vm-preview` runs all four steps
below in one command (pass `--rune-source` / `--bytemuck-source` /
`--rune-vendor-dir` when needed), packs `desktop.elf` into AuxFS, and writes
`target/vm-preview/port-build.json` and `target/vm-preview/report.json` (the
packager report).

```sh
ROOT=$PWD
OUT="$ROOT/target/vm-preview"
mkdir -p "$OUT"

# 1. Unprivileged runtime ELF for the interactive desktop.
python3 -B runtime/auxos/tools/build_port.py \
  --bin auxos-vm-desktop \
  --output "$OUT/auxos-vm-desktop.elf" \
  --work-dir "$OUT/stage" \
  --target-dir "$OUT/user-target" \
  --report "$OUT/port-build.json"

# 2. Production UEFI loader (A/B slot aware).
( cd "$ROOT/boot" && cargo +stable build -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --release --offline --locked \
  --target-dir "$OUT/target" )

# 3. Preview kernel with the embedded runtime ELF fallback.
( cd "$ROOT/boot" && \
  AUXOS_VM_USER_ELF="$OUT/auxos-vm-desktop.elf" \
  cargo +nightly build -p auxos-boot-kernel --features vm-preview \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target x86_64-unknown-none --release --offline --locked \
  --target-dir "$OUT/target" )

# 4. Deterministic GPT/FAT32 raw image and El Torito EFI ISO.
python3 -B build/vm_image.py \
  --loader "$OUT/target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi" \
  --kernel "$OUT/target/x86_64-unknown-none/release/auxos-boot-kernel" \
  --auxfs-file "desktop.elf=$OUT/auxos-vm-desktop.elf" \
  --raw "$OUT/auxos-vm-preview.img" \
  --iso "$OUT/auxos-vm-preview.iso" \
  --report "$OUT/image-report.json"
```

`vm-preview` is a separate kernel feature; `AUXOS_VM_USER_ELF` embeds the
`auxos-vm-desktop` ELF as a fallback while the raw image also carries `desktop.elf`
in AuxFS. The image packager emits deterministic raw GPT/FAT32 and ISO9660/El Torito
(`0xEF`) images plus a `schema=auxos.vm_image.report.v1` JSON report with loader,
kernel, slot A/B, `boot_slot`, `boot_cfg_sha256`, GPT/ESP/FAT32/ISO hashes, and raw
AuxFS fields.

Raw layout: `auxos-vm-preview.img` is **97 MiB** (101,711,872 bytes) with a 48 MiB
FAT32 EFI System Partition at 1 MiB and a **32 MiB (65,536-sector) AuxFS v2 data
partition at LBA 131072** (64 MiB), plus backup GPT slack. The packager formats AuxFS
v2 (magic `AUXFS2\0\0`, dual CRC-protected superblocks, 32-sector journal, metadata
directory/bitmap, 256 KiB extents, up to 64 files at 8 MiB each) and places
`desktop.elf` there; `report.raw.auxfs_files` lists `["desktop.elf"]`. Both the FAT32
ESP and the ISO FAT16 boot image carry `KERNEL_A.ELF`, `KERNEL_B.ELF`, and
`BOOT.CFG` (active slot `a` by default; `--kernel-b` and `--boot-slot` override).
The ISO is ~19 MiB (19,947,520 bytes) and has no AuxFS partition, so ISO boot uses the
embedded desktop ELF and an in-memory workspace.

## Unit and static tests (observed final results)

| Command | Result |
| --- | --- |
| `python3 -B build/tests/test_vm_image.py` | **15 passed** |
| `python3 -B -m unittest discover -s verify/vm_preview/tests` | **43 passed** (`test_drill.py` 25, `test_new_ui.py` 18) |
| `python3 -B verify/vm_preview/run_module_tests.py` | **165 passed, 0 failed, 16 modules** |
| `python3 -B -m unittest build.tests.test_verify` | **26 passed** (needs pinned PATH wrapper + Python 3.15; pins match QEMU 11.1.4 and firmware hashes) |
| `cargo +stable test --workspace --offline --locked` | **301 passed across 44 workspace members** |

- **Image packager tests (`build/tests/test_vm_image.py`):** raw GPT/MBR headers and
  CRCs, FAT32/FAT16 structures and payloads, AuxFS v2 partition/superblock layout at
  LBA 131072, sorted extent placement and validation errors, rejection of ESP/data
  overlap, ISO9660/El Torito layout, deterministic builders and image hashes, label
  handling, CLI reports and `--auxfs-file`, dual-slot packaging (`KERNEL_A.ELF`,
  `KERNEL_B.ELF`, `BOOT.CFG`, `--kernel-b`, `--boot-slot`), and boot-config/slot
  validation.
- **Drill/UI unit tests (`verify/vm_preview/tests`):** P6 PPM parsing, pixel stats,
  PPM-to-PNG chunks/CRCs, preview error/report helpers, text-to-key mapping, serial
  helpers, non-leaking terminal digest markers, snapshot saved/restored marker
  parsers, audit-loaded marker parsing, entropy marker checks and virtio-rng pinning,
  Grant key sequence/state fragments, lock markers/passphrases, plaintext canary
  scanning (including chunk boundaries and the draft canary), defaults/modes, and
  `drill.py` drive parameter/CLI checks.
- **Runtime module tests (`verify/vm_preview/run_module_tests.py`):** compile and run
  host Rust tests in a temporary harness for 16 `no_std` runtime modules — 10 wired
  into the desktop ELF plus 6 library-only codecs/models; the desktop ELF build
  disables `#[cfg(test)]` and the library-only modules are not linked into it:
  `vm_crypto` (8), `vm_session` (7), `vm_effects` (15),
  `vm_supervisor` (10), `vm_upgrade` (10), `vm_app_manifest` (9), `vm_net_policy`
  (12), `vm_fs_proto` (12), `vm_display_proto` (9), `vm_storage_service` (12),
  `vm_storage_client` (9), `vm_audit` (10), `vm_snapshot` (4), `vm_snapshot_store`
  (14), `vm_vault` (14), `vm_launcher` (10). Report is written to
  `target/verify-out/VM_MODULE_TESTS/report.json` by default.
- **Verifier tests (`build/tests/test_verify.py`):** pin-gate failure paths,
  workspace/graph checks, wave wiring, VM_PREVIEW subcommands/parsing, mocked
  build/drill success/failure/extended/skip paths, and repro-vm-preview comparison.
- **Workspace Rust tests:** 301 passing tests across all 44 root workspace members
  (root workspace stays zero-external-crate; nested boot/kernel/runtime tests are
  covered by the image/module/standalone checks above).

## Core QEMU drill (`verify/vm_preview/drill.py`)

`drill.py` boots the image under QEMU OVMF with `-device virtio-rng-pci,addr=0x4`
(pinned away from virtio-blk PCI discovery), reads serial logs, captures settled
framebuffer screendumps through the QEMU monitor (waiting for consecutive equal dumps
after a 0.2 s delay so the display surface is stable), injects PS/2 keyboard and mouse
events, and checks serial state transitions against frame-hash changes. In raw mode it
copies the image to a temporary writable disk, drives the desktop, then reboots the
same disk copy to verify encrypted persistence. Local defaults are
`/opt/homebrew/bin/qemu-system-x86_64` and Homebrew
`edk2-x86_64-code.fd`/`edk2-i386-vars.fd`; the firmware vars template is copied per
run.

```sh
python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.img --mode raw \
  --out-dir target/verify-out/VM_PREVIEW/local-raw \
  --report target/verify-out/VM_PREVIEW/local-raw/report.json \
  --timeout 120
```

The drill checks, in order:

1. Boot markers, absence of failure markers, hardware entropy marker
   (`AUXOS_VM_ENTROPY status=ready source=virtio-rng|rdrand`, never
   `timer-fallback`), loader slot marker, storage/workspace markers.
2. Lock/setup screen (`AUXOS_VM_LOCK status=locked mode=setup`) and screenshot 0
   `lock-setup`; types `auxostest` + `Tab` + `auxostest` + `Enter` with per-key
   length markers, waits for `AUXOS_VM_LOCK status=setup reason=created`,
   `status=unlocked mode=setup attempts=0`, `AUXOS_VM_AUDIT status=loaded ...`, and
   `AUXOS_VM_DESKTOP status=ready ...`; screenshots `home`.
3. Function keys `F2`–`F8` open/raise Notes, Files, Terminal, Draft, Settings,
   System, Grant with changed frames and exact `AUXOS_VM_KEY` state fragments plus
   screenshots (`notes`, `files`, `terminal` after the write, `settings`, `system`,
   `grant`).
4. Terminal `write hello helloauxos` expecting a non-leaking digest marker
   (`output_len`/`output_sha256`/`first_len`/`first_sha256`, no plaintext), then
   `snap save s1` expecting `AUXOS_VM_SNAPSHOT status=saved name=s1 bytes>0 chunks>0`
   and matching terminal digest (`terminal-snap`).
5. Draft `Enter` proposes `AUXOS_VM_EFFECT status=proposed id=1 kind=draft_apply
   bytes=...` (`draft-proposed`); `Tab`, `Enter` approves and applies `draft.md`
   (`approved` + `applied id=1 path=draft.md`, `draft-applied`); a second `Enter`
   proposes id 2 and `Esc` denies it (`status=denied id=2 ...`).
6. Settings `Enter` toggles theme; System `Tab` cycles Grants → Effects → Audit →
   Snapshots with `AUXOS_VM_SYSTEM tab=...` markers and screenshots
   `system-effects`, `system-audit`, `system-snapshots`.
7. Grant `Tab`, `Enter`, `R`, `Tab`, `Enter` matches the exact 5-step state fragments
   (`tab`, `ret`, `r`, `tab`, `ret`) and leaves the grant revoked.
8. Pointer drag on the Grant title bar moves it (`AUXOS_VM_WINDOW status=moved
   app=Grant ...`). Pointer click on the Home dock icon opens Home
   (`AUXOS_VM_MOUSE status=click ... app=Home ...`, `mouse-home`).
9. Click the menu-bar Apps button: expects
   `AUXOS_VM_APPS status=open entries=8 builtin=8 installed=0` (`apps-overlay`);
   `Esc` closes it (`AUXOS_VM_APPS status=closed`).
10. Raw mode only: verifies plaintext canaries are absent from the image before boot
    and after boot 1, reboots the same disk copy into `mode=unlock` (`lock-unlock`),
    rejects `wrongpass` (`AUXOS_VM_LOCK status=error mode=unlock
    reason=bad_passphrase attempts=1`, no ready/workspace markers), unlocks with
    `auxostest` (`status=unlocked mode=unlock attempts=1`), checks persistent audit
    loaded (`entries>0 discarded=0`), runs `cat hello` and `cat draft.md` expecting
    digest markers (`persisted`), overwrites `hello` with `other`, runs
    `snap restore s1` (expects `restore proposed; awaiting approval`,
    `AUXOS_VM_SNAPSHOT status=proposed`, `AUXOS_VM_EFFECT status=proposed id=1
    kind=snapshot_restore`, `snapshot-restore-proposed`), approves with `Tab`/`Enter`
    (`AUXOS_VM_EFFECT status=applied id=1 kind=snapshot_restore`,
    `AUXOS_VM_SNAPSHOT status=restored name=s1 files=...`, `snapshot-restored`),
    verifies `cat hello` returns the snapshot content, and scans the disk again for
    plaintext canaries (`helloauxos`, `# Draft\n\n## ideas.md`) — all absent.

Expected pass markers:

```text
VM_PREVIEW_DRILL status=pass mode=raw screenshots=20 keys=5 persistence=1 report_sha256=...
VM_PREVIEW_DRILL status=pass mode=iso screenshots=16 keys=5 persistence=0 report_sha256=...
```

`keys=5` is the reported Grant key-sequence length, not the total injected
keystrokes. A failure prints `VM_PREVIEW_DRILL status=fail error=...` to stderr and
exits nonzero. Raw screenshots (20): `lock-setup`, `home`, `notes`, `files`,
`terminal`, `terminal-snap`, `draft-proposed`, `draft-applied`, `settings`, `system`,
`system-effects`, `system-audit`, `system-snapshots`, `grant`, `mouse-home`,
`apps-overlay`, `lock-unlock`, `persisted`, `snapshot-restore-proposed`,
`snapshot-restored`; ISO (16) stops after `apps-overlay`. `--no-keys` stops after the
initial lock-setup screenshot (one screenshot, no persistence). The default
`--timeout` is 60 s; use `--timeout 120` for local TCG emulation.

## Extended drills

Run directly or through `./build/verify.py vm-preview --extended` (add
`--modes both` to include ISO A/B coverage):

```sh
python3 -B verify/vm_preview/entropy_drill.py \
  --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/entropy \
  --report target/verify-out/VM_PREVIEW/extended/entropy/report.json

python3 -B verify/vm_preview/net_drill.py \
  --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/net \
  --report target/verify-out/VM_PREVIEW/extended/net/report.json

python3 -B verify/vm_preview/ab_drill.py \
  --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/ab-raw \
  --report target/verify-out/VM_PREVIEW/extended/ab-raw/report.json

python3 -B verify/vm_preview/ab_drill.py \
  --image target/vm-preview/auxos-vm-preview.iso \
  --out-dir target/verify-out/VM_PREVIEW/extended/ab-iso \
  --report target/verify-out/VM_PREVIEW/extended/ab-iso/report.json
```

- **`entropy_drill.py`** (`schema=auxos.vm_preview.entropy_drill.v1`): boots with
  `virtio-rng-pci,addr=0x4` and (`qemu64`, no RDRAND) asserts
  `AUXOS_VM_ENTROPY status=ready source=virtio-rng ...`, `AUXOS_VM_CAPS status=pass`,
  and the lock screen; boots without any RNG device and asserts
  `AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0`,
  submits a setup passphrase through the monitor, and asserts fail-closed
  `AUXOS_VM_LOCK status=error mode=setup reason=no_entropy attempts=0`. Observed:
  passed (with RNG ready; without RNG degrades and fails closed).
- **`net_drill.py`** (`schema=auxos.vm_preview.net_drill.v1`): boots with
  `-netdev user,id=n0 -device virtio-net-pci,netdev=n0,addr=0x3` and asserts
  `AUXOS_VM_NET status=present mac=... link=up` with non-zero unicast MAC +
  `AUXOS_BOOT_READY status=ok`; boots `-net none` and asserts
  `AUXOS_VM_NET status=absent reason=...` + boot ready. Observed: passed (present
  mac/link with netdev; absent without).
- **`ab_drill.py`** (`schema=auxos.vm_ab_drill.report.v1`): extracts the loader and
  slot kernels from the raw GPT ESP or ISO FAT16 boot image, deterministically
  rebuilds case images via `build/vm_image.py`, and boots 8 cases under QEMU/OVMF:
  `clean_active_a`, `clean_active_b`, `fallback_missing_a`, `fallback_invalid_a`,
  `fallback_missing_b`, `malformed_boot_cfg`, `legacy_no_boot_cfg`, and
  `both_slots_invalid` (expects both `SLOT_FAIL` records, `AUXOS_LOADER_ERROR
  reason=both_slots_failed`, QEMU exit 41, no boot ready). It also checks
  `AUXOS_LOADER_SLOT` ordering before `AUXOS_BOOT_RECORD`/`AUXOS_BOOT_READY` and no
  forbidden panic/failure markers after ready. Observed: **8/8 cases pass for raw and
  8/8 for ISO**. Prints `VM_AB_DRILL status=pass mode=raw|iso cases=8 passed=8
  failed=0 report_sha256=...`.

## Pin-gated verifier entry points

```sh
./build/verify.py check-pins
./build/verify.py vm-preview                       # unit tests + offline build + raw drill
./build/verify.py vm-preview --modes both --extended  # raw+ISO + entropy/net/AB drills
./build/verify.py repro-vm-preview                 # two isolated builds, compare artifact hashes
```

`build/verify.py vm-preview` runs the pin gate first, then the drill/UI unit tests
(43), image packager tests (15), runtime module tests (165 across 16 modules), the
offline build wrapper, the core drill(s), and (with `--extended`) the entropy, net,
and A/B drills. It writes a task report under `target/verify-out/VM_PREVIEW/report.json`
with `qualification=vm_preview_only`, `software_only=true`, `physical_status=blocked`,
test/build/drill markers and artifact hashes; it never records a `planning/state.json`
pass. Useful options: `--skip-build`, `--skip-drill`, `--modes raw|iso|both`,
`--qemu`, `--code-firmware`, `--vars-template`, `--rune-source`,
`--bytemuck-source`, `--rune-vendor-dir`. `repro-vm-preview` builds twice in isolated
directories and compares the runtime ELF, loader, kernel, raw image, ISO, and image
report hashes.

Observed final result on this workspace revision: `./build/verify.py vm-preview
--modes both --extended` reported `status=passed` with `qualification=vm_preview_only`,
`software_only=true`, `physical_status=blocked`, `full_task_passed=false`, blocker
`physical_hardware`; `./build/verify.py repro-vm-preview` reported `status=passed`
with `byte_identical=true` and identical artifact hashes (matching the table in
[VM_PREVIEW.md](VM_PREVIEW.md#build-offline)).

## Boot and kernel guards exercised by the preview

- Preview failures (`AUXOS_VM_PREVIEW_FAIL`, `AUXOS_VM_DESKTOP_FAIL`,
  `AUXOS_VM_APP_LOAD_FAIL` where applicable, `AUXOS_VM_FAIL`) exit or fall back with
  markers; drills reject `AUXOS_PANIC`, `AUXOS_VM_FAIL`, `AUXOS_VM_PREVIEW_FAIL`,
  `AUXOS_VM_DESKTOP_FAIL`, and `AUXOS_HANDOFF_REJECTED`.
- `run_vm_preview` requires the desktop task to reach `Zombie` with exit status 0,
  zero reclaim errors, and allocated frames restored to the pre-launch baseline.
- `cap_table.rs` selftest checks grant/lookup/generation mismatch/duplicate/revoke
  and the 7 preview grants; boot logs `AUXOS_VM_CAPS status=pass handles=7
  selftest=ok`.
- `fb.rs` rejects non-4-byte-aligned bases (`fb_unaligned`), invalid stride/size,
  overflow, and ranges outside the 4 GiB direct map; source frames are bounded to
  1024×768 and copied row-by-row through validated user memory.
- `block.rs` uses legacy virtio-blk I/O BAR0 only, disables MSI-X, writes the PCI
  command register as a 16-bit word, programs only the legacy queue PFN register, and
  rejects modern MMIO-only `0x1042` devices.
- `rng.rs` never returns timer material as secrets: without hardware entropy it
  reports degraded and `SYS_RANDOM` fails; auth/workspace setup surfaces `no_entropy`.
- `auxfs_ro.rs` validates primary/backup superblock agreement, journal replay
  generation/CRC, metadata CRCs, directory entries, and bitmap/extent consistency
  before loading `desktop.elf`; invalid/missing disk app falls back to embedded ELF
  with `AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason=... fallback=embedded`.
- `SYS_LOG` rejects control characters (and `U+2028`/`U+2029`) and messages above 240
  UTF-8 bytes; user copies use SMAP-safe `stac`/`clac` windows with `AC` cleared on
  every kernel entry. The desktop pointer auto-hides after 2 s idle or on keyboard
  input. The raw-image canary scan verifies workspace writes are ciphertext-only at
  rest (no plaintext `helloauxos` or draft canary in the image before boot, after
  boot 1, or after reboot).

## Expected serial markers

A successful raw boot includes (order varies with device probe results):

- `AUXOS_LOADER_CFG status=ok active=a` (or `status=missing|malformed ... active=a`)
- `AUXOS_LOADER_SLOT active=a selected=a fallback=0` (or `active=b ...`, `fallback=1`)
- `AUXOS_VM_MOUSE status=present` (or `status=unavailable reason=...`)
- `AUXOS_VM_STORAGE status=present sectors=198656` on the raw image (ISO:
  `status=absent reason=...`)
- `AUXOS_VM_ENTROPY status=ready source=virtio-rng|rdrand rdrand=... virtio_rng=...`
  (or `status=degraded source=timer-fallback rdrand=0 virtio_rng=0`)
- `AUXOS_VM_NET status=present mac=... link=...` (or `status=absent reason=...`)
- `AUXOS_BOOT_READY status=ok`
- `AUXOS_VM_CAPS status=pass handles=7 selftest=ok`
- `AUXOS_VM_PREVIEW status=booting mode=interactive`
- `AUXOS_VM_APP_LOAD source=disk file=desktop.elf bytes=...` (raw) or
  `source=embedded file=embedded bytes=...` (ISO)
- `AUXOS_VM_PREVIEW_KERNEL status=launched pid=4 entry=0x40000000`
- `AUXOS_VM_DESKTOP status=start width=640 height=400`
- `AUXOS_VM_LOCK status=locked mode=setup` (or `mode=unlock`), input/focus/length
  markers, and `AUXOS_VM_LOCK status=setup reason=created` +
  `AUXOS_VM_LOCK status=unlocked mode=setup attempts=0` (or
  `status=unlocked mode=unlock attempts=N`)
- `AUXOS_VM_AUDIT status=loaded entries=N discarded=N`
- `AUXOS_VM_WORKSPACE storage=persistent|memory notes=N`
- `AUXOS_VM_DESKTOP status=ready mode=interactive storage=persistent|memory notes=N`
- `AUXOS_VM_DESKTOP status=app app=... windows=...`
- `AUXOS_VM_DESKTOP status=frame app=... windows=... instances=... storage=...
  draft=... grant=... sha256=...`
- `AUXOS_VM_KEY key=... app=... windows=... focus=... grant=... grant_focus=...
  reads_ok=... reads_denied=... counter=... draft=... note=... tab=...
  pending_effect=...` (`key=redacted` for terminal typing)
- `AUXOS_VM_TERMINAL status=ok op=... output_len=... output_sha256=... first_len=...
  first_sha256=...` (digest-only; no plaintext command output)
- `AUXOS_VM_EFFECT status=proposed|approved|applied|denied|expired ...`
- `AUXOS_VM_SNAPSHOT status=saved|proposed|restored|deleted|rejected|expired ...`
- `AUXOS_VM_SYSTEM tab=grants|effects|audit|snapshots`
- `AUXOS_VM_MOUSE status=click x=... y=... app=... windows=...`
- `AUXOS_VM_WINDOW status=moved app=Grant x=... y=...`
- `AUXOS_VM_APPS status=open entries=8 builtin=8 installed=0` /
  `AUXOS_VM_APPS status=closed` (and `AUXOS_VM_LAUNCH status=...` when activating
  launcher entries)
- On persistence reboot (raw): `AUXOS_VM_LOCK status=locked mode=unlock`, wrong
  passphrase `reason=bad_passphrase attempts=1`, then unlock, audit load, encrypted
  `cat hello` / `cat draft.md`, `write hello other`, `snap restore s1` proposal,
  approval, `AUXOS_VM_SNAPSHOT status=restored name=s1 files=N`, restored `cat hello`.

Expected Grant key sequence and state (after opening Grant with `F8`, with four
windows open and `focus=0` being the app card focus):

1. `Tab` → `app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=0`
2. `Enter` → `app=Grant windows=4 focus=0 grant=GRANTED grant_focus=1 reads_ok=0 reads_denied=0 counter=1`
3. `R` → `app=Grant windows=4 focus=0 grant=REVOKED grant_focus=1 reads_ok=0 reads_denied=0 counter=1`
4. `Tab` → `app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=0 counter=1`
5. `Enter` → `app=Grant windows=4 focus=0 grant=REVOKED grant_focus=0 reads_ok=0 reads_denied=1 counter=1`

## UTM (Apple Silicon) notes

UTM cannot hardware-virtualize x86-64 on Apple Silicon:

- Create an **Emulate** x86-64 VM, leave **Use Hypervisor** off, and enable **UEFI Boot**.
- Enable **Force PS/2 controller** under **Settings → QEMU**. The preview uses the
  emulated PS/2 keyboard and auxiliary PS/2 mouse; without this setting, keyboard and
  mouse input do nothing.
- Use UTM's capture-cursor mode and click inside the VM window so input reaches the VM.
- Hardware entropy is required for lock-screen setup (`RDRAND` or a virtio-rng
  device). If boot logs degraded timer-fallback entropy, add a virtio-rng device or
  setup fails closed with `no_entropy`.
- Prefer attaching `target/vm-preview/auxos-vm-preview.img` as a writable raw drive
  (virtio) for encrypted AuxFS persistence. The `.iso` as a CD/DVD image is read-only
  with the embedded desktop ELF and an in-memory workspace (fresh setup each boot; ISO
  boots are verified under OVMF 4M on Linux/KVM).

## Scope limits

- VM-only verification; no physical qualification, no `METAL`/`G0`/`G1` pass, and no
  planning-ledger or handoff-file writes. The ledger remains at 26/64 with
  `ready: ["METAL"]`.
- Raw persistence is the AuxFS v2 filesystem (journaled metadata, dual superblocks,
  CRC-32, bitmaps, extent reclaim, up to 64 files/8 MiB each) under the `VaultFs`
  xchacha20-poly1305 envelope layer. ISO CD boot has no writable block device and uses
  an in-memory encrypted workspace with fresh setup each boot. The loader A/B slots
  have per-boot fallback only; OS-driven switching/rollback and `vm_upgrade`
  integration are not wired.
- No physical hardware, no live network stack/sockets (the kernel probes virtio-net
  and exposes status/MAC metadata only; `vm_net_policy` is library-only), no installer,
  no multi-user accounts, no separate process launch for installed app manifests, no
  service supervisor processes (System Tasks shows a static preview registry), no
  manual lock/logout or idle auto-lock UI after unlock, and no physical
  display/NVMe/NIC/USB/HID drivers. Input is emulated PS/2 only; mouse support is
  left-click plus title-bar drag (no wheel, right-click, or resize), and the headless
  drill injects keyboard events plus title-bar drag, dock click, and Apps-button
  clicks. Physical IOMMU, TPM, power-cut, Secure Boot, and AArch64 boot (target
  scaffold only, unbuilt/unbooted) remain out of scope.
- Raw drills use local QEMU/OVMF on macOS or Linux/KVM OVMF 4M; ISO drills use the
  OVMF 4M/KVM path above on an x86-64 Linux host (or equivalent firmware paths).
  Final observed result on the final build: raw drill passed (20 screenshots, keys=5,
  persistence=1), ISO drill passed (16 screenshots, persistence=0), entropy/net/ab
  drills passed (8/8 raw and ISO for A/B). Rerun after any image rebuild before
  claiming a new pass.

## Artifacts and reports

| Path | Produced by | Contents |
| --- | --- | --- |
| `target/vm-preview/auxos-vm-desktop.elf` | `build_port.py` | Runtime ELF used as `AUXOS_VM_USER_ELF` and packed as AuxFS `desktop.elf` |
| `target/vm-preview/port-build.json` | `build_port.py --report` | Build provenance and ELF SHA-256 |
| `target/vm-preview/stage/`, `user-target/` | `build_port.py` | Staged runtime workspace and cargo target |
| `target/vm-preview/target/` | loader/kernel cargo builds | `x86_64-unknown-uefi/release/auxos-uefi-loader.efi`, `x86_64-unknown-none/release/auxos-boot-kernel` |
| `target/vm-preview/auxos-vm-preview.img` | `build/vm_image.py` | Deterministic 97 MiB GPT/FAT32 raw disk with 32 MiB AuxFS v2 partition at LBA 131072, `desktop.elf`, and A/B slot files |
| `target/vm-preview/auxos-vm-preview.iso` | `build/vm_image.py` | Deterministic ~19 MiB ISO9660 El Torito EFI image (read-only CD boot, embedded desktop fallback) |
| `target/vm-preview/report.json` | `build/build_vm_preview.py` (wrapper packaging step) | `auxos.vm_image.report.v1` hashes, slot/boot-config fields, GPT/FAT32/ISO layout, AuxFS offset/size/superblock/partition hash and `auxfs_files` |
| `target/vm-preview/image-report.json` | `build/vm_image.py --report` (explicit step) | Same packager report when invoked directly |
| `target/verify-out/VM_PREVIEW/local-raw/report.json` | `drill.py --report` | Raw run result: screenshots, frame hashes, lock modes, persistence/canary/snapshot details |
| `target/verify-out/VM_PREVIEW/local-raw/serial-boot1.log`, `serial-boot2.log` | `drill.py` | First-boot and persistence-reboot serial markers |
| `target/verify-out/VM_PREVIEW/local-raw/screen-N-stage.{ppm,png}` | `drill.py` | Screendumps (20 raw stages; 16 ISO stages) |
| `target/verify-out/VM_PREVIEW/report.json` | `build/verify.py vm-preview` | Task report with pin report, tests/build/drills, markers, logs, and screenshot files |
| `target/verify-out/VM_PREVIEW/raw/drill-report.json`, `iso/drill-report.json` | `build/verify.py vm-preview` | Per-mode drill reports under the verifier output directory |
| `target/verify-out/VM_PREVIEW/extended/{entropy,net,ab_raw,ab_iso}/report.json` | `build/verify.py vm-preview --extended` / drills | Extended drill reports and markers |
| `target/verify-out/VM_MODULE_TESTS/report.json` | `run_module_tests.py` | Per-module and aggregate runtime module test counts |

Omitting `--out-dir` writes directly under `target/verify-out/VM_PREVIEW/`; omitting
`--report` skips report JSON output.
