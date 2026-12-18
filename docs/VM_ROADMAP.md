# AuxOS VM Roadmap

Status: VM-first development track during the no-physical-hardware period. This roadmap is
planning documentation only. It does not modify `planning/state.json`, the graph, or any of
the seven verbatim handoff files, and it claims no physical qualification.

Ledger status remains **26 / 64 passed**, graph-ready task **`METAL`** only. Physical
`METAL`/`G0`/`G1` and the blocked hardware rows below stay open. See
[VM_PREVIEW.md](VM_PREVIEW.md) and
[ADR-0064](adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md).

## Current status

- Bootable x86-64 UEFI image: the production AuxOS freestanding kernel runs its
  VM/IPC/CAPS/SMP self-tests, then launches an unprivileged Ring-3 Rune desktop. The
  UEFI loader selects between `KERNEL_A.ELF` and `KERNEL_B.ELF` from a strict ASCII
  `BOOT.CFG` with per-boot fallback (legacy `KERNEL.ELF` supported; markers
  `AUXOS_LOADER_CFG/SLOT/SLOT_FAIL/ERROR`). The ESP and kernels are unsigned; OS-driven
  slot switching and mark-good/anti-downgrade are not wired.
- Kernel preview architecture: capability handle table (`cap_table.rs`, 7 use-only
  grants `BlockRead`/`BlockWrite`/`DisplayPresent`/`InputRead`/`Clock`/`Random`/`Net`,
  marker `AUXOS_VM_CAPS status=pass handles=7 selftest=ok`) gates preview syscalls
  instead of task-kind ambient checks. Syscalls: `SYS_LOG=1..SYS_MAP_ANON=7`,
  `SYS_PRESENT=8`, `SYS_KEY_READ=9`, `SYS_SLEEP_MS=10`, `SYS_BLK_INFO=11`,
  `SYS_BLK_READ=12`, `SYS_BLK_WRITE=13`, `SYS_MOUSE_READ=14`, `SYS_RANDOM=15`
  (`Capability::Random`, RDRAND/virtio-rng hardware sources; timer fallback is
  non-cryptographic and fails closed with `WouldBlock`/`no_entropy`), and
  `SYS_NET_INFO=16` (`Capability::Net`, packed present/link/MAC). Polled drivers cover
  legacy virtio-blk, polled i8042 PS/2 keyboard/aux mouse (IRQ bits cleared, AUX-safe
  reads, mouse success marker `0x4D_4F_55` at bits 40..63), legacy virtio-net with a
  raw frame driver (no TCP/IP stack or exposed frame syscall), and the UEFI GOP
  framebuffer. Security fixes include SMAP AC (`clac`) cleared on every kernel entry,
  bounded/control-free logging with marker/terminal digest-only serial output, PS/2
  polled config, PCI MSI-X bounded capability scans/16-bit command writes, and
  fault/reset paths for virtio devices.
- Boot-time proof and disk: the kernel re-validates the handoff and re-hashes live
  `.text`+`.rodata`; the read-only AuxFS v2 parser (`auxfs_ro.rs`) validates dual
  superblocks, journal generation match, full metadata/bitmap/extent/CRC consistency
  and streams `desktop.elf` from disk with embedded fallback (`AUXOS_VM_APP_LOAD`).
  The raw image is **97 MiB** with a **32 MiB AuxFS v2 partition at LBA 131072**, dual
  superblocks, journaled metadata redo, copy-on-write extents, extent bitmap, 64 files,
  8 MiB max file (desktop writes ≤16 KiB), crash recovery, and deletion reclaim. ISO
  boot has no block driver and uses an in-memory workspace.
- Login and encrypted workspace: the desktop starts on a passphrase setup/unlock lock
  screen (field cap `LOCK_INPUT_MAX = 128`, card `[172,64,296,264]`, keyboard only while
  locked; auth read/decode errors fail closed with `auth_corrupt`, setup refuses with
  `no_entropy` if hardware entropy is unavailable). Setup writes the raw 101-byte
  `auth` record (PBKDF2-HMAC-SHA256 default **120,000**, clamped **10,000..=250,000**,
  XChaCha20-Poly1305 key wrap with metadata in AAD); unlock derives the data key.
  `VaultFs` seals every workspace file (settings, notes, drafts, terminal files,
  `audit.log`, snapshots) as a name-bound XChaCha20-Poly1305 envelope using a fresh
  random 64-bit nonce seed per write from `SYS_RANDOM` (failure propagates
  `entropy_unavailable`; fail closed). Corrupt envelopes return `corrupt_file` and
  corrupt files are never overwritten/autosaved; passphrases and keys are zeroized.
  Lockout is in-memory (3 free attempts, 30 s doubling to 300 s, resets on reboot);
  there is one user, no key recovery/rotation, and deleting `auth` resets setup and can
  orphan encrypted files.
- Desktop: a windowed shell — 24 px menu bar with centered workspace pill, `Apps`
  button, `Net off` chip, `AuxFS` storage chip, and elapsed clock; six colorful desktop
  icons; overlapping movable 496×276 windows with 26 px title bars and four cascade
  slots (up to 4 visible); centered dock at `y = 328` — hosting eight apps (Home, Notes,
  Files, Terminal, Draft, Settings, System, Grant). Notes/settings/drafts/files persist
  encrypted in raw mode. System has five tabs (`Tasks`, `Grants`, `Effects`, `Audit`,
  `Snapshots`, menu click or keyboard tab switching); Tasks shows static preview
  manifest definitions, not running processes. Draft is deterministic and offline, and
  both Draft apply and snapshot restore require the effect approval modal (Deny default,
  one-shot apply, 60 s TTL, `Esc` denies). Snapshots are chunked generation-tagged
  v2-index stores (`vm_snapshot_store`) accessible from Terminal `snap
  save/list/restore/delete` and the System Snapshots tab; persistent encrypted audit
  (`audit.log`) loads on unlock (`AUXOS_VM_AUDIT`) and fills the full-width Audit tab.
  The Apps overlay uses `vm_launcher` over `VaultFs` manifests (built-in preview views
  open; installed manifests report preview-only not-launched statuses); Terminal `apps`
  lists the same. Terminal serial logs are digest-only (no plaintext command/output) and
  Terminal keys are redacted. Files shows human-readable sizes and measured truncation.
  Grant demonstrates focus, revocation, denied read, and independent counter behavior.
  The protected approval band (`y = 372..400`) is drawn last with pointer clamping and
  click rejection, but lives inside the single untrusted Ring-3 process.
- Visual design: clean, flat light/dark palettes (`runtime/auxos/src/vm_theme.rs`) with
  solid opaque fills, subtle 1 px borders, one restrained accent, dark cloud retune, and
  no neon gradients/glows/shadows; the reserved high-contrast palette is not selectable.
- Preview code paths:
  - `boot/uefi-loader/src/{main.rs,boot_cfg.rs,elf.rs}` — A/B slot `BOOT.CFG` parsing,
    bounded ELF loading/validation/measurement, per-boot fallback and cleanup; see
    [VM_AB_SLOTS.md](VM_AB_SLOTS.md).
  - `boot/kernel/src/fb.rs` — bounded GOP framebuffer validation (4-byte-aligned base,
    stride/size/direct-map bounds), scale-fit BGRA8 present; no device memory in Ring 3.
  - `boot/kernel/src/input.rs`, `mouse.rs` — polled PS/2 scan-code set 1 translation
    (`F1`–`F8` = `0x201..0x208`, arrows `0x101..=0x104`) and aux mouse packets/buttons.
  - `boot/kernel/src/block.rs`, `net.rs`, `rng.rs` — polled legacy virtio-blk,
    virtio-net (status/MAC probe + internal raw frame helpers), and hardware entropy
    (`RDRAND`/virtio-rng; fail-closed `AUXOS_VM_ENTROPY` ready/degraded markers).
  - `boot/kernel/src/cap_table.rs`, `auxfs_ro.rs`, `port_user.rs`, `sched.rs`,
    `syscall.rs` — capability handle checks, read-only AuxFS v2 loader, streaming ELF
    source loader, preview task launch/reclaim checks, syscall 1–16 ABI.
  - `runtime/auxos/src/vm_desktop.rs` — unprivileged Rune CPU desktop shell, lock/setup
    flow, apps, approval modal, System tabs, apps overlay, serial markers; with
    `vm_theme.rs`, `auxfs.rs`, `vm_vault.rs`, `vm_vault_fs.rs`, `vm_crypto.rs`,
    `vm_session.rs`, `vm_audit.rs`, `vm_snapshot.rs`, `vm_snapshot_store.rs`,
    `vm_effects.rs`, `vm_launcher.rs`, `vm_app_manifest.rs`, `vm_supervisor.rs`,
    `vm_terminal.rs`, `vm_editor.rs`, `vm_assistant.rs`.
  - `build/auxfs.py`, `build/vm_image.py`, `build/build_vm_preview.py` — deterministic
    AuxFS v2 writer, GPT/FAT32 raw image (A/B slot files + 32 MiB AuxFS partition) and
    El Torito EFI ISO, offline build wrapper.
  - `verify/vm_preview/{drill.py,entropy_drill.py,net_drill.py,ab_drill.py,run_module_tests.py}`
    — QEMU/OVMF raw/ISO drill (setup/unlock, wrong passphrase, encrypted persistence and
    plaintext-canary absence, terminal digest markers, Draft/snapshot-restore approval,
    snapshot save/restore, persistent audit load, apps overlay, pointer/UI paths; 20 raw /
    16 ISO screenshots), extended entropy/net/A-B drills, and the 16-module host runner.
- Build and verification: pins refreshed to this host — Python **3.15**, Apple clang
  **21.0.0**, **ld-27037.1**, SDK **27.0/26A425**, QEMU **11.1.4**, edk2_i386_vars SHA-256
  `4139...` (`build/pins.lock.json`); `verify.py` probes Darwin tools with
  `xcrun --sdk macosx`. See [VM_PREVIEW.md](VM_PREVIEW.md) §Build and
  [VM_TESTING.md](VM_TESTING.md) for offline commands (use `python3`). Observed host
  results: module runner **165 passed / 16 modules** (`vm_crypto`, `vm_session`,
  `vm_effects`, `vm_supervisor`, `vm_upgrade`, `vm_app_manifest`, `vm_net_policy`,
  `vm_fs_proto`, `vm_display_proto`, `vm_storage_service`, `vm_storage_client`,
  `vm_audit`, `vm_snapshot`, `vm_snapshot_store`, `vm_vault`, `vm_launcher`); Python
  tests **43** (25 drill + 18 UI); image tests **15**; build verifier tests **26/26**
  (with pinned PATH wrapper); workspace Rust tests **301 passed across 44 members**.
  `python3 -B build/verify.py vm-preview --out-dir target/verify-out/VM_PREVIEW --modes
  both` runs unit/image/module tests, the offline build, and QEMU drills;
  `--extended` adds entropy/net/A-B drills; `repro-vm-preview` runs two isolated builds
  and compares artifact hashes. Reports record `qualification: vm_preview_only`,
  `physical_status: blocked`, `full_task_passed: false`, blocker `physical_hardware`.
  Run reports/screenshots belong under `target/verify-out/VM_PREVIEW/` and are VM-scope
  only.
- Not present yet: OS-driven A/B slot switching/mark-good/anti-downgrade/verified boot
  or signatures; init/service supervisor running real processes; live Ring-3 service
  splits for storage/display RPC/network policy (their codecs/models are library-only);
  TCP/IP stack or socket syscalls / live network policy enforcement (virtio-net is a raw
  status/MAC driver with internal frame helpers); separate app-process launch
  (installed manifests are listed but not launched); multi-user accounts, key
  rotation/recovery, manual lock/logout or idle auto-lock UI; live agent/local
  model/collaboration runtime; installer; physical drivers/TPM/IOMMU/GPU/NPU; and any
  hardware qualification.

## Design direction

Implemented in the VM preview (`runtime/auxos/src/vm_theme.rs`): clean, minimal, calm,
flat solid colors, subtle 1 px borders, generous spacing, one restrained accent, and no
neon gradients, glass effects, glows, or shadows. Default daylight-sky light palette
(`canvas #CDE1F5` with flat cloud banks, `surface #FFFFFF`, `accent #1F6FEB`, pastel Home
card tints) and optional midnight dark palette (`canvas #0F141C`, `surface #1A202B`,
`accent #7CB7FF`) with the same layout; the reserved
high-contrast palette is defined but not selectable in Settings. The protected approval
band remains a distinct system-owned surface at the bottom (`y = 372..400`, 28 px) with a
clear `SYSTEM APPROVAL` label, always above untrusted app content and never occluded,
restyled, or routed by app content or pointer clicks. Status uses small text badges and
muted semantic fills rather than saturated highlights.

## V1 — Durable VM desktop

Goal: a usable persistent multi-app desktop in a VM, still no physical claims.

**Status: substantially delivered in the VM preview.** Delivered: polled legacy
virtio-blk driver and AuxFS v2 volume at LBA 131072 (dual superblocks, journaled
metadata redo, copy-on-write extents, bitmap validation, crash recovery, deletion
reclaim, 64 files, 8 MiB max file; raw image 97 MiB with 32 MiB partition; desktop
writes ≤16 KiB); encrypted workspace via login setup/unlock and `VaultFs` (PBKDF2-HMAC-
SHA256 `auth` 101-byte record default 120,000/clamped 10,000..=250,000, XChaCha20-
Poly1305 key wrap and name-bound file envelopes, random nonce seed per write from
`SYS_RANDOM`, fail-closed `no_entropy`/`entropy_unavailable`, zeroized passphrases/keys);
notes, settings, drafts, terminal files, `audit.log`, and snapshots persist encrypted
across raw reboot while ISO boot uses the honest read-only in-memory fallback; windowed
multi-app shell (24 px menu bar with Apps/Net off/AuxFS/clock chips, desktop icons,
overlapping movable 496×276 windows capped at 4 visible, centered dock) with Home, Notes,
Files, Terminal, Draft, Settings, System (5 tabs), and Grant; `F1`–`F8` app keys, `Esc`
close, apps overlay; PS/2 keyboard and mouse with left-click/title-bar drag and 2 s
pointer auto-hide; clean flat light/dark palette (dark cloud retune) with protected
approval band (`y = 372..400`); chunked workspace snapshots (`vm_snapshot_store` v2,
Terminal `snap ...`, System Snapshots, approval-gated restore); persistent encrypted
audit loaded on unlock; Draft and snapshot restore behind the approval modal (Deny
default, one-shot, 60 s TTL); files human sizes/measured truncation; terminal serial
digest-only logs; headless drill covering setup/unlock, plaintext-canary-free disk,
`F2`–`F8` navigation, terminal write/snapshot save, Draft approve/deny, Settings, System
tabs, Grant revoke/deny, title-bar drag, Home dock click, apps overlay, wrong-passphrase
rejection, and raw reboot persistence/snapshot restore (20 raw / 16 ISO screenshots).
Remaining V1 gaps: mouse support is left-click and title-bar drag without
wheel/right-click/resize, and the drill does not assert every pointer-reachable widget;
Task Inspector is represented by the System Tasks tab (static preview manifests) rather
than a separate live process inspector; final QEMU drill artifacts belong under
`target/verify-out/VM_PREVIEW/`.

- Persistence: virtio-blk driver in the kernel, minimal block service, AuxFS mount and
  crash-consistent metadata with explicit write flushes; document volume layout and
  recovery behavior.
- Multi-app desktop with apps launched from the session:
  - Home/Launcher, Notes editor (create/edit/save to AuxFS), Files (browse/read/write
    workspace), Terminal (bounded shell over existing services), Settings (theme, volume
    info, session info), Task Inspector, Grant Inspector.
- Input: PS/2 keyboard plus PS/2 mouse (i8042 aux port), pointer events, click/drag,
  cursor presentation. Keep input capture explicit and the approval band immune to
  untrusted windows.
- UI: clean daylight-sky default theme (soft sky wallpaper with flat clouds, frosted chrome,
  colorful app icons, pastel cards) and optional calm midnight dark mode; consistent spacing,
  one accent, subtle 1px borders; redesign the grant inspector into the app model.
- Verification: headless QEMU drill with keys and mouse injection, persistence across
  reboot, AuxFS flush/usage checks, frame assertions. Add evidence under
  `docs/`/`verify/vm_preview/` without editing the planning ledger.

## V2 — Real system structure

Goal: turn the preview into a real small OS rather than one embedded program.

**Status: partially delivered.** Delivered: AuxFS v2 persistence with journaling,
copy-on-write, crash recovery, and deletion reclaim on the raw VM image; persistent
encrypted Settings/theme; single-user passphrase setup/unlock/lockout (`vm_session`) with
PBKDF2-HMAC-SHA256 + XChaCha20-Poly1305 `auth` record and hardware-kernel entropy
(`SYS_RANDOM`, fail-closed without RDRAND/virtio-rng); encrypted workspace envelopes
(`VaultFs` over `vm_vault`) covering every workspace file plus persistent encrypted
`audit.log` and snapshots; live windowed multi-app unprivileged Ring-3 desktop with
keyboard/mouse; kernel loads `desktop.elf` from AuxFS v2 through a validated streaming
ELF loader with embedded fallback; capability-handle-gated preview syscalls (`cap_table`,
7 grants, objects 1–6); app launcher manifest registry over `VaultFs` (preview views and
installed-manifest statuses, no separate process launch); encrypted chunked snapshots
wired into Terminal/System with approval-gated restore; A/B loader slots with strict
`BOOT.CFG` parsing and per-boot fallback. Still missing: OS-driven A/B slot
switching/mark-good/anti-downgrade, signed/verified boot and recovery, an init/service
supervisor launching real Ring-3 services with on-disk definitions, live storage/display
IPC service splits, multi-user accounts/per-user data roots, key rotation/recovery, and
separate app-process launch with manifest/signature enforcement by a supervisor.

- ELF apps loaded from AuxFS by the kernel loader: bounded headers, W^X segments, granted
  capabilities per app, no ambient authority.
- Init/service supervisor: service definitions on disk, spawn/restart policy, bounded
  capability handoff, clean shutdown; existing `services/` contracts reused where they fit.
- Live IPC and capability use between desktop apps and services (display, input, storage,
  notes), with explicit handles and revocation visible in Grant Inspector.
- User session/login: local account setup, password or key auth, per-user data roots.
- Encrypted storage: authenticated encryption for user data at rest, key wrapping tied to
  the session; documented key handling and honest limits under VM emulation.
- Update/recovery: A/B VM images or kernel/app slots, verified boot selection, read-only
  recovery mode and rollback. Keep emulated trust anchors clearly labeled as test keys.
- Verification: boot-to-login drill, ELF load positive/negative tests, service crash and
  restart, IPC denial tests, encrypted-volume tamper tests, A/B switch and rollback drills.

## V3 — Connected and agentic desktop

Goal: make the desktop useful for real work while preserving approval integrity.

**Status: partial.** Delivered: polled legacy virtio-net driver wired at boot
(`AUXOS_VM_NET present/absent`, `SYS_NET_INFO=16` packed present/link/MAC under
`Capability::Net`; raw frame helpers internal only), with no TCP/IP stack or exposed
frame syscall; offline/deny-by-default `vm_net_policy` library model (not enforced live;
UI shows `Net off` / `denied (offline)`); effect approval pipeline wired for
`DraftApply` and `SnapshotRestore` (Deny default, one-shot, 60 s TTL, effect audit) and
deterministic offline Draft assembled from workspace notes into `draft.md` only through
that approval modal; persistent encrypted action audit (`vm_audit`) plus in-memory
effect audit; encrypted workspace snapshots wired to Terminal/System/approval; launcher
manifest overlay; System tabs Tasks/Grants/Effects/Audit/Snapshots; terminal serial logs
redacted to digests only. Still missing: any live TCP/IP/socket stack or DNS/proxy
enforcement, a real local model/agent, task-effect kernel service wiring, live
policy/usage enforcement, collaboration, and broader accessibility/compatibility work
beyond desktop keyboard basics.

- virtio-net with a scoped network service: explicit per-app connectivity grants, DNS and
  proxy policy, bounded queues, denial by default, offline mode.
- Integrate existing task/effect/audit/agent/views contracts into live VM paths:
  model-visible actions go through the Task/Effect protocol and are audited, with bounded
  budgets and visible provenance.
- Notes-to-draft assistant workflow: select note content, request a draft, show proposed
  text in a review surface, require explicit approval before writing back; no silent
  edits or sends.
- Task Inspector shows active tasks, effects, grants, and log tails; Grant Inspector shows
  and revokes app/service/network capabilities live.
- Collaboration/accessibility/compatibility where feasible in the VM: shared views with
  explicit owners, keyboard-only navigation and focus indicators, scalable text, and a
  clearly labeled compatibility boundary for imported tooling. Do not claim unimplemented
  hardware features.
- Verification: scripted VM workflows with network allow/deny, approval-to-apply and
  reject cases, audit completeness, and offline-mode checks.

## V4 — Reproducibility and reach

Goal: anyone can rebuild, test, and run the VM on a clean machine.

**Status: partial.** Delivered: deterministic offline image packager (GPT/FAT32 raw with
AuxFS v2 partition + A/B slot files/`BOOT.CFG`, and El Torito EFI ISO), `build/auxfs.py`,
`build/build_vm_preview.py` offline build wrapper, offline build/testing docs
(`docs/VM_PREVIEW.md`, `docs/VM_TESTING.md`), refreshed pin manifest for the actual host
(Python 3.15, clang 21.0.0, ld-27037.1, SDK 27.0/26A425, QEMU 11.1.4, firmware hashes),
headless QEMU/OVMF raw/ISO drill plus extended entropy/net/A-B drills, module runner
(16 modules / 165 tests), 43 Python tests (25 drill + 18 UI), 15 image tests, 26 build
verifier tests, 301 workspace Rust tests across 44 members, and `verify.py
vm-preview`/`repro-vm-preview` subcommands (repro checks two isolated x86 builds).
AArch64 readiness notes and the target scaffold (`runtime/auxos/aarch64-auxos-user.json`,
`docs/AARCH64_TARGET.md`) exist; no AArch64 kernel/loader/image/user ELF has been built
or booted. Still missing: a built/booted AArch64 port for native UTM virtualization,
compiler/toolchain port/ownership work, a recorded clean-machine double-build hash
comparison outside the `verify.py repro-vm-preview` subcommand, and the full automated VM
suite across all modes/failures on clean hosts.

- Clean-machine reproducible builds: document pinned toolchains and inputs, single offline
  build entry point, deterministic image/ISO outputs, hash manifest, and a clean-clone
  rebuild check on macOS and Linux (including Boat).
- Automated VM test suite: scripted QEMU/OVMF runs covering boot markers, input, apps,
  persistence, recovery, network policy, and failure cases; machine-readable reports under
  `target/verify-out/`; runnable locally and on Boat.
- Optional AArch64 port for native UTM virtualization: separate port profile once boot,
  loader, input, and storage abstractions are portable; keep the x86-64 emulation path
  documented. No hardware claims either way.
- Longer-term decisions: compiler/toolchain ownership strategy (pinned third-party vs
  self-hosted), and whether/when a real local model is viable for on-device assistance,
  with explicit size, license, offline, and budget criteria. Evaluate later; do not block
  V1–V3 on them.
- Verification: reproducible double-build hash comparison, clean-host suite run, optional
  AArch64 boot drill in UTM. Record toolchain and firmware versions in reports.

## Honestly blocked without physical hardware

These remain open and must not be marked passed from VM/emulation evidence:

- `METAL`, `G0`, physical `G1`; no physical reference workstation, serial rig, or G1
  peripheral/power-cut rigs attached.
- Hardware-qualified `DMA`, `IO`, `GPU`, `NPROBE`, `NPU`, `RENDER`, `PLACE`, `RADIO`,
  `POWER`, `MEDIA`, `DESK`; existing simulated/fixture software contracts are not hardware
  qualification.
- `FLEET`, physical `MOVE`, `POOL`, `FORK`, `MIGRATE`.
- Physical acceptance for gates `G0`–`G5`.

VM results (UEFI GOP, PS/2, virtio drivers, emulated devices) are labeled VM-scope only.
When a physical workstation and rigs become available, resume the physical path under
independent clean-revision verification; keep the VM track as a fast regression target.
The planning ledger stays untouched at 26/64 with `ready: ["METAL"]` throughout this VM
roadmap; any future ledger pass follows the existing independent verification process.
