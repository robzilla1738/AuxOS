# AuxOS VM Preview Threat Model and Security Architecture

Status: **VM-only developer preview threat model** (`docs/VM_PREVIEW.md`,
[ADR-0064](adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md)).
This describes the current `vm-preview` build and its preview-only controls. It makes
no physical security, hardware-root, or gate-pass claim; `planning/state.json` stays
untouched at **26 / 64 passed** with **`METAL`** the only ready task, and physical
`METAL`/`G0`/`G1` gates remain blocked.

## 1. Assets and trust boundaries

- **Boot loader and handoff (`boot/uefi-loader`, `boot/handoff`)**: `BOOTX64.EFI`
  reads a strict, bounded ASCII `\EFI\AUXOS\BOOT.CFG` (`auxboot v1\nactive=a|b\n`),
  selects `KERNEL_A.ELF`/`KERNEL_B.ELF` (legacy `KERNEL.ELF` fallback for slot A),
  validates ELF64 `PT_LOAD` segments, hashes the raw ELF and loaded immutable
  `.text`+`.rodata`, and builds the 256-byte `BootHandoff` v1. On a pre-jump failure it
  frees allocations and retries the other slot **per boot** (it never rewrites the
  ESP). The kernel validates the handoff and re-hashes its live `.text`+`.rodata`
  against `kernel_loaded_sha256`. The ESP, loader, kernels, and measurements are
  unsigned: this proves consistency, not authenticity, freshness, or rollback
  resistance. OS-initiated slot switching/mark-good/anti-downgrade are not wired.
- **Kernel (Ring 0, `boot/kernel`, feature `vm-preview`)**: owns page tables,
  scheduling, syscalls, every device path, and the single Ring-3 preview task. Current
  preview modules include `cap_table.rs` (per-task capability handles),
  `auxfs_ro.rs` (read-only AuxFS v2 parser for `desktop.elf`), `block.rs` (legacy
  virtio-blk), `fb.rs` (UEFI GOP framebuffer), `input.rs`/`mouse.rs` (polled i8042
  PS/2), `rng.rs` (RDRAND/virtio-rng hardware entropy with fail-closed policy),
  `net.rs` (polled legacy virtio-net Status/MAC driver), and the streamed ELF loader in
  `port_user.rs`. The kernel runs VM/IPC/CAPS/SMP self-tests before launching one
  Ring-3 task (`VM_PREVIEW_KIND = 7`).
- **Capability handles (`cap_table.rs`)**: each task has a fixed 8-slot handle table
  with generations. The preview task receives seven use-only grants: `BlockRead`,
  `BlockWrite`, `DisplayPresent`, `InputRead`, `Clock`, `Random`, and `Net` (objects
  1, 1, 2, 3, 4, 5, 6). Preview syscalls 8–16 check a live grant via
  `sched::current_has_cap` instead of trusting a task kind; tasks without grants fail
  with `NotPermitted`. `AUXOS_VM_CAPS status=pass handles=7 selftest=ok` is emitted at
  boot; `selftest()` checks grant/lookup/generation mismatch/duplicate/revocation,
  no-rights grants, and rollover. This is a single-process preview capability table,
  not a multi-service IPC authority system.
- **Ring-3 preview process (`runtime/auxos/src/vm_desktop.rs`)**: one unprivileged
  `VM_PREVIEW_KIND` task (`can_spawn: false`, isolated page tables, no device mapping)
  holds the desktop UI, lock/setup screen, `Session` state machine, `VaultFs`
  encrypted workspace over AuxFS/in-memory fallback, `vm_audit` log, snapshot store,
  launcher registry, effects queue, and serial markers in one address space.
  `VaultFs` seals every visible workspace file (settings, notes, drafts, terminal
  files, `audit.log`, snapshot chunks/indexes) as a name-bound XChaCha20-Poly1305
  envelope; the raw `auth` login record is the only unencrypted workspace file and is
  hidden/reserved.
- **Storage (`AuxFS v2`)**: raw GPT image is 97 MiB with a 32 MiB AuxFS partition at
  LBA 131072 (64 MiB). AuxFS v2 has dual CRC-checked superblocks, a journaled metadata
  redo commit with generation match, copy-on-write extents, bitmap validation,
  deletion reclaim, 64 files, and 8 MiB files (desktop wrapper writes ≤16 KiB).
  The kernel's read-only parser validates superblock/backup agreement, journal
  generation match, full metadata/entry/bitmap/extent consistency and CRCs before
  streaming `desktop.elf`; parse/validation failure falls back to the embedded ELF.
  ISO boot has no block driver and uses the in-memory `VaultFs` fallback.
- **Display and approval band**: kernel-owned GOP framebuffer; Ring-3 submits bounded
  BGRA8 frames via `SYS_PRESENT` (`fb::present_bgra` validates and copies user rows,
  and framebuffer memory is never mapped to Ring 3). The 28 px approval band
  (`y = 372..400`) is **drawn last by `vm_desktop.rs` inside the same untrusted
  Ring-3 process**, not by a separate kernel/compositor surface. The preview has no
  protected kernel-owned prompt.
- **Effects, audit, and snapshots**: Draft apply and snapshot restore use the in-process
  `EffectQueue` modal (Deny focused by default, explicit Approve, one-shot apply,
  60 s TTL, bounded audit ring). `audit.log` is persisted through `VaultFs`
  (sanitized bounded detail, CRC-32 per line) and loaded on unlock with longest-valid-
  prefix recovery; the System Audit tab shows both the persistent action log and the
  in-memory effect audit ring. Snapshot chunks/indexes (`AUXSIX1\0` v2 store over
  `AUXSNAP1` v1) are encrypted by `VaultFs`; restore is proposed as a `SnapshotRestore`
  effect and applied only after approval.
- **Entropy and crypto (`boot/kernel/src/rng.rs`, `vm_crypto.rs`, `vm_vault.rs`)**:
  kernel entropy requires a hardware source — CPU `RDRAND` when CPUID advertises it
  and bounded retries succeed, or legacy `virtio-rng` (PCI `1af4:1005` with legacy I/O
  BAR). Sources are mixed through SHA-256 with pool/counter state. If neither works,
  `init` emits `AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0
  virtio_rng=0`, and `fill`/`SYS_RANDOM` fail closed with `WouldBlock`; timer material
  is diagnostic only and never returned as secret bytes. Login/setup and vault writes
  therefore refuse to proceed (`no_entropy` / `entropy_unavailable`) rather than use
  timer keys. Pure-Rust crypto implements SHA-256, HMAC-SHA-256,
  PBKDF2-HMAC-SHA-256, ChaCha20, Poly1305, and XChaCha20-Poly1305 with constant-time
  tag compare and zeroization.
- **Not present as Ring-3 services**: `services/{identity,storage,supervisor,effects,
  evidence}` and the preview's `vm_storage_service`/`vm_storage_client`/`vm_fs_proto`/
  `vm_display_proto`/`vm_net_policy`/`vm_upgrade` models are libraries/host-tested
  models only (`vm_app_manifest`/`vm_launcher` are wired only into the in-process Apps
  overlay); the preview has no init/supervisor service, storage RPC process, separate
  app-process launch, live TCP/IP stack, agent, model, or collaboration stack.

## 2. Implemented controls

### 2.1 Kernel, boot, and device controls

- **Handoff and loader**: `auxos_boot_handoff::validate_raw` checks magic, ABI, flags,
  checksums, memory-map structure, and kernel-span placement; the kernel re-hashes live
  immutable segments and verifies the stack guard page and IDT breakpoint self-test.
  The loader bounds `BOOT.CFG` to 256 bytes and rejects non-ASCII/malformed records
  (defaulting active slot A), bounds kernel files to 32 MiB, rejects W+X/overlap/bad
  entry/out-of-range ELF segments, frees allocated pages and handoff buffers on failed
  slot attempts, and exits with `AUXOS_LOADER_ERROR reason=both_slots_failed` rather
  than booting stale bytes.
- **CPU and user-copy hardening**: kernel page tables are W^X with higher-half direct
  map; user page tables isolate mappings; EFER.NXE, CR0.WP, CR4.SMEP/SMAP are enabled
  when supported. `arch.rs` clears EFLAGS.AC (`clac`) on **every kernel entry** before
  handling a trap, so a Ring-3 task cannot leave SMAP disabled across entry.
  `uaccess.rs` validates non-overflowing user ranges below `0x0000_8000_0000_0000`,
  mapped leaves, and permissions, and wraps copies in bounded `stac`/`clac` windows.
  Unknown syscalls return `InvalidArgument`; `SYS_SPAWN` is denied by
  `can_spawn=false`; `SYS_PRESENT` rejects nonzero flags and caps frames at 1024×768;
  `SYS_SLEEP_MS` caps at 1000 ms; `SYS_RANDOM` bounds length to 1..=256 bytes and
  fails with `WouldBlock` on entropy fault.
- **Bounded logging and serial markers**: `SYS_LOG` accepts 1..=240-byte UTF-8, rejects
  control characters (and U+2028/U+2029), and queues bounded per-task events; failure
  markers are ASCII and exit via `EXIT_VM_FAILED`. Desktop serial logs are structured
  markers only: terminal commands/outputs are logged as digest/length fields
  (`AUXOS_VM_TERMINAL status=ok op=... output_len=... output_sha256=...
  first_len=... first_sha256=...`) with no plaintext command or output, Terminal key
  logs emit `key=redacted`, and snapshot/effect/audit/lock markers carry metadata and
  digests rather than file contents.
- **Framebuffer and input**: `fb::init` rejects bad format, zero geometry, unaligned
  base, stride < width, size shortfall, overflow, or ranges above the 4 GiB direct map;
  sources are copied row-by-row through user validation. `input.rs`/`mouse.rs` clear
  i8042 IRQ1/IRQ12 enable bits for polled mode, preserve AUX-safe reads (keyboard
  poll leaves mouse bytes and vice versa), resync mouse packets, and bound polls.
  `SYS_MOUSE_READ` packs events with the fixed 24-bit `0x4D_4F_55` sentinel at bits
  40..63 so success values never collide with negative syscall errors.
- **Block, network, and entropy drivers**: `block.rs` and `net.rs` reject malformed
  PCI BARs/queue layouts/DMA ranges, disable MSI-X via bounded capability-list scans,
  write the PCI command register as a 16-bit lane, and latch/reset faulted virtio
  devices with bounded poll/timeout retries. `net.rs` negotiates only
  `VIRTIO_NET_F_MAC`/`VIRTIO_NET_F_STATUS`, keeps static DMA inside the 4 GiB
  direct-map window, and exposes only `SYS_NET_INFO` (packed present/link/MAC); raw
  frame send/recv helpers are **not** exposed to Ring 3 and there is no TCP/IP/socket
  stack. `rng.rs` similarly bounds DMA, resets faulted virtio-rng, and never serves
  timer fallback as secret material.
- **AuxFS v2 parser and streamed ELF loader**: the kernel read-only parser validates
  primary/backup superblock equality/CRC, journal header/payload CRC and metadata
  generation match, metadata CRC/file count/entry CRC/reserved fields/name overlap-free
  extent expectations, and exact allocation-bitmap agreement before reading data.
  `port_user.rs` streams pages through `ElfSource`, enforces `ET_EXEC` x86-64
  headers, program-table/pages bounds, page alignment, no W+X/overlap, readable
  segments, user-slot bounds, and an executable entry; it does not allocate whole-file
  copies, and disk failure falls back to the embedded ELF.

### 2.2 Preview login, vault, snapshots, and approval controls

- **Setup/unlock flow**: first boot with no raw `auth` enters passphrase setup
  (`8..=128` printable ASCII, confirmation must match; fields are masked and capped at
  `LOCK_INPUT_MAX = 128`; keyboard only while locked). Existing `auth` enters unlock;
  any read/decode error fails closed into `auth_corrupt` and never treats the volume
  as first-run, so setup cannot overwrite a corrupt record. Passphrases and temporary
  key copies are zeroized on edit, failure, clear, and `Drop`; `LockInput::Drop` and
  `AuthRecord::Drop` zeroize material.
- **`auth` record and KDF bounds**: fixed 101-byte `AUXAUTH1` v1 record = magic,
  version, 16-byte PBKDF2 salt, `u32` iterations, 24-byte XChaCha20-Poly1305 nonce,
  32-byte wrapped data key, 16-byte tag. The KEK is
  `PBKDF2-HMAC-SHA256(passphrase, salt, iterations)` with default **120,000** iterations
  and accepted range **10,000..=250,000**; decode rejects out-of-range values before
  running PBKDF2, and magic/version/salt/iterations are bound as AEAD associated data
  so tampering with the record (including iteration count) fails authentication
  (`BadPassphrase`). The metadata is not separately signed; the AEAD tag authenticates
  the header+key-wrap. Entropy for salt, nonce, and data key comes from `SYS_RANDOM`
  only; failure reports `no_entropy` and does not create `auth`.
- **Offline brute-force boundary**: PBKDF2-HMAC-SHA256 raises the cost per guess but is
  **not memory-hard**; a weak passphrase remains vulnerable to offline guessing by an
  attacker holding the `auth` record. Passphrase strength and protecting the record are
  the real boundary. Lockout (3 free failed attempts, then 30 s doubling to 300 s
  capped) is enforced in the preview process and lives only in memory, so it resets on
  reboot and is not an offline-attack defense. The desktop's attempt/lockout UI and
  markers are usability controls, not hardware-enforced throttling.
- **File envelopes (`VaultFs`)**: every workspace file is sealed with XChaCha20-
  Poly1305 using a 49-byte `AUXENC1\0` v1 header (magic, version, 24-byte nonce,
  16-byte tag) + ciphertext. The nonce is
  `SHA256(key || "auxos-envelope-nonce-v1" || name || nonce_seed LE ||
  SHA256(plaintext))`; AAD is `"AUXENC1" || version || name`, so renaming/swapping
  envelopes fails authentication. Each write draws a fresh 64-bit `nonce_seed` from
  `SYS_RANDOM` (`VaultFs::next_nonce_seed`); failure propagates as
  `entropy_unavailable` and the write fails closed, and a repeated draw within the
  vault is perturbed so consecutive writes never reuse the last seed. Opening a
  truncated/oversized/wrong-key/swapped envelope returns `corrupt_file` without
  plaintext; the desktop treats a corrupt file as read-only and never overwrites or
  autosaves it. `auth` is hidden from listings and rejected for workspace
  reads/writes/deletes; `VaultFs::drop` zeroizes the data key.
- **Recovery limitation**: deleting or losing the raw `auth` record is not a recovery
  mechanism. With `auth` absent, the desktop treats the next boot as first-run setup
  and can write a new `auth`/data key; old encrypted workspace files then fail
  authentication as corrupt and cannot be recovered. There is no key rotation, escrow,
  owner recovery, passphrase change, or multi-user account support in the preview.
- **Persistent audit and snapshots**: `audit.log` is encrypted by `VaultFs`; entries
  are bounded to 128 records / 64 KiB with sanitized printable-ASCII detail and a per-
  line CRC-32 (corruption/recovery check only, not tamper-evident authentication or
  outside rollback protection). Snapshots (`vm_snapshot_store` v2, chunks
  `snap_<name>_<generation>_<idx>.bin` + index, 4 KiB chunks ≤ 64, 24-byte names,
  CRC-32 index/payload validation, save commits index last, restore validates before
  mutation) are stored through `VaultFs` and restored only via the approval modal;
  `auth`, `settings.cfg`, `audit.log`, `snap_*`, and `*.elf` are preserved/protected
  during snapshot save/restore.
  Terminal `snap save/list/restore/delete` and System Snapshots use the same store;
  restore from Terminal becomes a `SnapshotRestore` effect awaiting approval.
- **Approval modal and effects**: `vm_effects` supports explicit approve/deny within
  a 60 s TTL, one-shot apply, bounded queue/audit, and rejects duplicate/unknown/
  expired/replayed actions. The preview wires `DraftApply` and `SnapshotRestore`,
  defaults focus to **Deny**, ignores clicks at `y >= 372`, and renders the modal above
  app content; the effect and desktop audit rings record proposals/approvals/denials/
  expires/failures. `vm_effects::digest_label` is FNV-1a and is a UI label only, not a
  cryptographic digest (terminal markers use SHA-256 hex digests).
- **Files/apps/System surfaces**: Files shows human-readable sizes and width-measured
  truncation; apps overlay (`vm_launcher` over `VaultFs` manifests) labels built-in
  views as preview views and installed manifests as not separately launchable;
  System has five tabs (`Tasks`, `Grants`, `Effects`, `Audit`, `Snapshots`), with task
  service rows static preview definitions (`vm_supervisor` is not running processes)
  and network shown `Net off`/`denied (offline)`. The menu bar exposes `Apps`, `Net
  off`, `AuxFS` storage state, and the clock; no UI control enables networking.

## 3. Residual risks and explicit limitations

- **Broad single-process authority**: the preview task still holds raw sector access to
  the **whole disk** via `SYS_BLK_READ`/`SYS_BLK_WRITE` (not just LBA 131072), plus
  display and input grants. A compromised desktop can overwrite GPT/ESP/AuxFS, emit
  spoofed `AUXOS_VM_*` markers through `SYS_LOG` prefix forwarding, and paint any frame
  including the approval band.
- **Approval band and modal live inside untrusted code**: the kernel enforces only
  frame bounds; band placement, pointer clamping, modal focus/Deny default, and
  "synthetic approval rejected" are design intent in `vm_desktop.rs`, not a kernel/
  compositor-enforced hardware-trusted prompt. PS/2 keyboard/mouse input is emulated
  and untagged, so the kernel cannot distinguish QEMU/UTM injection from physical
  input; no trusted input provenance exists in the preview.
- **Unsigned boot and A/B limits**: no UEFI Secure Boot, TPM, measured-boot root, or
  signature verification of the loader/kernels/`desktop.elf`; SHA-256 handoff/kernel
  measurements prove consistency only. Loader A/B fallback is per-boot and read-only
  with respect to `BOOT.CFG`; it does not decrement trial budgets, mark slots good/bad,
  enforce anti-downgrade, or connect to `vm_upgrade` (a library model only). No
  OS-driven slot updates/recovery.
- **Entropy is hardware/emulator-dependent, not rooted**: under VM emulation RDRAND is
  emulated by the hypervisor/CPU and virtio-rng is backed by QEMU's host entropy. This
  is a fail-closed requirement on an available hardware-class source, not a hardware
  root of trust or TPM. With no source, entropy is degraded and setup/writes fail; the
  timer fallback is diagnostic only. RDRAND/virtio-rng paths have VM-only evidence.
- **Preview-only login/encryption**: one user (`owner`), no manual lock/logout or idle
  auto-lock in the unlocked main loop (`Session::tick` is only called while locked
  though idle-timeout state exists), no per-file ACLs or partition ACLs beyond
  envelope encryption, no key rotation/recovery, and listing reveals envelope sizes.
  The unlocked data key lives in process memory; zeroization is best-effort volatile
  clearing without hardware/enclave guarantees. `auth` loss/delete can orphan files
  and reset to setup as noted above. Lockout is in-memory and resets on reboot.
- **Snapshots/audit are encrypted but not MAC-notarized**: `vm_audit` lines and
  `vm_snapshot`/`vm_snapshot_store` use CRC-32 for corruption detection; confidentiality
  and name-bound integrity of stored files come from `VaultFs`, but an attacker who can
  modify the encrypted store cannot be detected beyond AEAD failure, and rollback to an
  older valid snapshot/audit file is not prevented. `vm_effects` audit is in-memory.
- **Unwired libraries/services**: `vm_storage_service`, `vm_storage_client`,
  `vm_fs_proto`, `vm_display_proto`, `vm_net_policy`, `vm_upgrade`, and parts of
  `vm_app_manifest`/`vm_launcher`/`vm_supervisor` are host-tested codecs/models, not
  Ring-3 services or kernel transports. There is no service supervisor process, no
  kernel mailbox `FrameTransport`, no AuxFS `StorageBackend`, no separate app process
  launch (installed manifests are displayed but not launched), no TCP/IP stack/socket
  syscall or policy enforcement (virtio-net is a raw polled driver reporting
  status/MAC via `SYS_NET_INFO`; `vm_net_policy` is offline/deny-by-default library
  logic only), and no agent, local model, or collaboration stack in the preview.
- **VM-only evidence**: no physical hardware isolation/TPM/secure boot/IOMMU/DMA
  isolation, no physical USB/HID/display/NVMe/power-cut testing, no GPU/NPU/network
  hardware qualification. QEMU/OVMF, PS/2, virtio devices, and module test vectors
  cover VM regression only.

## 4. Verification evidence and reviewer checklist

Observed host checks for this preview revision (all VM-scope software evidence):

- Module runner (`python3 -B verify/vm_preview/run_module_tests.py`): **165 passed,
  0 failed across 16 modules** — `vm_crypto` (8), `vm_session` (7), `vm_effects` (15),
  `vm_supervisor` (10), `vm_upgrade` (10), `vm_app_manifest` (9), `vm_net_policy` (12),
  `vm_fs_proto` (12), `vm_display_proto` (9), `vm_storage_service` (12),
  `vm_storage_client` (9), `vm_audit` (10), `vm_snapshot` (4), `vm_snapshot_store`
  (14), `vm_vault` (14), `vm_launcher` (10). Includes crypto RFC vectors, PBKDF2
  iteration bounds/default, AEAD tamper/name-swap failures, entropy-failure paths,
  auth-record corruption, lockout state, snapshot generation/CRC checks, effect
  replay/expiry, storage protocol bounds, deny-by-default policy, launcher validation.
- Python tests: **43 passed** (`verify/vm_preview/tests/test_drill.py` 25,
  `test_new_ui.py` 18); image packager tests: **15 passed** (`build/tests/test_vm_image.py`);
  build verifier tests: **26 passed** (`build/tests/test_verify.py` with pinned PATH
  wrapper); workspace Rust tests: **301 passed across 44 members**.
- Headless QEMU/OVMF drills (`verify/vm_preview/drill.py` raw/ISO; extended
  `entropy_drill.py`, `net_drill.py`, `ab_drill.py` via
  `python3 -B build/verify.py vm-preview --extended --modes both`) check setup/unlock,
  wrong-passphrase rejection, encrypted persistence and plaintext-canary absence on
  disk, terminal digest markers, Draft and snapshot-restore approval flows, snapshot
  save/restore, persistent audit load, apps overlay, pointer/UI paths, A/B fallback,
  entropy ready/degraded and `no_entropy` fail-closed cases, and net present/absent.
  Reports/screenshots belong under `target/verify-out/VM_PREVIEW/`; artifacts are
  VM-scope only (`qualification=vm_preview_only`, `physical_status=blocked`,
  `full_task_passed=false`).

Reviewer checklist:

- No authority expansion without attenuation; preview syscalls require live capability
  grants and all user memory goes through SMAP-safe bounded copies.
- No secret/passphrase/plaintext command or file content in serial markers or audit
  details; Terminal keys redacted; corrupted envelopes/auth fail closed and corrupt
  workspace files are never overwritten.
- Entropy failure paths remain fail-closed (no timer-derived keys/nonces); PBKDF2
  bounds/default and nonce seed freshness stay enforced.
- Approval flow remains explicit (Deny default, one-shot, TTL); remember the band/modal
  are untrusted-process UI, not hardware-trusted prompts.
- Release builds exclude test-only mocks/fixtures; honest VM-vs-physical labels;
  artifacts under `target/verify-out/`; `planning/state.json` untouched at 26/64 with
  `METAL` ready; no hardware/TPM/IOMMU/secure-boot claim.
