# AuxOS VM Preview Module Reference

Status: **VM-only developer preview reference** (same scope as `docs/VM_PREVIEW.md` and
[ADR-0064](adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md)).
This is not a `G0`/`G1` or physical-hardware qualification claim. The planning ledger
remains untouched (`planning/state.json` 26/64, ready `["METAL"]`; physical
`METAL`/`G0`/`G1` gates blocked).

This reference reflects the final implemented VM preview revision and the observed host
test counts (module runner **165 passed / 16 modules**, Python tests **43** = 25 drill +
18 UI, image tests **15**, build verifier tests **26**, workspace Rust tests **301
across 44 members**). Pins are Python 3.15, Apple clang 21.0.0, ld-27037.1, SDK
27.0 (26A425), QEMU 11.1.4, and EDK2 code/vars SHA-256 digests in
`build/pins.lock.json`; commands below use `python3`.

Integration gaps at a glance: the single Ring-3 desktop owns login/vault, effects,
snapshots, persistent audit, launcher UI, and AuxFS; no separate app process, service
supervisor process, storage RPC transport, display-service split, TCP/IP stack, live
network policy enforcement, agent/model/collaboration runtime, or OS-driven A/B reset
is wired. Library-only modules are marked in the catalog.

---

## 1. System architecture as implemented

### 1.1 Boot chain

```
UEFI firmware
  └─ \EFI\BOOT\BOOTX64.EFI  (boot/uefi-loader)
       ├─ read \EFI\AUXOS\BOOT.CFG (strict ASCII, active=a|b; default A)
       ├─ read KERNEL_A.ELF / KERNEL_B.ELF (legacy KERNEL.ELF fallback for A)
       ├─ strict ELF64 x86_64 ET_EXEC load at fixed phys base; W^X/overlap checks
       ├─ SHA-256 raw ELF + loaded immutable .text/.rodata
       ├─ normalize UEFI memory map; capture GOP framebuffer + ACPI RSDP
       ├─ build BootHandoff v1 (256 B) with checksums
       ├─ ExitBootServices; rdi = &handoff; jump to kernel entry
       └─ per-boot slot fallback; failure: SLOT_FAIL/LOADER_ERROR;
          isa-debug-exit 0x14 (host exit 41)
  └─ auxos-boot-kernel (boot/kernel, x86_64-unknown-none, feature vm-preview)
       ├─ validations, paging/SMP/timer/self-tests, fb, block, rng, net init
       ├─ cap_table selftest (handles=7)
       ├─ load desktop ELF from AuxFS v2 `desktop.elf` (or embedded fallback)
       └─ run unprivileged Ring-3 `auxos-vm-desktop` (task kind 7, can_spawn=false)
```

**UEFI loader (`boot/uefi-loader`)** — `main.rs` disables the watchdog, opens the ESP,
reads and strictly validates `\EFI\AUXOS\BOOT.CFG` (max 256 bytes, exact
`auxboot v1\nactive=a|b\n`, ASCII-only, no trailing data; missing/malformed defaults to
active slot A with a status marker), then tries the active slot and falls back to the
other slot per boot. Each slot kernel file is bounded to 32 MiB; `elf.rs` accepts ELF64
x86-64 `ET_EXEC`, `p_paddr == p_vaddr`, and validates `PT_LOAD` layout/immutability.
The loader allocates the exact physical span with `EfiLoaderCode`, zeroes/copies
segments, measures raw ELF and loaded immutable `.text`+`.rodata`, normalizes the memory
map (≤512 records), fills the 256-byte `BootHandoff` v1, calls `GetMemoryMap`/
`ExitBootServices`, emits `AUXOS_LOADER_SLOT active=... selected=... fallback=...`, and
jumps with the handoff pointer in `rdi`. On pre-jump failure it frees allocations and
handoff buffers, emits `AUXOS_LOADER_SLOT_FAIL slot=... reason=...`, and retries the
other slot; both failing emits `AUXOS_LOADER_ERROR reason=both_slots_failed` and exits.
The loader is read-only with respect to the ESP (no `BOOT.CFG` rewrite); see
[VM_AB_SLOTS.md](VM_AB_SLOTS.md). The ESP/layout is unsigned with no signature or
rollback protection; OS-driven slot switching/mark-good/anti-downgrade are not wired.

**Kernel early boot (`boot/kernel/src/main.rs`)** — in order:

1. `serial::init()` (COM1 115200 8N1); under `vm-preview`, `input::init()` (polled
   i8042 keyboard with polled-mode IRQ bits cleared) and `mouse::init()` →
   `AUXOS_VM_MOUSE status=present` or `status=unavailable reason=...`.
2. `arch::init_gdt_and_idt()`: 64-bit GDT/TSS/IST1 double-fault stack and 256-entry IDT;
   vector 128 is the DPL=3 `int 0x80` syscall gate, vectors 32/33/34 are timer,
   reschedule IPI, TLB shootdown. Kernel entry clears EFLAGS.AC (`clac`) when SMAP is
   active.
3. `validate_raw(handoff_ptr, kernel_start..end)` (magic, ABI, placement disjointness,
   checksums, memory map, region coverage); re-hash live `.text`+`.rodata` against
   `kernel_loaded_sha256`; verify the 4 KiB stack guard page is still zero; run the
   `int3` IDT self-test; read CPUID; emit boot/machine/layout/handoff/measurement/memory
   markers (`AUXOS_BOOT_RECORD`, `AUXOS_MACHINE`, `AUXOS_KERNEL_LAYOUT`, `AUXOS_HANDOFF`,
   `AUXOS_MEASUREMENT`, `AUXOS_MEMORY_SUMMARY`, `AUXOS_MEMORY_REGION`,
   `AUXOS_IDT_SELFTEST`).
4. Under `vm-preview`: `fb::init(handoff.framebuffer)` validates the UEFI GOP linear
   framebuffer descriptor (format, nonzero geometry, 4-byte-aligned base, stride ≥ width,
   byte size ≥ stride×height×4, range inside the 4 GiB direct map).
5. `vm::run()`: initializes the zeroed 4 KiB frame pool and higher-half 4 GiB direct map
   (`memory.rs`), builds kernel page tables with W^X/NX and SMEP/SMAP where CPUID
   advertises them (`paging.rs`), runs paging, frame, IPC, and CAPS self-tests, brings up
   the LAPIC timer and ACPI MADT SMP (AP trampoline), starts the Ring-3 supervisor test
   task, and runs it to completion. `sched::finalize()` requires supervisor zombie status
   0, one contained user fault, one denied spawn, observed timer preemption, zero
   reclaim errors, and zero frame leak; then SMP self-test (if ≥2 CPUs) and emits
   `AUXOS_VM_PAGING`, `AUXOS_VM_FRAMES`, `AUXOS_VM_RECLAIM`, `AUXOS_VM_SCHED`,
   `AUXOS_VM_SUMMARY` (plus IPC/CAPS/SMP markers). (`port-runtime` and
   `surface-runtime` tests are skipped unless those features are enabled.)
6. Under `vm-preview`: `fb::clear()`, `block::init()` (legacy virtio-blk) →
   `AUXOS_VM_STORAGE status=present sectors=...` or `status=absent reason=...`;
   `rng::init()` → `AUXOS_VM_ENTROPY status=ready source=rdrand|virtio-rng
   rdrand=0|1 virtio_rng=0|1` or `status=degraded source=timer-fallback rdrand=0
   virtio_rng=0`; `net::init()` + `net::log_status` → `AUXOS_VM_NET status=present
   mac=... link=up|down` or `status=absent reason=...`.
7. `AUXOS_BOOT_READY status=ok`.
8. Under `vm-preview`: `cap_table::selftest()` → `AUXOS_VM_CAPS status=pass handles=7
   selftest=ok` (or fail → `exit_machine(EXIT_VM_FAILED)`), emit
   `AUXOS_VM_PREVIEW status=booting mode=interactive`, then
   `sched::run_vm_preview(port_user::vm_elf())`.

**AuxFS v2 kernel parser (`boot/kernel/src/auxfs_ro.rs`)** — read-only block access
through `block::read_sector`; validates primary/backup superblock agreement + CRC,
fixed v2 geometry (`DATA_LBA = 131072`, 512-byte sectors, extent 512 sectors, ≤4096
extents, 64 files, 8 MiB max file, 32 extents/file, 31-byte names from `0x20..=0x7E`),
journal header/payload CRC + metadata generation match, full metadata header/entry CRC
validation, exact file/extent-count consistency, and allocation-bitmap agreement before
streaming `desktop.elf` through `ElfSource`. Duplicate filenames are not explicitly
rejected by the kernel parser (runtime `auxfs.rs` rejects them); keep app names unique.

**Desktop ELF loading (`sched.rs::load_preview_image`)** — the kernel embeds the
`auxos-vm-desktop` ELF at build time via `include_bytes!(env!("AUXOS_VM_USER_ELF"))`
(`port_user.rs`). At launch it probes AuxFS v2; if a valid volume contains
`desktop.elf`, it streams the file through the ELF loader (`ElfSource`). Any failure
(missing file, bad header, bad AuxFS, no block device) falls back to the embedded ELF,
emitting `AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason=... fallback=embedded`
on parse/validation errors (not on plain `not_found`). Success emits
`AUXOS_VM_APP_LOAD source={disk|embedded} file={desktop.elf|embedded} bytes=...`.

**ELF loader (`port_user.rs`)** — streamed, page-at-a-time `ElfSource` loader: accepts
ELF64 little-endian x86-64 `ET_EXEC`, bounded program table (`phentsize >= 56`,
`1 <= phnum <= 32`); each `PT_LOAD` with `memsz > 0` must have page-aligned file offset
and vaddr, `filesz <= memsz`, non-overlapping pages, vaddr inside
`PORT_IMAGE_START..PORT_IMAGE_END` (`0x4000_0000..0x5000_0000`), no W+X, at least R
permission; maps pages `USER_READ`/`USER_EXECUTE`/`USER_DATA` and requires an
executable entry point. Streaming prevents whole-file allocation.

**Scheduler and task model (`sched.rs`, `process.rs`)** — up to 8 tasks; 16 KiB kernel
stack per task; preemptive LAPIC timer time-slicing (`QUANTUM_TICKS = 2`); user tasks
have isolated PML4 address spaces, TSS RSP0, and per-task capability handle tables.
Faulting Ring-3 tasks are terminated (`STATUS_FAULT = 0x8000_0001`), address space and
handles reclaimed, handles revoked with generation bumps. `run_vm_preview` creates task
kind `VM_PREVIEW_KIND` (7) with `can_spawn = false`, entry from the ELF, 2 MiB user
stack (`PORT_STACK_BASE = 0x7F00_0000`, 512 pages), heap base `0x5000_0000`, affinity
`1`, and `cap_table::for_kind(VM_PREVIEW_KIND)`. After `run_until_no_runnable()` it
requires `ThreadState::Zombie`, exit status 0, `RECLAIM_ERRORS == 0`, and allocated
frames equal to the pre-launch baseline; otherwise `run_vm_preview` returns an error and
`main.rs` prints `AUXOS_VM_PREVIEW_FAIL reason=...` and exits via
`exit_machine(EXIT_VM_FAILED)`.

**Capability handle table (`cap_table.rs`)** — `HandleTable` is a fixed 8-slot array;
each slot holds `Option<Capability> { kind, object, rights }` and a `u32` generation.
Handles encode `(generation << 8) | slot`. `grant` reuses an identical live grant,
otherwise fills the first empty slot (initial generation 1); `lookup` checks slot and
generation; `has` checks a live `RIGHT_USE` grant; `revoke_all` clears grants and bumps
generation (wrapping zero to 1). `for_kind(7)` grants seven use-only capabilities:
`BlockRead` (object 1), `BlockWrite` (1), `DisplayPresent` (2), `InputRead` (3), `Clock`
(4), `Random` (5), and `Net` (6). Preview syscalls check `sched::current_has_cap(kind)`
over the calling task's table, not a task-kind check; non-preview tasks have
`EMPTY_TABLE` and fail with `NotPermitted`. `selftest()` covers grant/lookup/generation
mismatch/duplicate/no-rights/revocation/rollover and confirms the preview manifest has
exactly seven live grants; `main.rs` emits `handles=7`.

**Entropy service (`boot/kernel/src/rng.rs`, `SYS_RANDOM = 15`)** — hardware source
precedence is CPU `RDRAND` (CPUID leaf 1 ECX bit 30, bounded retries) then legacy
`virtio-rng-pci` (`1af4:1005`, legacy I/O BAR0, bounded DMA pool/queue, MSI-X disabled
with bounded capability scan, fault/reset handling). Both are probed and mixed through
SHA-256 pool/counter state. If neither works, `init` logs
`AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0` and
`fill` returns `Err("no_hardware_entropy")`; timer material is diagnostic only and
`SYS_RANDOM` returns `WouldBlock`. The preview drill/entropy drill attach
`virtio-rng-pci,addr=0x4` (and the entropy drill boots a non-RDRAND CPU to test
virtio-rng vs degraded fail-closed).

**Virtio-net (`boot/kernel/src/net.rs`, `SYS_NET_INFO = 16`)** — polled legacy
virtio-pci driver for `1af4:1000` or transitional `1af4:1041` with legacy I/O BAR0;
disables MSI-X, resets device, negotiates only `VIRTIO_NET_F_MAC`/`VIRTIO_NET_F_STATUS`,
sets up static RX/TX queues, and provides internal `send_frame`/`recv_frame` helpers.
Only device status/MAC is exposed to Ring 3 via `SYS_NET_INFO` (`CapKind::Net`); raw
frames are not exposed and there is no TCP/IP/socket stack or live policy enforcement.
Boot marker: `AUXOS_VM_NET status=present mac=... link=up|down` or
`status=absent reason=...`. See [VM_NET.md](VM_NET.md).

**Ring-3 desktop runtime (`runtime/auxos/src/vm_desktop.rs`)** — a single unprivileged
Ring-3 process (one `VM_PREVIEW_KIND` address space) that owns the renderer, window
manager, eight apps (Home, Notes, Files, Terminal, Draft, Settings, System, Grant), the
lock/setup screen (`LockMode::Setup/Unlock`, card `[172,64,296,264]`, masked fields,
`LOCK_INPUT_MAX = 128` = `MAX_PASSPHRASE_LEN`, keyboard-only while locked), the
`Session` login state machine, `VaultFs` encrypted workspace wrapper over `AuxFs` (or
in-memory fallback), persistent `AuditLog` (`audit.log` loaded on unlock with
longest-valid-prefix recovery and write-through `VaultFs`), `vm_snapshot_store` chunked
snapshots (Terminal `snap save/list/restore/delete`, System Snapshots tab, restore via
approval modal), `vm_launcher` over `VaultFs` `app_<name>.manifest` files (menu bar
Apps overlay and Terminal `apps`), `vm_effects` approval queue (DraftApply +
SnapshotRestore), `vm_supervisor` static preview service list, and serial markers.
System has five tabs: `Tasks`, `Grants`, `Effects`, `Audit` (full-width persistent action
log + effect audit ring), `Snapshots`. The approval modal defaults focus to **Deny**,
uses one-shot apply with a 60 s TTL, and `Esc` denies. It paints 640×400 BGRA8 with
Rune's CPU renderer and calls `SYS_PRESENT`; polls `SYS_KEY_READ`/`SYS_MOUSE_READ`;
renders at most every 25 ms when state changed; sleeps via `SYS_SLEEP_MS(16)`; autosaves
Notes after 700 ms idle; draws the 28 px protected approval band (`y = 372..400`) last
and clamps the pointer `y <= 371` (clicks at `y >= 372` ignored). Menu bar chips show
`Apps`, `Net off`, `AuxFS` storage state, and elapsed clock; Files shows human-readable
sizes and width-measured truncation; dark palette includes retuned cloud shapes.
Terminal commands are bounded (`help`, `ls`, `cat`, `write`, `echo ... > file`, `about`,
`tasks`, `date`, `uptime`, `clear`, `snap ...`, `apps`); serial terminal markers log
only `op`, output/first-line lengths and SHA-256 digests (no plaintext command or
output), and key markers redact Terminal printable keys (`key=redacted`).

**Login/encryption path:**

1. `Desktop::new()` opens raw AuxFS (`raw_fs`) or keeps in-memory raw fallback
   (`raw_mem`), then reads reserved raw file `auth` outside the vault.
2. `auth` absent (`not_found`): `LockMode::Setup`, `locked = true`, `Session` starts in
   `FirstRunSetup`. Printable ASCII `0x20..=0x7E` appends up to 128 bytes per field;
   `Tab` switches Pass/Confirm, `Backspace` deletes, `Esc` clears, `Enter` submits.
   Passphrase policy from `vm_session` is 8..=128 ASCII with confirm match.
3. Setup success: `AuthRecord::create(pass, DEFAULT_ITERATIONS = 120_000, entropy)`
   where the entropy callback calls `SYS_RANDOM` (`random_bytes`) only, returns
   `no_entropy` if entropy is unavailable (fail closed; no timer fallback), writes the
   101-byte `auth` record to raw storage, calls `Session::complete_setup`, wraps raw
   storage in `VaultFs::open`/`open_memory(key)`, zeroizes the temporary key copy, runs
   `init_workspace` (loads `audit.log`, settings, defaults, emits `AUXOS_VM_AUDIT
   status=loaded|corrupt entries=... discarded=...`, `AUXOS_VM_WORKSPACE`), emits
   `AUXOS_VM_LOCK status=setup reason=created` and `status=unlocked mode=setup
   attempts=0`, and marks `unlock_ready`.
4. `auth` present: `LockMode::Unlock`; decode failure **or any read error** sets
   `auth_corrupt` and fail-closes (setup cannot overwrite `auth`). Desktop bridges
   `Session` to `Login` with a throwaway `complete_setup` + `logout` so
   `submit_password` tracks attempts/lockouts. On `Enter`, `AuthRecord::unlock` checks
   PBKDF2-HMAC-SHA256 key unwrap; success creates `VaultFs`, zeroizes key copy, loads
   workspace, emits `AUXOS_VM_LOCK status=unlocked mode=unlock attempts={N}`; failure
   emits `bad_passphrase`/`locked_out` markers and clears fields.
5. `AUXOS_VM_DESKTOP status=ready mode=interactive storage=... notes=...` is emitted
   only after workspace entry. `VaultFs` seals every workspace file with `seal_file`
   (name-bound XChaCha20-Poly1305 envelope) using a fresh 64-bit nonce seed drawn from
   `SYS_RANDOM` per write (`random_u64`; draw failure propagates as
   `entropy_unavailable` and the write fails closed; repeated seeds within a vault are
   perturbed) and opens with `open_file`; `auth` is hidden/reserved; `VaultFs::drop`
   zeroizes the data key. Session idle-timeout state exists but `session.tick(now)` is
   only called while locked; there is no manual lock/logout UI, multi-user accounts,
   key rotation, or recovery flow. Deleting/losing `auth` resets setup and can orphan
   existing encrypted files.

---

## 2. Runtime module catalog

All modules live under `runtime/auxos/src/`. They are `#![no_std]`-style modules
compiled either into the desktop ELF or into the standalone harness generated by
`verify/vm_preview/run_module_tests.py` (which compiles each target with its deps and
skips dep tests with `--skip <dep>::`). Unless noted, modules do no I/O and emit no
serial markers.

### 2.1 Catalog table

| Module | Purpose | Storage / backend needs | Bounds / limits | Tests (`#[test]`) | Integration status |
| --- | --- | --- | --- | --- | --- |
| `vm_crypto.rs` | Pure-Rust primitives: SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA-256, ChaCha20/Poly1305, RFC 8439 AEAD, XChaCha20-Poly1305, constant-time compare, zeroize, entropy helpers; `no_std`, no alloc, minimal documented volatile zeroize `unsafe`. | Caller supplies entropy slices/callbacks. | PBKDF2 `iterations >= 1`; AEAD length/counter bounds; entropy helpers require at least N bytes; no ambient OS RNG. | 8 | Library; wired via `vm_vault`, `vm_vault_fs`, `vm_desktop` (SHA-256 digests, `zeroize`). Module runner. |
| `vm_vault.rs` | `AuthRecord` (101-byte `AUXAUTH1` v1 passphrase-wrapped data key) and name-bound `AUXENC1\0` v1 XChaCha20-Poly1305 file envelopes. | Caller entropy callback and raw files (`auth`, envelopes); no I/O. | Auth record: 16-byte salt, 24-byte nonce, 32-byte wrapped key, 16-byte tag; PBKDF2 `10_000..=250_000` (default `120_000`), out-of-range rejected before PBKDF2; magic/version/salt/iterations bound as AEAD AAD; envelope 49-byte header (`magic+version+24-byte nonce+16-byte tag`) + ciphertext; plaintext ≤ 1 MiB; name 1..=31 `0x20..=0x7E` no `/`; nonce = `SHA256(key || domain || name || seed LE || SHA256(plaintext))`; `AuthRecord` zeroizes on `Drop`. | 14 | **Wired** via `vm_desktop`/`vm_vault_fs`: setup creates `auth`, unlock unwraps key, workspace files sealed/opened. Module runner (`vm_crypto` dep). |
| `vm_vault_fs.rs` | Encrypted workspace wrapper over `AuxFs`/in-memory raw store: seals every visible workspace file with `seal_file`, opens via `open_file`, hides/reserves raw `auth`. | `AuxFs`/memory raw backend + unlocked `Key32`; per-write 64-bit nonce seed from `SYS_RANDOM`; `Drop` zeroizes key. | Raw name 1..31 `0x20..=0x7E` no `/`; raw envelope/file max 8 MiB (desktop write wrapper caps 16 KiB); `auth` → `reserved_name`; corrupt/swap/truncate → `corrupt_file`; `next_nonce_seed` returns `entropy_unavailable` on RNG failure and never reuses within a vault; reserved/delete/format helpers are `#[allow(dead_code)]`. | 0 | **Wired** in `vm_desktop` (`fs: Option<VaultFs>`); wraps `raw_fs`/`raw_mem` after setup/unlock. Not in module runner. |
| `vm_session.rs` | Deterministic single-user login/session state machine: setup, login, unlock lockout, lock/logout, idle timeout state, bounded auth audit. | None; caller passes `now_ms` and crypto result. | Default user `owner`; passphrase 8..=128 printable ASCII; 3 free failed attempts; lockout 30 s doubling capped 300 s; idle timeout 300 s; monotonic clock; audit ring 32 events. | 7 | **Wired** in `vm_desktop`: setup/unlock lock screen, attempts/lockout countdown; `LOCK_INPUT_MAX = 128`; idle auto-lock not called while unlocked. Module runner. |
| `vm_effects.rs` | Bounded approval-to-effect engine: propose → explicit approve/deny within TTL → one-shot apply; one-way transitions; bounded audit ring; FNV-1a label helper. | None (in-memory); applier closure performs side effect (desktop writes vault file/restores snapshot). | `MAX_QUEUE 16`, `MAX_AUDIT 64`, `REQUEST_TTL_MS 60_000`; bounded summary/origin/path/etc.; duplicate/unknown/expired/replayed actions rejected. `EffectKind` includes `WriteFile`, `DraftApply`, `GrantChange`, `NetworkRequest`, `SetSetting`. | 15 | **Wired** in `vm_desktop`: Draft proposes `DraftApply`, snapshot restore proposes `SnapshotRestore`; modal Deny default / Approve applies once; System Effects/Audit use counts/recent/audit. Module runner. |
| `vm_audit.rs` | Bounded persistent audit log codec: canonical `v1\|seq\|ticks_ms\|result\|action\|detail\|crc32hex\n`, strict parser and longest-valid-prefix recover parser. | Caller persists text (desktop uses `VaultFs` `audit.log`); no I/O. | `MAX_ENTRIES 128`, action 1..=24 `[a-z0-9_.-]`, detail ≤96 printable ASCII excluding `\|`, `MAX_LINE_BYTES 172`, `MAX_LOG_BYTES 64 KiB`; strictly increasing seq; IEEE CRC-32 per line; strict restore validates before mutation. | 10 | **Wired** in `vm_desktop`: encrypted `audit.log` written via `VaultFs`, recovered on unlock with `AUXOS_VM_AUDIT` marker and shown in System Audit. Module runner. |
| `vm_supervisor.rs` | Deterministic service manifest parser and supervisor state model: register, start, exit/restart backoff, stop, tick, snapshots, bounded event ring; no I/O/process launch. | None; caller reports process transitions. | `MAX_SERVICES 8`, `MAX_EVENTS 32`, manifest 2048 B/64 lines/192 B line, name 32, elf 128, caps/grants 8, `MAX_RESTARTS 32`, backoff 500 ms..30 s; keys `name`, `elf`, `caps`, `grants`, `restart`, `max_restarts`. | 10 | **Partially wired** in `vm_desktop`: `preview_supervisor()` registers 3 static hardcoded manifests (`storage`, `supervisor`, `network`) shown in System Tasks as `defined · not started` / `static definitions · not processes`. No real service process supervision. Module runner. |
| `vm_upgrade.rs` | Deterministic A/B update/trial-boot/rollback/anti-downgrade/recovery state model with fixed 228-byte `AUXUPG1\0` record codec. | None; caller persists record. | `RECORD_LEN 228`, `SLOT_LEN 96`, 32-byte kernel/loader hashes, `TRIAL_BOOT_BUDGET 3`; magic/version/CRC-32/reserved validation; anti-downgrade `min_version`; recovery reasons 0..5; rejects active-slot target, pending update, trial active, recovery active, clock regression, overflow, no healthy slot. | 10 | **Library-only**; module runner. **Not wired** to loader, packager, or OS runtime (loader A/B selection is separate and per-boot). |
| `vm_app_manifest.rs` | Bounded canonical app-package manifest parser/encoder (`auxapp v1`, LF `key=value`). | Manifest bytes in storage (`app_<name>.manifest` via launcher). | Manifest ≤4096 B, line ≤256 B, name 31, title 1..64, elf/entry 63, caps ≤8 sorted/deduped; required keys `name`, `title`, `elf`, `version`, `hash`, `caps`, `restart`, `autostart`; optional `size`/`entry`; 64 lowercase hex SHA-256; canonical key order/trailing LF; rejects CR/NUL/unknown/duplicate keys. | 9 | **Wired** via `vm_launcher`; kernel loader still only loads hardcoded `desktop.elf` (no manifest/signature enforcement). Module runner. |
| `vm_net_policy.rs` | Deterministic deny-by-default per-app network policy model: offline default, grants, TTL, byte/message budgets, host patterns, decision engine, usage recording, bounded audit ring. | None (no network I/O); future caller would enforce/account. | App name ≤31, host ≤253/label 63, hosts/ports per grant ≤16, grants ≤32, audit ≤64; `ttl_ms==0` no expiry; port 0 rejected; precedence offline → unknown app → disallowed grant → expired → host → port → budget; usage never overruns budget. | 12 | **Library-only**; module runner. Not imported by desktop. Desktop Grants tab shows static `network.client: denied (offline)`; kernel virtio-net is a raw status/MAC driver only. |
| `vm_fs_proto.rs` | Length-delimited CRC-32 request/response protocol codec (`AUXFSRPC` v1) for storage service: List, Stat, Read, Write, Delete, SnapshotSave, SnapshotRestore, Flush. | Pure codec consumed by storage service/client. | Header 20 B, max frame 1024 B/payload 1004 B, path ≤64, name ≤31 `0x20..=0x7E` no `/`, read/write chunk ≤512 B, list ≤16 entries; strict rejection of truncation/trailing bytes/bad CRC/opcode/payload. | 12 | **Wired to service/client modules** (host-tested); **not wired** to desktop, AuxFS, or kernel IPC. Module runner. |
| `vm_storage_service.rs` | Service side of `AUXFSRPC`: owns `StorageBackend`, decodes one request, dispatches List/Stat/Read/Write/Delete/Flush, encodes checksummed response; includes bounded `MemoryBackend` (64 files, 31-byte names, 8 MiB/file, 32 MiB total, staged atomic writes). | `StorageBackend` trait; only `MemoryBackend` exists (no AuxFS/kernel adapter); synchronous `handle_frame`. | `MAX_FILES 64`, `MAX_FILE_SIZE 8 MiB`, `MAX_TOTAL_BYTES 32 MiB`; SnapshotSave/Restore rejected `Denied`; reads/writes >512 B rejected; strict response validation; saturating stats. | 12 | **Host-only library**; module runner (optional, `vm_fs_proto` dep). Not wired into desktop/AuxFS/kernel. |
| `vm_storage_client.rs` | Client side of `AUXFSRPC`: rolling request ids, checksummed request/response over `FrameTransport`, chunked `read_all` (≤1 MiB) / `write_all`, plus `InProcessTransport`. | `FrameTransport` trait; only `InProcessTransport` exists (no kernel mailbox transport). | Reply buffer 1024 B, read cap 1 MiB, chunk 512 B; verifies request id, bounded reply, CRC/decode, offsets/lengths; transport errors as `ClientError::Transport(i64)`. | 9 | **Host-only library**; module runner (optional, deps `vm_fs_proto`, `vm_storage_service`). Not wired into desktop/AuxFS/kernel. |
| `vm_display_proto.rs` | Bounded display/input IPC codec (`AUXDSP1\0` v1): PresentFrame metadata, FrameAck, InputEvent, FocusChange; 640×400 approved viewport, protected band y=372 h=28, hardware-trusted input only, monotonic sequences, CRC-32. | None (pure codec). | Header 16 B, max payload 19 B/message 35 B; key code 1..=0xFFFF; pointer deltas `\|dx\|≤640`, `\|dy\|≤400`; rejects untrusted frames/band coverage/synthetic input/band focus/non-monotonic sequences. | 9 | **Library-only**; module runner. Desktop calls `SYS_PRESENT` and handles input in one process. |
| `vm_launcher.rs` | Bounded launcher/package registry over caller `LauncherStorage`: eight built-in preview views (`in-desktop preview view`) and installed `app_<name>.manifest` entries (`installed package manifest`) or `unavailable` diagnostics; validates package hash/size against ELF bytes; `entries`, `install`, `remove`, `autostart_services`, `diagnostics`, `validate_package`. | `LauncherStorage { list_names, read, write, delete }`; desktop adapts `VaultFs`. | `MAX_INSTALLED_MANIFESTS 32`; storage names ≤31; `app_` + `.manifest` leaves ≤18-byte app name; diagnostics ≤33; bounded manifest bytes; malformed/name-mismatched entries remain visible as unavailable; `LaunchKind::{View, Service, Unavailable}`. | 10 | **Wired** in `vm_desktop` (menu bar Apps overlay and Terminal `apps`): built-in views open in-desktop; installed manifests report `status=not_launched kind=service` (separate process launch unavailable); invalid ones `kind=unavailable`. Module runner (optional, deps `vm_app_manifest`, `vm_crypto`). |
| `vm_snapshot.rs` | Bounded workspace snapshot codec `AUXSNAP1` v1 (files + tick counter + trailing IEEE CRC-32), independent of filesystem. | None. | Magic `AUXSNAP1` v1; `MAX_FILES 64`; name ≤31 ASCII; per-file data ≤16 KiB; total data ≤256 KiB; bounded serialized size; serialize empty on invalid input; deserialize rejects bad magic/version/truncation/trailing/CRC/names/oversize. | 4 | **Wired** as dependency of `vm_snapshot_store` (desktop snapshots); module runner (`vm_snapshot` entry, 4 tests). |
| `vm_snapshot_store.rs` | Chunked snapshot store over `SnapshotStorage`: generation-tagged chunks `snap_<name>_<gen>_<idx>.bin` + `snap_<name>.idx` (index magic `AUXSIX1\0` **version 2**); save chunks then index last; strict restore/delete/list validating index CRC, payload CRC, chunk lengths, ticks, metadata, name binding; failed overwrite preserves previous snapshot. | `SnapshotStorage { read, write, delete, list }`; desktop adapts `VaultFs`; reserved internal `auth`, `settings.cfg`. | `CHUNK_SIZE 4096`, `MAX_CHUNKS 64`, max payload 256 KiB, snapshot name ≤24 ASCII validated; save commits index last and cleans stale chunks; restore validates all before returning; list parses index files only; generation-tagged chunks prevent cross-name/cross-generation swaps. | 14 | **Wired** in `vm_desktop`: Terminal `snap save/list/restore/delete`, System Snapshots tab, restore proposal requires approval modal; snapshots stored encrypted through `VaultFs`. Module runner (`vm_snapshot` dep). |
| `vm_desktop.rs` | Ring-3 VM preview desktop binary source (`auxos-vm-desktop`): 640×400 Rune CPU-rendered lock/setup screen and windowed shell with eight apps, encrypted `VaultFs` workspace, persistent audit, snapshots, launcher overlay, effect modal, Grant demo, protected band, serial markers. | `SYS_PRESENT`, `SYS_KEY_READ`, `SYS_MOUSE_READ`, `SYS_SLEEP_MS`, `SYS_CLOCK`, `SYS_RANDOM`, `SYS_LOG`, `SYS_BLK_*` via `auxfs.rs`; in-memory raw fallback when `AuxFs::open()` fails; `no_entropy` fail-closed when `SYS_RANDOM` unavailable. | 640×400; menu 24 px; dock y=328 h=40; protected band y=372..400 (28 px); up to 4 visible windows 496×276/title 26 px; 6 desktop icons; lock card `[172,64,296,264]`; lock fields ≤128 ASCII, mouse ignored while locked; workspace write cap 16 KiB/name 1..31 printable ASCII no `/`; memory fallback 64 files; loop sleeps 16 ms, renders ≥25 ms when changed, notes autosave 700 ms, pointer auto-hide 2 s; clicks at y≥372 ignored/pointer clamped y≤371; approval TTL 60 s. | 0 | **Wired** binary (`build_port.py --bin auxos-vm-desktop`), embedded as `AUXOS_VM_USER_ELF`, also loaded from AuxFS `desktop.elf` when valid. |
| `vm_theme.rs` | Flat visual tokens: `Theme::light`, `Theme::dark` (retuned dark cloud shapes), reserved unselectable `Theme::high_contrast`. | None. | sRGB `[f32;4]`; premultiplied translucent tokens; Settings only toggles light/dark (`settings.cfg` `theme=dark`). | 0 | **Wired** via `mod vm_theme` in `vm_desktop`. |
| `auxfs.rs` | Crash-consistent AuxFS v2 client: dual superblocks, journaled metadata redo, CoW data extents, bitmap, CRC validation, recovery on open, listing/read/write/delete/format. | `SYS_BLK_INFO`/`SYS_BLK_READ`/`SYS_BLK_WRITE` via `SysBlock`; partition at absolute LBA `131_072`; tests use in-memory crash-injectable `MemDisk`. | 512-byte sectors; volume `1024..=65_536` sectors (default 65,536 = 32 MiB; ≤4096 extents of 512 sectors/256 KiB); 64 entries (128 B, name 1..=31 `0x20..=0x7E`); max file 8 MiB/32 extents; metadata 18 sectors; journal 32 sectors; bitmap exact directory agreement; duplicate names rejected; `write_file` errors `file_too_large`, `too_many_files`, `no_space`, `invalid_name`, `io_error`; desktop wrapper caps writes at 16 KiB. | 13 | **Wired** in `vm_desktop` (`AuxFs::open()`; persistent raw disk, memory fallback ISO/no disk). Not in module runner. |
| `vm_editor.rs` | Single-cursor UTF-8 editor buffer for Notes (`EditorBuffer`). | None. | `MAX_LEN 16 KiB`. | 4 | **Wired** in desktop Notes. Not in module runner. |
| `vm_terminal.rs` | Bounded offline terminal state/commands over injected `TerminalFs` (`help`, `ls`, `cat`, `write`, `echo ... >`, `about`, `tasks`, `date`, `uptime`, `clear`, `snap save/list/restore/delete`, `apps`). | `TerminalFs` trait; desktop adapts workspace/VaultFs/snapshots/launcher. | `MAX_INPUT 256`, `MAX_LINES 20`, `MAX_LINE 256`, `TICKS_PER_SECOND 1000`; missing args yield usage; snapshots unavailable by default trait methods. | 0 | **Wired** in desktop Terminal; desktop serial logs digest-only terminal markers. Not in module runner. |
| `vm_assistant.rs` | Offline deterministic Draft generator from workspace notes + bounded in-memory action audit ring (no model/network). | None. | `MAX_AUDIT 32`, `MAX_DRAFT_BYTES 8 KiB`, `MAX_NOTES 32`, note name 128, body 4 KiB, audit detail 120; draft preview/commit/clear. | 0 | **Wired** in desktop Draft/audit; Draft write goes through `DraftApply` effect approval. Not in module runner. |

### 2.2 Additional module notes

- **Storage/backend matrix:** `auxfs.rs` is the only module with a block backend
  (`SysBlock`), wrapped by `vm_vault_fs.rs` (encrypted envelopes; `auth` kept raw).
  `vm_storage_service.rs`/`vm_storage_client.rs` use only `MemoryBackend` and
  `InProcessTransport`; there is no AuxFS `StorageBackend` or kernel IPC
  `FrameTransport`. All crypto/codec/session/effects/audit/supervisor/upgrade/
  manifest/net-policy/fs-proto/display-proto/snapshot/launcher modules are pure
  in-memory/library logic with no syscalls.
- **Serial markers in modules:** only `vm_desktop` emits runtime markers; kernel modules
  emit boot markers via `serial_println!`. Codec/crypto/policy/storage modules emit no
  serial output.
- **Module runner scope (`verify/vm_preview/run_module_tests.py`):** lists 16 target
  modules with exact counts: `vm_crypto` 8, `vm_session` 7, `vm_effects` 15,
  `vm_supervisor` 10, `vm_upgrade` 10, `vm_app_manifest` 9, `vm_net_policy` 12,
  `vm_fs_proto` 12, `vm_display_proto` 9, `vm_storage_service` 12 (dep `vm_fs_proto`,
  optional), `vm_storage_client` 9 (deps `vm_fs_proto`, `vm_storage_service`, optional),
  `vm_audit` 10, `vm_snapshot` 4, `vm_snapshot_store` 14 (dep `vm_snapshot`),
  `vm_vault` 14 (dep `vm_crypto`, optional), `vm_launcher` 10 (deps `vm_app_manifest`,
  `vm_crypto`, optional). Total **165 passed / 16 modules**. Modules with deps compile
  them together but pass `--skip <dep>::` so only the target's tests count. `auxfs` (13),
  `vm_editor` (4), and desktop/theme/terminal/assistant/vault_fs (0) are not in the
  runner.

---

## 3. AuxFS v2, kernel read-only loader, packager, and boot paths

### 3.1 AuxFS v2 on-disk layout

All offsets are partition-relative 512-byte sectors unless noted. The raw image places
the partition at absolute LBA **131072** (64 MiB). Default partition size is **65536
sectors (32 MiB)**, giving **127 data extents**; runtime accepts `total_sectors` in
`1024..=65536` with whole extents (`(total-512) % 512 == 0`).

| Region | Sectors | Contents |
| --- | --- | --- |
| Primary superblock | 0 | 512 B superblock |
| Backup superblock | 1 | byte-identical copy of sector 0 |
| Journal area | 2..33 (32 sectors) | sector 2 commit header; sectors 3..20 the 18-sector metadata payload; remaining reserved zero |
| Home metadata | 34..51 (18 sectors) | sector 34 header; sectors 35..50 directory (64 × 128 B entries, 4 per sector); sector 51 allocation bitmap (512 B) |
| Reserved | 52..511 | zero |
| Data extents | 512..total-1 | each extent 512 sectors = 256 KiB; default 127 extents |

**Superblock (512 B, sectors 0 and 1):** magic `AUXFS2\0\0` at 0..8; version u32 = 2 at
8; sector size u32 = 512 at 12; total sectors at 16; data start sector = 512 at 20;
metadata start = 34 at 24; journal start = 2 at 28; extent sectors = 512 at 32; max files
= 64 at 36; metadata sectors = 18 at 40; journal sectors = 32 at 44; extent count at 48;
max file bytes = 8,388,608 at 52; IEEE CRC-32 over bytes 0..56 at 56; 60..512 zero.

**Metadata record (18 sectors = 9216 B):** header magic `AUXMDAT2` at 0..8; version = 2 at
8; entry count = 64 at 12; generation u64 at 16; file count u32 at 24; extent count at 28;
payload CRC-32 over sectors 1..18 (directory+bitmap, 8704 B) at 32; header CRC-32 over
bytes 0..36 at 36; bytes 40..512 zero. Directory entries (128 B): name field 32 B
NUL-padded ASCII (`1..=31` bytes, each `0x20..=0x7E`), kind u32 = 1 at 32, size u32 at 36,
extent count u16 at 40 (0..32), reserved u16 at 42, updated ticks u64 at 44, reserved 8 B
at 52..60, up to 32 extent indices u16 LE at 60..124, entry CRC-32 over bytes 0..124 at
124. Empty slot is 128 zero bytes. Bitmap bit `i` (LSB-first) marks extent `i`; bits ≥
extent count and remaining bytes must be zero; every allocated bit must be referenced by
exactly one directory extent (mount rejects leaks, duplicate references, duplicate names,
or out-of-range extents as `corrupt_directory`).

**Journal (sector 2 + payload 3..20):** magic `AUXJRNL2`, version = 2, state u32 = 1
(committed), payload sectors u32 = 18, reserved u32 = 0, generation u64, payload CRC-32
over the 18-sector metadata payload, reserved u32 = 0, header CRC-32 over header bytes
0..40, rest zero. All-zero sector 2 is a clean journal.

**Crash consistency:** `write_file` allocates fresh extents and writes file data first
(copy-on-write), then commits a complete new metadata record: journal payload → commit
header → copy record to home metadata → zero commit header. `delete_file` commits
metadata the same way and reclaims old extents (overwrite also frees old extents after
the new record commits). On `open`: valid primary vs backup superblock is chosen and a
missing/torn copy repaired from the other; if both valid but differ, backup is repaired
from primary; both blank → format fresh; both invalid → `bad_superblock`. A valid
committed journal header with matching payload CRC and matching metadata generation is
replayed to home metadata and the journal header cleared; invalid/torn commits are cleared
without replay (rollback). Fresh volumes have generation 0 and clean journal.

### 3.2 Image packager (`build/vm_image.py`, with `build/auxfs.py`)

```
python3 -B build/vm_image.py \
  --loader <auxos-uefi-loader.efi> \
  --kernel <auxos-boot-kernel> \
  --raw <out.img> \
  --iso <out.iso> \
  --report <report.json> \
  --auxfs-file desktop.elf=<path/to/auxos-vm-desktop.elf>
```

- `--kernel-b PATH` sets slot B kernel ELF; defaults to the same bytes as `--kernel`.
  `--boot-slot a|b` selects the active slot written to `BOOT.CFG` (default `a`).
- `--raw` and `--iso` are individually optional, but at least one is required.
  `--label` is 1–11 chars `A-Z0-9_`, uppercased, default `AUXOS_VM`.
- `--auxfs-file NAME=LOCAL_PATH` is repeatable and applies **only to the raw image's
  AuxFS partition** (ISO carries no AuxFS). `build/auxfs.py` validates names (1..31
  printable ASCII, duplicates rejected), file bytes ≤ 8 MiB, ≤ 64 files, ≤ 32
  extents/file; sorts files by name and allocates first-fit 256 KiB extents
  deterministically; emits a clean journal and generation 0.
- `build/build_vm_preview.py` automatically adds
  `--auxfs-file desktop.elf=<out>/auxos-vm-desktop.elf` when that ELF exists, so the raw
  image ships the desktop ELF inside AuxFS while the kernel still embeds a fallback copy.
- The boot filesystem (FAT32 ESP or EL Torito FAT16 image) contains
  `\EFI\BOOT\BOOTX64.EFI` (loader), `\EFI\AUXOS\KERNEL_A.ELF`,
  `\EFI\AUXOS\KERNEL_B.ELF`, and `\EFI\AUXOS\BOOT.CFG`. Kernel bytes are treated as
  opaque (loader validates ELF); the ISO9660 directory also lists the A/B slot files
  and `BOOT.CFG;1`.
- `--report` writes `schema = "auxos.vm_image.report.v1"` JSON with loader/kernel
  size+sha256 and `slot_a_sha256`, `slot_b_sha256`, `boot_slot`, `boot_cfg_sha256`; for
  raw: size, sha256, disk_guid, ESP partition GUID/offset/size/sha256/type GUID, data
  offset/size/type GUID, `data_superblock_sha256`, `data_partition_sha256`,
  `auxfs_version: 2`, sorted `auxfs_files`; for ISO: size, sha256, volume_id,
  boot_catalog_lba, boot_image_lba, boot_image_size, boot_image_sha256, platform_id
  `0xEF`.
- **Raw image layout:** deterministic 97 MiB image. Protective MBR + GPT (primary LBA 1,
  backup header at last LBA, backup entries at last-33, 1 MiB slack). Partition 1: EFI
  System Partition (FAT32, starts at LBA 2048 = 1 MiB, minimum 48 MiB sized to payload)
  with the loader/kernels/`BOOT.CFG`. Partition 2: type GUID
  `41555846-5300-4f53-8000-4155584f5300`, name `AuxFS`, starts at LBA 131072, 65536
  sectors (32 MiB), AuxFS v2. Total `131072 + 65536 + 2048 = 198656` sectors = 97 MiB.
- **ISO layout:** deterministic ISO9660 level-1 (`AUXOS_VM`), El Torito EFI platform
  `0xEF` boot catalog pointing at a FAT16 boot image (8..31 MiB sized to payload)
  containing the same loader/A/B kernels/`BOOT.CFG`; plus ISO9660 copies
  `/EFI/BOOT/BOOTX64.EFI;1`, `/EFI/AUXOS/BOOT.CFG;1`,
  `/EFI/AUXOS/KERNEL_A.ELF;1`, `/EFI/AUXOS/KERNEL_B.ELF;1`. No AuxFS partition; no
  hybrid MBR/GPT/Joliet/Rock Ridge.

### 3.3 Raw vs ISO boot paths

| Aspect | Raw GPT image (`--mode raw`) | ISO CD image (`--mode iso`) |
| --- | --- | --- |
| Loader slots | `BOOT.CFG` + `KERNEL_A/B.ELF` on FAT32 ESP; per-boot fallback; loader markers `AUXOS_LOADER_CFG`/`SLOT`/`SLOT_FAIL`. | Same A/B layout inside the El Torito FAT16 boot image (ISO9660 copies are for inspection). |
| Block device | Legacy virtio-blk legacy I/O BAR (`0x1001`, or transitional `0x1042` with legacy I/O BAR; modern MMIO-only rejected). `AUXOS_VM_STORAGE status=present sectors=...`. | No CD block driver; no virtio-blk → `block::init()` fails → `AUXOS_VM_STORAGE status=absent reason=...`. |
| Entropy / net | `virtio-rng-pci,addr=0x4` required for hardware entropy (or RDRAND); `virtio-net-pci,addr=0x3` optional net device. | Same host devices/defaults apply; QEMU invocation without RNG yields degraded marker and setup `no_entropy`. |
| Desktop ELF source | Kernel probes AuxFS v2 at LBA 131072 and streams `desktop.elf`. Missing → `AUXOS_VM_APP_LOAD source=embedded` (plain `not_found` falls back silently); parse/validation failure → `AUXOS_VM_APP_LOAD_FAIL ... fallback=embedded`. | No AuxFS → disk probe fails; kernel uses embedded ELF (`AUXOS_VM_APP_LOAD source=embedded file=embedded bytes=...`). |
| Desktop workspace | `AuxFs::open()` succeeds; first boot shows setup, writes raw `auth`, wraps AuxFS in `VaultFs`; settings/notes/`draft.md`/terminal files/`audit.log`/snapshots persist as encrypted envelopes (`AUXOS_VM_WORKSPACE storage=persistent` after unlock). Reboot unlocks via `auth` (PBKDF2 + key unwrap); `audit.log` recovers via `AUXOS_VM_AUDIT`. | `AuxFs::open()` fails (`no_disk`) → in-memory raw fallback; setup/unlock still happens (`auth` kept in memory); writes lost on reset; `AUXOS_VM_WORKSPACE storage=memory`. |
| Drill (`verify/vm_preview/drill.py`) | Copies image to temp disk; first boot lock-setup creates passphrase `auxostest`; scans the 32 MiB AuxFS window (`LBA 131072`) for plaintext canaries (`helloauxos`, draft snippet); drives apps, terminal `write` + `snap save s1`, Draft proposal/approval/denial, Settings, System tabs, Grant, mouse drag/click, apps overlay; reboots same disk, expects `mode=unlock`, rejects `wrongpass` (`attempts=1` without ready/workspace), unlocks (`attempts=1`), checks decrypted `cat`/`cat draft.md`, persistent audit loaded, saves/restores snapshot via approval modal (`snap restore s1`), rescans canaries absent; **20 screenshots** (`lock-setup` through `snapshot-restored`). | Drives setup/apps/effects/snapshots/apps overlay after setup only, no persistence reboot, expects `storage=memory`; **16 screenshots** (`lock-setup` through `apps-overlay`). |

The drill waits for `AUXOS_VM_LOCK status=locked mode=setup`, verifies
`AUXOS_VM_DESKTOP status=ready`/`AUXOS_VM_WORKSPACE`/`AUXOS_VM_KEY` are absent while
locked, creates passphrase `auxostest` via Pass + Tab + Confirm, waits for setup created +
unlocked + ready, then drives Notes/Files/Terminal/Draft/Settings/System/Grant with
keyboard and mouse, checks effect proposal/applied/denied, System tabs `grants`,
`effects`, `audit`, `snapshots`, apps overlay open/closed, and raw reboot unlock/snapshot
restore. `keys=5` in the drill marker is the length of the Grant `key_sequence`, not total
injected key events.

### 3.4 Loader A/B fallback summary

`BOOT.CFG` is strict ASCII (≤256 B; exact `auxboot v1` header, one `active=a|b` line,
one trailing LF). Malformed/missing defaults to active A with
`AUXOS_LOADER_CFG status=missing|malformed reason=... active=a`. The loader tries active
then the other slot; pre-jump failures free allocated kernel/handoff pages, emit
`AUXOS_LOADER_SLOT_FAIL slot=a|b reason=...`, and retry. Success emits
`AUXOS_LOADER_SLOT active=... selected=... fallback=0|1` after `ExitBootServices` and
before jumping (waiting for COM1 transmitter-empty). Both slots invalid emit two
`AUXOS_LOADER_SLOT_FAIL` records plus `AUXOS_LOADER_ERROR reason=both_slots_failed` and
exit QEMU `isa-debug-exit` code `0x14` (host 41). Fallback is per boot only; the loader
never rewrites `BOOT.CFG`, marks slots good/bad, decrements trial budgets, or enforces
anti-downgrade. See [VM_AB_SLOTS.md](VM_AB_SLOTS.md).

---

## 4. Syscall ABI, capability checks, packing, and serial markers

### 4.1 Syscall ABI

Ring-3 invokes `int 0x80` (IDT vector 128, DPL=3). Register convention: `rax` = syscall
number, `rdi = arg0`, `rsi = arg1`, `rdx = arg2`, `r10 = arg3`; result in `rax`. Kernel
entry clears EFLAGS.AC (`clac`) when SMAP is active before handling any trap. Syscalls
1–7 are always compiled; 8–16 are compiled only with the `vm-preview` feature (otherwise
unknown → `InvalidArgument`). Preview syscall capability checks use
`sched::current_has_cap(kind)` over the calling task's handle table (non-preview tasks
have `EMPTY_TABLE`, so they fail preview syscalls with `NotPermitted`).
`SYS_SPAWN`/`SYS_WAIT`/`SYS_EXIT`/`SYS_MAP_ANON` have their own checks; `SYS_LOG`
requires a live current task identity.

| # | Name | Args (`rdi, rsi, rdx, r10`) | Capability / permission check | Semantics, return, errors |
| --- | --- | --- | --- | --- |
| 1 | `SYS_LOG` | `ptr, len` | Current task identity; no capability. | Copies `len` bytes from validated user memory; `1..=240` bytes; valid UTF-8; rejects control characters and U+2028/U+2029 (`InvalidArgument`). Messages starting `AUXOS_PORT_`, `AUXOS_SURFACE_`, or `AUXOS_VM_` are printed directly to COM1 (why the untrusted preview process can emit/spoof markers); others queue in a 128-entry kernel ring and flush as `AUXOS_VM_USER pid=... msg=...` at task exit. Returns `len`. Errors: `NotFound`, `InvalidArgument`, `BadPointer`. |
| 2 | `SYS_SPAWN` | `kind` | Caller `can_spawn` must be true (preview task `can_spawn=false`); increments `SPAWN_DENIED` when denied. | `kind` must be `1` (`WORKER_FAULT_KIND`) or `2` (`WORKER_OK_KIND`); child has `can_spawn=false`, same affinity; returns child PID. Errors: `NotPermitted`, `InvalidArgument`, `NotFound`, `LimitReached`, `OutOfMemory`. |
| 3 | `SYS_WAIT` | `pid, status_ptr` | Caller `Running`; child `parent == caller.pid`. | Blocks until child `Zombie`; optionally writes 8-byte status to validated user memory; reaps task; returns `0`. Errors: `NotFound`, `BadPointer`, `WouldBlock`. |
| 4 | `SYS_EXIT` | `code` | Current task. | Frees address space, revokes handles (generation bump), sets `Zombie` status (or `STATUS_FAULT`), wakes parent, switches away; never returns. |
| 5 | `SYS_CLOCK` | — | None. | Monotonic timer tick count (`TICKS`, 1 ms nominal) as `u64`. |
| 6 | `SYS_CLOCK_NS` | — | None. | `TICKS.saturating_mul(1_000_000)` nanoseconds (nominal 1 ms ticks). |
| 7 | `SYS_MAP_ANON` | `pages` | Caller `Running`; kind in `anon_heap_kind` (`PORT_KIND=3`, `SURFACE_KIND=4`, `SMP_WORKER_KIND=6`, `VM_PREVIEW_KIND=7`); `anon_next != 0`. | `pages` 1..=4096; allocates zeroed `USER_DATA` pages from `anon_next` (base `0x5000_0000`, +512 MiB window); returns base; rolls back `anon_next` on failure. Errors: `InvalidArgument`, `NotFound`, `NotPermitted`, `OutOfMemory`. |
| 8 | `SYS_PRESENT` | `ptr, width, height, flags` | `CapKind::DisplayPresent` (object 2) | `flags` must be 0; width/height ≤ `u32::MAX` checked, then `fb::present_bgra` requires `ptr != 0`, width 1..=1024, height 1..=768, active fb; copies source rows via `copy_from_user`, scales/aspect-fits/centers into UEFI GOP framebuffer, converts BGRA8; returns `0`. Errors: `NotPermitted`, `InvalidArgument`, `BadPointer`. |
| 9 | `SYS_KEY_READ` | — | `CapKind::InputRead` (object 3) | Polls i8042 PS/2 keyboard (scan-code set 1, ≤32 polls, leaves AUX mouse bytes queued); returns `0` if none, else translated key: ASCII (`Esc=0x1B`, `Backspace=0x08`, `Tab=0x09`, `Enter=0x0D`, space, printable with shift), arrows `0x101..=0x104`, `F1..F8 = 0x201..=0x208`. Press edges only. Errors: `NotPermitted`. |
| 10 | `SYS_SLEEP_MS` | `ms` | `CapKind::Clock` (object 4) | `ms ≤ 1000`; halts via `sti; hlt; cli` until `TICKS` advances by `ms`; returns `tick_count()` (not 0). Errors: `NotPermitted`, `InvalidArgument`. |
| 11 | `SYS_BLK_INFO` | — | `CapKind::BlockRead` (object 1) | Returns `block::sector_count()` (0 if absent/uninitialized). Errors: `NotPermitted`. |
| 12 | `SYS_BLK_READ` | `lba, user_ptr` | `CapKind::BlockRead` (object 1) | Reads one 512-byte sector to kernel buffer then copies to validated writable user range; returns `512`. Block errors (absent/faulted/out-of-range/timeout) → `NotFound`; user copy → `BadPointer`; capability → `NotPermitted`. |
| 13 | `SYS_BLK_WRITE` | `lba, user_ptr` | `CapKind::BlockWrite` (object 1) | Copies 512 bytes from validated user memory, writes one sector; returns `512`. Block errors → `InvalidArgument`; copy → `BadPointer`; capability → `NotPermitted`. |
| 14 | `SYS_MOUSE_READ` | — | `CapKind::InputRead` (object 3) | Polls auxiliary PS/2 mouse (3-byte packets, ≤32 polls, resync on bit 3, leaves keyboard bytes); returns `0` when no event else packed event (§4.2). Errors: `NotPermitted`. |
| 15 | `SYS_RANDOM` | `ptr, len` | `CapKind::Random` (object 5) | `len` 1..=256; fills kernel buffer from `rng::fill`; hardware-source failure returns `WouldBlock` and fills nothing; copies bytes to validated writable user memory; returns `len`. Errors: `NotPermitted`, `InvalidArgument`, `WouldBlock`, `BadPointer`. |
| 16 | `SYS_NET_INFO` | — | `CapKind::Net` (object 6) | Returns packed `u64`: bits 0..8 flags (bit0 device present, bit1 link up), bits 8..56 6-byte MAC (`byte i` at bits `8+8*i`); returns `0` when no device present/faulted; never a negative error on success. Missing capability → `NotPermitted`. |
| — | anything else | — | — | `SysError::InvalidArgument` (`-2`). |

**Error encoding:** `SysError::code()` returns negative two's-complement `u64` values:
`NotPermitted = -1`, `InvalidArgument = -2`, `NotFound = -3`, `BadPointer = -4`,
`OutOfMemory = -5`, `LimitReached = -6`, `WouldBlock = -7`. The userspace shim
(`runtime/auxos/std-shim/src/auxos_sys.rs`) treats any return `>= 0xFFFF_FFFF_FFFF_F000`
as an error (`i64`), `map_anon` also treats 0 as `-5`, `blk_info` treats 0/error as
`None`, `random_bytes` checks 1..=256 and exact written length, `net_info` returns
`Result<(bool, bool, [u8;6]), i64>`, and `mouse_read` checks the `0x4D_4F_55` sentinel.

### 4.2 Packing sentinels (keyboard/mouse)

- **Keyboard:** `SYS_KEY_READ` returns a plain `u32`; `0` means queue empty; errors are
  negative so the shim maps them to 0. Special keys: arrows `0x101..=0x104`, function
  keys `0x201..=0x208` (kernel `input.rs`: scan codes `0x3B..=0x42` → `0x201 + (code -
  0x3B)`).
- **Mouse:** `SYS_MOUSE_READ` returns a `u64`; `0` means no event. Event layout:
  - bits 40..63: fixed 24-bit sentinel `0x4D_4F_55` ("MOU"; top byte `0x4D`), so success
    values can never collide with negative syscall errors (top bits `0xFF...`);
  - bits 32..34: buttons low 3 bits (`bit0=left`, `bit1=right`, `bit2=middle`);
  - bits 16..31: `dx` as `i16` bit pattern, positive = right;
  - bits 0..15: `dy` as `i16` bit pattern, positive = down (kernel negates raw PS/2 Y).
  The shim decodes: `if (packed >> 40) != 0x4D_4F_55 { return None; }`, then extracts
  buttons `(packed >> 32) & 0x7`, `dx = ((packed >> 16) & 0xFFFF) as i16`, `dy = (packed
  & 0xFFFF) as i16`. (The shim comment's "bit 63 set" shorthand refers to this field.)
  The desktop tracks left-button down edges with `mouse_left`.

### 4.3 Serial marker inventory

Loader markers (COM1, `boot/uefi-loader/src/main.rs`):

| Marker | Notes |
| --- | --- |
| `AUXOS_LOADER_CFG status=ok active=a\|b` / `status=missing active=a` / `status=malformed reason=... active=a` | Strict `BOOT.CFG` parse result (`reason` e.g. `boot_cfg_too_large`, `file_size_invalid`, `boot_cfg_not_ascii`, `boot_cfg_bad_header`, `boot_cfg_missing_active`, `boot_cfg_bad_active`, `boot_cfg_missing_newline`, `boot_cfg_trailing_data`). |
| `AUXOS_LOADER_SLOT active=... selected=... fallback=0\|1` | Selected kernel slot after `ExitBootServices`, before jump. |
| `AUXOS_LOADER_SLOT_FAIL slot=... reason=...` | Failed slot attempt (e.g. `file_open_failed`, `elf_bad_magic`, allocation/handoff errors). |
| `AUXOS_LOADER_ERROR reason=both_slots_failed` / other abort reason | Exits via `isa-debug-exit` `0x14` (host 41). |

Kernel markers (COM1, `boot/kernel/src/*.rs`):

| Marker | Source | Notes |
| --- | --- | --- |
| `AUXOS_HANDOFF_REJECTED reason=... handoff_ptr=...` | `main.rs::reject_handoff` | Exits `EXIT_HANDOFF_REJECTED`. |
| `AUXOS_PANIC reason=...` | panic/exception/guard | Exits exception/Rust panic. |
| `AUXOS_BOOT_RECORD version=... arch=x86_64 abi=...`, `AUXOS_MACHINE ...`, `AUXOS_KERNEL_LAYOUT ...`, `AUXOS_HANDOFF ...`, `AUXOS_MEASUREMENT ...`, `AUXOS_MEMORY_SUMMARY ...`, `AUXOS_MEMORY_REGION ...`, `AUXOS_IDT_SELFTEST status=pass bp_hits=1` | `main.rs` | Boot/handoff/measurement evidence. |
| `AUXOS_VM_PAGING status=pass ...`, `AUXOS_VM_FRAMES status=pass ...`, `AUXOS_VM_RECLAIM status=pass ...`, `AUXOS_VM_SCHED status=pass ...`, `AUXOS_VM_SUMMARY status=pass ...` | `vm.rs` | Boot self-test summaries (also `AUXOS_IPC_SELFTEST`, `AUXOS_CAPS_SELFTEST`, `AUXOS_SMP_FAIL`). |
| `AUXOS_VM_MOUSE status=present` / `status=unavailable reason=...` | `main.rs` | PS/2 mouse init result. |
| `AUXOS_VM_STORAGE status=present sectors=...` / `status=absent reason=...` | `main.rs` | Legacy virtio-blk init. |
| `AUXOS_VM_ENTROPY status=ready source=rdrand\|virtio-rng rdrand=0\|1 virtio_rng=0\|1` | `rng.rs` | Hardware entropy selected/mixed. |
| `AUXOS_VM_ENTROPY status=degraded source=timer-fallback rdrand=0 virtio_rng=0` | `rng.rs` | No hardware entropy; `SYS_RANDOM` fails closed (`WouldBlock`). |
| `AUXOS_VM_NET status=present mac=xx:xx:xx:xx:xx:xx link=up\|down` / `status=absent reason=...` | `net.rs::log_status` | Polled legacy virtio-net status/MAC probe. |
| `AUXOS_BOOT_READY status=ok` | `main.rs` | After storage/rng/net init. |
| `AUXOS_VM_CAPS status=pass handles=7 selftest=ok` / `status=fail` | `main.rs` | Capability handle-table selftest. |
| `AUXOS_VM_PREVIEW status=booting mode=interactive` | `main.rs` | Before launching desktop. |
| `AUXOS_VM_PREVIEW_FAIL reason=...` | `main.rs` | fb init/clear or `run_vm_preview` failure; exits `EXIT_VM_FAILED`. |
| `AUXOS_VM_APP_LOAD source={disk\|embedded} file={desktop.elf\|embedded} bytes=...` | `sched.rs::run_vm_preview` | Chosen desktop ELF source. |
| `AUXOS_VM_APP_LOAD_FAIL source=disk file=desktop.elf reason=... fallback=embedded` | `sched.rs::load_preview_image` | Disk ELF parse/validation failure. |
| `AUXOS_VM_PREVIEW_KERNEL status=launched pid=... entry=...` / `status=exited pid=... exit_status=...` | `sched.rs::run_vm_preview` | Preview task lifecycle. |
| `AUXOS_VM_FAIL reason=...` | `sched.rs`/`vm.rs` | VM self-test/exit failure. |
| `AUXOS_VM_FAULT pid=... vec=... err=... cr2=... action=terminated` | `sched.rs::flush_events` | Ring-3 fault containment event. |
| `AUXOS_VM_USER pid=... msg=...` | `sched.rs::flush_events` | Non-marker queued user log line. |

Desktop markers (`runtime/auxos/src/vm_desktop.rs`, emitted through `SYS_LOG`, 240-byte
line limit):

- Startup/state: `AUXOS_VM_DESKTOP_FAIL reason={reason}` /
  `reason=present_rejected code={code}`; `AUXOS_VM_DESKTOP status=start width=640
  height=400`; `status=frame app=... windows=... instances=... storage=... draft=... grant=...
  sha256=...`; `status=app app=... windows=...`; `status=ready mode=interactive
  storage={persistent|memory} notes=...`; `AUXOS_VM_WORKSPACE storage=...
  notes=...`.
- Lock/session: `AUXOS_VM_LOCK status=locked mode={setup|unlock}`;
  `status=error mode=unlock reason=auth_corrupt attempts=0` (startup corrupt/read error);
  `status=focus field={pass|confirm}`; `status=input field={pass|confirm} len={N}` and
  `len=0` on `Esc`; setup errors `status=error mode=setup
  reason={too_short|too_long|mismatch|non_ascii|no_entropy|auth_create_failed|auth_write_failed|session_error}
  attempts=0`; `status=setup reason=created`; `status=unlocked mode=setup attempts=0`;
  unlock errors `status=error mode=unlock
  reason={auth_corrupt|locked_out|session_error|bad_passphrase} attempts={N}` (+
  ` retry_ms={N}` for `locked_out`); `status=unlocked mode=unlock attempts={N}`. While
  locked only lock markers emit; mouse ignored; workspace/ready only after unlock.
- Input/key: `AUXOS_VM_KEY key={u32|redacted} app={App} windows={N} focus={N}
  grant={GRANTED|REVOKED} grant_focus={N} reads_ok={N} reads_denied={N} counter={N}
  draft={0|1} note={name} tab={tasks|grants|effects|audit|snapshots}
  pending_effect={id|0}` (Terminal printable keys redacted; emitted on state-changing
  keys). `AUXOS_VM_MOUSE status=click x={0..639} y={0..371} app={App} windows={N}`;
  `AUXOS_VM_WINDOW status=moved app={App} x=... y=...`.
- Terminal: `AUXOS_VM_TERMINAL status=ok op={1..16 ASCII verb|none} output_len={N}
  output_sha256={64hex} first_len={N} first_sha256={64hex}` (no plaintext command or
  output; `first` is the first output line).
- System/audit/snapshot/apps: `AUXOS_VM_SYSTEM tab={tasks|grants|effects|audit|snapshots}`;
  `AUXOS_VM_AUDIT status={loaded|corrupt} entries={N} discarded={N}` (emitted on
  workspace init after unlock); `AUXOS_VM_SNAPSHOT status={list_failed|saved name=...
  bytes=... chunks=...|save_failed reason=...|deleted name=...|proposed name=...
  bytes=...|restored name=... files=...|restore_failed name=... reason=...|rejected
  name=...|expired name=...}`; `AUXOS_VM_APPS status=open entries={N} builtin={N}
  installed={N}` / `status=closed`; `AUXOS_VM_LAUNCH status=opened name=... kind=view`
  / `status=not_launched name=... kind=service` / `status=not_launched name=...
  kind=unavailable`.
- Effects (Draft and snapshot restore): `AUXOS_VM_EFFECT status=proposed
  id={id} kind={draft_apply bytes=N|snapshot_restore name=... bytes=...}`;
  `status=approved id=... kind=...`; `status=applied id=... kind=...` (`draft_apply
  path=draft.md bytes=N`, `snapshot_restore name=... files=...`);
  `status=denied id=... kind=...`; `status=expired id=... kind=...`;
  `status=approve_failed`/`deny_failed`/`apply_failed` with `reason=...`.

`verify/vm_preview/drill.py` checks marker prefixes/state fragments for ready, storage,
workspace, key, terminal digest markers, effects, system tabs, window moved, mouse click,
snapshot saved/restored, audit loaded, and fails on `AUXOS_PANIC`, `AUXOS_VM_FAIL`,
`AUXOS_VM_PREVIEW_FAIL`, `AUXOS_VM_DESKTOP_FAIL`, or `AUXOS_HANDOFF_REJECTED`.

---

## 5. Security invariants and residual risks

Primary reference: [VM_SECURITY.md](VM_SECURITY.md). Current-code summary:

### 5.1 Enforced controls

- **Boot/handoff:** strict `BOOT.CFG` parse, bounded slot kernel reads, ELF validation,
  handoff/checksum/kernel-span validation, kernel live `.text`+`.rodata` re-hash, stack
  guard check, IDT breakpoint self-test, per-boot A/B fallback with cleanup. (Consistency,
  not authenticity: ESP/slot layout unsigned.)
- **CPU/user memory:** EFER.NXE, CR0.WP, CR4.SMEP/SMAP where advertised; W^X kernel/user
  mappings plus higher-half direct map; kernel clears EFLAGS.AC (`clac`) on every entry;
  `uaccess.rs` validates user ranges/leaves/permissions and uses SMAP-safe `stac`/`clac`.
- **Syscall/capability checks:** unknown syscall → `InvalidArgument`; preview syscalls
  8–16 require the matching capability in the caller's handle table (`DisplayPresent`,
  `InputRead`, `BlockRead`, `BlockWrite`, `Clock`, `Random`, `Net`), only preview task
  gets the seven grants; `SYS_PRESENT` flags/bounds, `SYS_SLEEP_MS` cap, `SYS_SPAWN`
  denied (`can_spawn=false`), `SYS_RANDOM` length + fail-closed `WouldBlock`,
  `SYS_NET_INFO` capability + packed response; `SYS_LOG` ≤240-byte UTF-8 rejects
  control chars/line separators and queues bounded events.
- **Device bounds/fixes:** `fb` validates format/geometry/alignment/stride/size/overflow/
  direct-map bounds and never maps fb to Ring 3; `block`/`net`/`rng` reject bad BARs,
  queue/DMA layouts, disable MSI-X with bounded capability scans, use 16-bit PCI command
  writes, and reset/latch faults with bounded retries; PS/2 init clears IRQ enable bits
  for polled mode and `input`/`mouse` reads are AUX-safe; mouse syscall sentinel
  `0x4D_4F_55` at bits 40..63 avoids negative error collisions.
- **ELF/AuxFS hardening:** streaming `ElfSource` loader rejects non-ELF64/x86-64/
  non-`ET_EXEC`, bad table/bounds, unaligned/overlapping/W+X/non-readable segments, and
  non-executable entry; kernel AuxFS v2 read-only parser validates dual superblocks,
  journal generation match, full metadata/bitmap/extent/CRC consistency; runtime AuxFS
  validates directory/bitmap consistency, duplicate names, extents, and journal recovery.
- **Desktop approval and visibility:** preview task `can_spawn=false`, post-run Zombie
  status 0 + zero reclaim errors + no frame leak; pointer clamped `x<640`, `y<372`,
  clicks at `y>=372` ignored, band drawn last with protected tokens (though inside the
  untrusted process); approval modal Deny default, one-shot apply, TTL, effect/audit
  records; Terminal serial logs digest-only, Terminal keys redacted; passphrase fields
  masked and zeroized; `auth` read/decode errors fail closed.
- **Entropy/login/vault:** hardware-only secret entropy (RDRAND/virtio-rng); timer
  fallback diagnostic + `degraded` marker + `WouldBlock`/`no_entropy` fail-closed; PBKDF2
  default 120,000 clamped 10,000..=250,000 with out-of-range rejection before PBKDF2;
  auth AAD binds magic/version/salt/iterations and AEAD-auth tag; XChaCha20-Poly1305
  name-bound envelopes with fresh random 64-bit nonce seed per write from `SYS_RANDOM`
  (seed failure propagates `entropy_unavailable`); all workspace files including
  `settings.cfg`, `audit.log`, snapshots are encrypted via `VaultFs`; `auth` hidden and
  reserved; `VaultFs`/`AuthRecord`/passphrase buffers zeroized; corrupt envelopes return
  `corrupt_file` with no plaintext and corrupt files are never overwritten/autosaved;
  snapshot restore protects `auth`/`settings.cfg`/`audit.log` and preserves saved
  snapshots/audit via approval; `vm_session` lockout state caps attempts (in-memory).
- **Module safety:** `vm_crypto`/`vm_vault`/`vm_session`/`vm_vault_fs`/`vm_effects`/
  `vm_audit`/`vm_supervisor`/`vm_upgrade`/`vm_app_manifest`/`vm_net_policy`/`vm_fs_proto`/
  `vm_storage_service`/`vm_storage_client`/`vm_display_proto`/`vm_snapshot*`/
  `vm_launcher` are bounded, panic-free on untrusted input in production code, strict on
  encode/decode bounds, constant-time tag compare, zeroize secrets, deny-by-default
  network policy, reject synthetic/band-covering display events and corrupt envelopes.

### 5.2 Residual risks (must not be overstated)

- **Single Ring-3 process holds broad authority:** `SYS_BLK_*` reaches all disk LBAs (not
  just LBA 131072); a compromised desktop can overwrite GPT/ESP/AuxFS, spoof
  `AUXOS_VM_*` markers via `SYS_LOG` prefix forwarding, and paint any frame including
  the approval band. Band/modal/pointer clamping live inside untrusted code; no kernel/
  compositor protected surface exists.
- **Input provenance:** PS/2 keyboard/mouse are emulated and untagged; kernel cannot
  distinguish QEMU/UTM injection from physical input; `vm_display_proto` is an unwired
  codec.
- **Preview-only login/encryption, not hardware-grade:** hardware entropy under QEMU is
  emulated RDRAND / QEMU host-backed virtio-rng, not TPM/measured boot; PBKDF2-HMAC-SHA256
  is not memory-hard, so weak passphrases are vulnerable to offline guessing of `auth`;
  auth metadata is not separately signed (bound in AEAD AAD); lockout lives in memory and
  resets on reboot (not an offline defense); deleting/losing `auth` resets setup and
  orphans existing encrypted files (no recovery/key rotation/passphrase change); unlocked
  key lives in process memory; no manual lock/logout or idle auto-lock while unlocked; no
  per-file ACLs or partition ACLs beyond encryption; listing reveals envelope sizes;
  `auth` itself stores salt/iterations/nonce/wrapped key/tag unencrypted (passphrase-
  protected key wrap only).
- **No verified boot:** unsigned ESP, unsigned slot kernels, unsigned embedded/disk
  `desktop.elf`; SHA-256 handoff/measurements prove consistency only; A/B loader fallback
  is per-boot read-only and `vm_upgrade` is an unwired model; hashes are not signatures.
- **Audit/snapshot limits:** `vm_audit` lines (CRC-32 per line) and snapshot store
  (CRC-32 index/payload) detect corruption, not tampering/rollback; confidentiality and
  name-bound file integrity come from `VaultFs`; `vm_effects::digest_label` is FNV-1a
  (UI label only); effect audit ring is in-memory; audit detail sanitization is bounded
  printable ASCII.
- **Unwired modules/services:** `vm_fs_proto`/`vm_storage_service`/`vm_storage_client`
  are host-tested through `MemoryBackend` + `InProcessTransport` (no kernel mailbox,
  no AuxFS `StorageBackend`, snapshot opcodes rejected by service); `vm_display_proto`,
  `vm_net_policy`, and `vm_upgrade` are library-only; `vm_supervisor` only drives static
  task rows; launcher-installed manifests are visible but no separate process launch;
  no live TCP/IP stack/sockets/policy enforcement (virtio-net only probes and reports
  status/MAC; raw frame helpers not exposed to Ring 3); no agent, local model, or
  collaboration runtime.
- **ISO/raw limits:** ISO has no block device and memory workspace (lost on reset). Raw
  mode has one 32 MiB AuxFS partition, 64 files, 8 MiB files (desktop writes capped at
  16 KiB), no fsck UI/partition ACLs. Free-space/fsck UI is not wired.
- **Physical/hardware claims:** no TPM/measured boot, IOMMU/DMA isolation, physical
  USB/HID, NVMe/display bring-up, power-cut testing, GPU/NPU, or hardware-randomness
  qualification; all evidence is VM-scope only and `planning/state.json` is untouched.

---

## 6. Build, test, and verification commands

All outputs belong under isolated dirs (`target/vm-preview/`,
`target/verify-out/<TASK_ID>/`). Current pins: Rust stable `1.99.1` (commit
`58cf8f9c...`, LLVM 23.1.1), nightly `1.102.0-nightly` (commit `4d56d8a1...`, LLVM
23.1.7), Python 3.15 (min 3.10; use `python3`), Apple clang 21.0.0, ld-27037.1, SDK
27.0 (26A425), QEMU 11.1.4 with EDK2 code/vars SHA-256 digests in `pins.lock.json`;
`verify.py` probes Darwin tools via `xcrun --sdk macosx`. All verification is offline.

### 6.1 Build preview artifacts (offline)

Single wrapper (recommended):

```sh
python3 -B build/build_vm_preview.py --out-dir target/vm-preview
# optional: --rune-source <path> --bytemuck-source <path> --rune-vendor-dir <path>
# optional: --skip-runtime (reuse existing OUT/auxos-vm-desktop.elf) --no-iso
```

The wrapper runs: `build_port.py --bin auxos-vm-desktop`; `cargo +stable build -p
auxos-uefi-loader --target x86_64-unknown-uefi --release --offline --locked`; `cargo
+nightly build -p auxos-boot-kernel --features vm-preview -Z
build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem --target
x86_64-unknown-none --release --offline --locked` with `AUXOS_VM_USER_ELF`; then
`build/vm_image.py` with raw+ISO, A/B slot files, and
`--auxfs-file desktop.elf=<out>/auxos-vm-desktop.elf` when the ELF exists; writes
`report.json` (image report) under `--out-dir`.

Explicit steps:

```sh
OUT=target/vm-preview
mkdir -p "$OUT"

python3 -B runtime/auxos/tools/build_port.py \
  --bin auxos-vm-desktop \
  --output "$OUT/auxos-vm-desktop.elf" \
  --work-dir "$OUT/stage" \
  --target-dir "$OUT/user-target" \
  --report "$OUT/port-build.json"

( cd boot && cargo +stable build -p auxos-uefi-loader \
  --target x86_64-unknown-uefi --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

( cd boot && AUXOS_VM_USER_ELF="$PWD/../$OUT/auxos-vm-desktop.elf" \
  cargo +nightly build -p auxos-boot-kernel --features vm-preview \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --target x86_64-unknown-none --release --offline --locked \
  --target-dir "$PWD/../$OUT/target" )

python3 -B build/vm_image.py \
  --loader "$OUT/target/x86_64-unknown-uefi/release/auxos-uefi-loader.efi" \
  --kernel "$OUT/target/x86_64-unknown-none/release/auxos-boot-kernel" \
  --raw "$OUT/auxos-vm-preview.img" \
  --iso "$OUT/auxos-vm-preview.iso" \
  --report "$OUT/image-report.json" \
  --auxfs-file desktop.elf="$OUT/auxos-vm-desktop.elf"
```

`build_port.py` verifies the pinned Rune revision (`4c14c01b...`) and bytemuck 1.25.2
tree SHA-256, stages into `--work-dir`, builds the custom `x86_64-auxos-user` target
offline, and emits ELF SHA-256/provenance in `port-build.json`. Loader/kernel build in
the nested `boot/` workspace with stable = 1.99.1 and nightly = 1.102.0-nightly.

### 6.2 Module runner and host unit tests

Host-side Rust module runner (generates a temp harness outside the repo per module,
compiles with `rustc --edition 2021 --test -D warnings`, runs `--test-threads=1`, writes
JSON):

```sh
python3 -B verify/vm_preview/run_module_tests.py \
  --report target/verify-out/VM_MODULE_TESTS/report.json
# options: --only vm_crypto,vm_audit  --filter <substr>  --rustc <path>  --keep-harness
```

Observed result: **165 passed, 0 failed, 16 modules** (per-module counts in §2.2).
Default report path is `target/verify-out/VM_MODULE_TESTS/report.json`; rustc resolution:
`--rustc`, then `RUSTC`, then `~/.rustup/toolchains/1.99.1-aarch64-apple-darwin/bin/rustc`,
then `rustc` on `PATH`.

Python unit checks (stdlib only):

```sh
python3 -B build/tests/test_vm_image.py            # observed: 15 tests passed
python3 -B verify/vm_preview/tests/test_drill.py   # observed: 25 tests passed
python3 -B verify/vm_preview/tests/test_new_ui.py  # observed: 18 tests passed
python3 -B -m unittest build.tests.test_verify     # observed: 26 tests passed (pinned PATH wrapper)
```

### 6.3 QEMU/OVMF drills

Local raw QEMU drill (needs QEMU + OVMF code/vars; defaults are Homebrew paths; the drill
attaches `virtio-rng-pci,addr=0x4` so entropy is ready):

```sh
python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.img --mode raw \
  --out-dir target/verify-out/VM_PREVIEW/local-raw \
  --report target/verify-out/VM_PREVIEW/local-raw/report.json
```

Linux/KVM OVMF 4M ISO/raw drills:

```sh
python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.iso --mode iso --kvm \
  --qemu /usr/bin/qemu-system-x86_64 \
  --code-firmware /usr/share/OVMF/OVMF_CODE_4M.fd \
  --vars-template /usr/share/OVMF/OVMF_VARS_4M.fd \
  --out-dir target/verify-out/VM_PREVIEW/boat-iso \
  --report target/verify-out/VM_PREVIEW/boat-iso/report.json

python3 -B verify/vm_preview/drill.py \
  --image target/vm-preview/auxos-vm-preview.img --mode raw --kvm \
  --qemu /usr/bin/qemu-system-x86_64 \
  --code-firmware /usr/share/OVMF/OVMF_CODE_4M.fd \
  --vars-template /usr/share/OVMF/OVMF_VARS_4M.fd \
  --out-dir target/verify-out/VM_PREVIEW/boat-raw \
  --report target/verify-out/VM_PREVIEW/boat-raw/report.json
```

Drill options: `--mode raw|iso`, `--qemu`, `--code-firmware`, `--vars-template`,
`--out-dir`, `--report`, `--timeout`, `--kvm`, `--no-keys` (one screenshot, no key
sequence/persistence check). Success marker: `VM_PREVIEW_DRILL status=pass mode=raw
screenshots=20 keys=5 persistence=1 report_sha256=...` (raw) or `... mode=iso
screenshots=16 keys=5 persistence=0 ...`; failure prints
`VM_PREVIEW_DRILL status=fail error=...` to stderr and exits 1. `keys=5` is the Grant
`key_sequence` length, not total injected keys. Reports/screenshots
(`screen-N-<stage>.ppm/.png`, `serial-boot*.log`) are written under `--out-dir`; raw
runs copy the image to a temporary disk.

Extended drills (raw image unless noted):

```sh
python3 -B verify/vm_preview/entropy_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/entropy --report .../report.json
python3 -B verify/vm_preview/net_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/net --report .../report.json
python3 -B verify/vm_preview/ab_drill.py --image target/vm-preview/auxos-vm-preview.img \
  --out-dir target/verify-out/VM_PREVIEW/extended/ab_raw --report .../report.json
# plus the same ab_drill.py against the ISO
```

`entropy_drill.py` boots with `virtio-rng-pci,addr=0x4` on a CPU without RDRAND
(`with_virtio_rng` expects ready virtio-rng + lock screen) and without RNG/RDRAND
(`without_rng` expects degraded timer-fallback + caps pass + setup `no_entropy`, no
workspace/created marker). `net_drill.py` checks `with_net` present/link=up/nonzero
unicast MAC and `without_net` absent, both reaching boot-ready. `ab_drill.py` rebuilds
case images with `build/vm_image.py` and checks 8 cases (raw and ISO): clean A/B,
fallback missing/invalid slot, malformed `BOOT.CFG`, legacy no-cfg, both slots invalid
(exit 41, both `SLOT_FAIL`, `LOADER_ERROR`). Reports use schemas
`auxos.vm_preview.entropy_drill.v1`, `auxos.vm_preview.net_drill.v1`, and
`auxos.vm_ab_drill.report.v1`.

### 6.4 `build/verify.py` VM preview subcommands

`verify.py vm-preview` (pin-gated; runs `unittest discover -s verify/vm_preview/tests`
(43 tests), `build/tests/test_vm_image.py` (15), the module runner (165/16), the
offline build wrapper, and QEMU drill(s), then validates markers/reports/screenshots/
persistence; `--extended` adds entropy, net, and A/B raw/ISO drills):

```sh
python3 -B build/verify.py vm-preview \
  --out-dir target/verify-out/VM_PREVIEW \
  --modes both          # raw (default) | iso | both
# optional: --extended --pins <pins.lock.json> --skip-build --skip-drill
#           --rune-source <dir> --bytemuck-source <dir> --rune-vendor-dir <dir>
#           --qemu <bin> --code-firmware <fd> --vars-template <fd> --task-id <id>
```

It writes `out-dir/build/` artifacts (`auxos-vm-desktop.elf`, `port-build.json`,
`target/...loader.efi`, `target/...kernel`, `auxos-vm-preview.img`,
`auxos-vm-preview.iso`, `report.json`), `out-dir/logs/`,
`out-dir/module-tests/report.json`, `out-dir/<mode>/drill-report.json` plus
screenshots/serial logs, and extended reports under `out-dir/extended/`; report has
`qualification: vm_preview_only`, `physical_status: blocked`, `full_task_passed: false`,
blocker `physical_hardware`. `--skip-build` reuses artifacts under `out-dir/build`;
`--skip-drill` runs tests/build only. The pin gate (`check_pins`) runs before
tests/build/drill.

`verify.py repro-vm-preview` (two isolated builds in temp dirs under `out-dir`, compares
artifact sha256/size and image-report hashes for `auxos-vm-desktop.elf`, loader EFI,
kernel, raw image, ISO image, and image report; requires byte identity):

```sh
python3 -B build/verify.py repro-vm-preview \
  --out-dir target/verify-out/VM_PREVIEW_REPRO
# optional: --pins --rune-source --bytemuck-source --rune-vendor-dir
```

Report status is `passed` only with `byte_identical: true` and no mismatches. Note:
`verify-vm` is a separate existing task verifier (VM supervisor/SMP/etc.), not the
`vm-preview` command; `verify-base` is the general BASE entry point.

### 6.5 Test counts summary (observed)

| Suite | Tests | Notes |
| --- | --- | --- |
| Module runner (`run_module_tests.py`) | **165 passed / 16 modules** | crypto 8, session 7, effects 15, supervisor 10, upgrade 10, app_manifest 9, net_policy 12, fs_proto 12, display_proto 9, storage_service 12, storage_client 9, audit 10, snapshot 4, snapshot_store 14, vault 14, launcher 10. |
| `verify/vm_preview/tests/` | **43 passed** | `test_drill.py` 25, `test_new_ui.py` 18. |
| `build/tests/test_vm_image.py` | **15 passed** | GPT/FAT32/AuxFS v2/A-B slot/ISO/El Torito/determinism/CLI tests. |
| `build/tests/test_verify.py` | **26 passed** | Requires pinned PATH wrapper and `python3`; covers verifier/pin/vm-preview mock dispatch. |
| Root workspace Rust tests | **301 passed across 44 members** | Host workspace crates (not the VM desktop ELF or boot workspace). |
| Not in module runner | `auxfs.rs` 13, `vm_editor.rs` 4, `vm_vault_fs.rs` 0, desktop/theme/terminal/assistant 0 | `run_module_tests.py` covers the 16 listed modules only (`vm_snapshot` is one of them). |
| Kernel boot self-tests | asserted at boot | Paging/frames/IPC/CAPS/SMP/scheduler/reclaim + caps handle selftest via `AUXOS_VM_*` markers in QEMU drill. |

---

## 7. Known pitfalls and integration gaps

- **Kernel AuxFS parser vs runtime:** both accept names `0x20..=0x7E`; kernel
  `auxfs_ro.rs` does not explicitly reject duplicate filenames and returns the first
  matching entry; runtime `auxfs.rs` rejects duplicates/leaks/out-of-range. Keep
  `desktop.elf` and any app filenames unique and plain printable ASCII.
- **Desktop write cap:** `vm_desktop::write_vault_file` rejects >16 KiB even though
  AuxFS/envelopes support 8 MiB/1 MiB plaintext; notes/files/terminal writes stay
  within 16 KiB. Listing sizes are envelope sizes (plaintext + 49-byte header).
- **Login/encryption is preview-only:** one user, no manual lock/logout UI or idle
  auto-lock in the unlocked loop, lockout resets on reboot, PBKDF2 not memory-hard,
  deleting `auth` resets setup and orphans workspace envelopes (no key recovery/change
  UI), `auth` loss is unrecoverable. Hardware entropy required (RDRAND or virtio-rng);
  timer fallback only emits degraded and fails closed.
- **Approval UI is in-process:** the protected band/modal/Deny default/pointer clamp are
  desktop policy inside the single untrusted Ring-3 process; the kernel enforces only
  frame bounds and capability syscalls. Synthetic input is untagged/emulated.
- **Unwired services/libs:** `vm_storage_service`/`vm_storage_client`/`vm_fs_proto` have
  no kernel mailbox or AuxFS backend; `vm_display_proto`, `vm_net_policy`, and
  `vm_upgrade` are library models; `vm_supervisor` only shows static manifests; launcher
  manifests are not separately launched; no TCP/IP stack/sockets/policy enforcement
  (virtio-net raw driver reports only status/MAC; frame helpers not exposed); no
  agent/model/collaboration runtime.
- **A/B slots:** loader-side per-boot selection/fallback only; no `BOOT.CFG` writes from
  the OS, no mark-good/mark-failed/trial budget/anti-downgrade, no link to `vm_upgrade`
  or signed boot metadata. See [VM_AB_SLOTS.md](VM_AB_SLOTS.md).
- **AArch64:** target scaffold `runtime/auxos/aarch64-auxos-user.json` and
  `docs/AARCH64_TARGET.md` exist, but no AArch64 kernel/loader/image/user ELF has been
  built or booted; see [AARCH64_PORT_NOTES.md](AARCH64_PORT_NOTES.md).
- **VM-only evidence:** no TPM/secure boot/IOMMU/GPU/NPU/physical peripheral
  qualification; `planning/state.json` stays 26/64 with `METAL` ready and physical
  gates blocked.
