# AuxOS Implementation Status

> **Current no-hardware pivot (2026-12-18):** Physical `METAL`/`G0`/`G1` evidence is
> deliberately deferred because no physical x86-64 reference workstation or peripheral rigs
> are attached. Do not claim those gates passed and do not modify the planning ledger for
> this pivot. The VM-first bootable developer preview is documented in
> [VM_PREVIEW.md](VM_PREVIEW.md),
> [VM_MODULES.md](VM_MODULES.md), [VM_SECURITY.md](VM_SECURITY.md),
> [VM_ROADMAP.md](VM_ROADMAP.md), and
> [ADR-0064](adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md):
> `boot/kernel` feature `vm-preview` with framebuffer/PS2 keyboard/mouse, legacy
> virtio-blk/virtio-net, RDRAND/virtio-rng entropy, capability handle table (`cap_table`,
> 7 grants), read-only AuxFS v2 loader parsing `desktop.elf` with embedded fallback and a
> streaming ELF loader (`fb.rs`, `input.rs`, `mouse.rs`, `block.rs`, `net.rs`, `rng.rs`,
> `cap_table.rs`, `auxfs_ro.rs`, `port_user.rs`), UEFI loader A/B slot selection/fallback
> (`BOOT.CFG` + `KERNEL_A/B.ELF`; see [VM_AB_SLOTS.md](VM_AB_SLOTS.md)), and
> `runtime/auxos/src/vm_desktop.rs` with `vm_theme.rs`, `auxfs.rs`, `vm_crypto.rs`,
> `vm_session.rs`, `vm_vault.rs`, `vm_vault_fs.rs`, `vm_effects.rs`, `vm_audit.rs`,
> `vm_snapshot.rs`, `vm_snapshot_store.rs`, `vm_launcher.rs`, `vm_app_manifest.rs`,
> `vm_supervisor.rs`, `vm_terminal.rs`, `vm_editor.rs`, `vm_assistant.rs`. It boots the
> real kernel and an unprivileged Ring-3 Rune windowed desktop shell (menu bar with
> Apps/`Net off`/`AuxFS`/clock chips, desktop icons, overlapping movable windows with
> title-bar drag/close/maximize, centered dock, 28 px protected approval band at
> `y = 372..400`) to the UEFI GOP framebuffer with PS/2 keyboard and mouse in UTM/QEMU:
> eight apps (Home, Notes, Files, Terminal, Draft, Settings, System with 5 tabs, Grant),
> flat light/dark palettes, passphrase login setup/unlock (PBKDF2-HMAC-SHA256 default
> 120,000 clamped 10,000..=250,000, XChaCha20-Poly1305 101-byte `auth` record, hardware
> entropy only via `SYS_RANDOM` with fail-closed `no_entropy`/degraded timer marker),
> encrypted `VaultFs` workspace envelopes (fresh random nonce seed per write from
> `SYS_RANDOM`; every workspace file including settings/audit/snapshots encrypted),
> persistent encrypted `audit.log`, chunked snapshot store wired to Terminal
> `snap save/list/restore/delete` and System Snapshots with approval-gated restore, Draft
> apply via effect approval modal (Deny default, one-shot, 60 s TTL), apps manifest
> overlay (preview-only statuses), and terminal serial logs redacted to digests only.
> Persistence is AuxFS v2 on the raw 97 MiB image (32 MiB partition at LBA 131072, dual
> superblocks, journaled metadata redo, CoW extents, bitmap validation, crash recovery,
> deletion reclaim, 64 files, 8 MiB max file; desktop writes ≤16 KiB); ISO CD boot is
> read-only and falls back to an in-memory workspace. Preview syscalls are
> 1–7 general plus 8–16 capability-gated (`SYS_PRESENT=8` .. `SYS_MOUSE_READ=14`,
> `SYS_RANDOM=15` Capability Random, `SYS_NET_INFO=16` Capability Net); no live TCP/IP
> stack, storage/display service IPC, service supervisor process, separate app-process
> launch, multi-user/key-recovery flow, agent/model/collaboration runtime, or physical
> hardware claim exists. `AArch64` has a target scaffold
> (`runtime/auxos/aarch64-auxos-user.json`, [AARCH64_TARGET.md](AARCH64_TARGET.md)) but no
> built/booted port. V1 is substantially delivered in the preview; V2 is partially
> delivered (login/vault, disk ELF load, capability syscalls, A/B loader fallback; still
> no OS-driven update/supervisor/storage IPC/multi-user); V3 is partial (virtio-net status
> driver + policy library, approvals/audit/snapshots, notes-to-draft approval; no TCP/IP,
> live policy enforcement, agent/model/collab); V4 is partial (offline build wrapper,
> verification suite, AArch64 notes + target scaffold; no built AArch64 port or recorded
> clean-machine double-build proof beyond `verify.py repro-vm-preview`).
> Final host verification status: module runner **165 passed / 16 modules**, Python tests
> **43** (25 drill + 18 UI), image tests **15**, build verifier tests **26/26** (pinned
> PATH wrapper), workspace Rust tests **301 passed across 44 members**; pins refreshed to
> Python 3.15, clang 21.0.0, ld-27037.1, SDK 27.0/26A425, QEMU 11.1.4, edk2_i386_vars SHA
> `4139...`, with `verify.py` probing via `xcrun --sdk macosx`. This is VM-scope evidence
> only; the planning ledger remains untouched at 26/64 with `METAL` ready and physical
> gates blocked.
>
> **Status snapshot:** post-wave-3 working tree (2026-12-18), after integration of the
> `RADIO` software protocol, 64-task verifier subcommands, independent review fixes, and
> the Ink & Lumen desktop theme. Derived from static inspection of the checked-in crates,
> harnesses, ADRs, READMEs, `planning/auxos.graph.json`, `planning/state.json`, and
> `build/verify.py`, plus targeted deterministic checks (`build/verify.py check-graph`,
> theme/desktop preview `--check`, SVG XML parsing, and ledger evidence hash verification).
> This document is status documentation only: it does **not** modify planning files and is
> **not** evidence for a ledger pass. See [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md)
> for the full 64-task matrix.

## 1. Status at a Glance

| Measure | Value |
| --- | --- |
| Total roadmap tasks in `planning/auxos.graph.json` | **64** across Releases 0–5 |
| Tasks with clean-clone verified ledger entries (`planning/state.json` `passed`) | **26 / 64 (40.6%)** |
| Tasks with implemented software components and/or software verification harnesses, but **not** ledger-passed | **38** |
| Tasks with no implementation in this tree | **0** (all 64 tasks have software components, fixtures, or harnesses; physical qualification blockers remain) |
| Tasks currently `ready` in the dependency graph | **1** (`METAL`; all others await prerequisites or gate evidence) |
| Tracks with explicit physical/emulation blockers | `METAL`, `DMA`, `IO`, `GPU`, `NPROBE`, `NPU`, `RENDER`, `PLACE`, `RADIO`, `POWER`, `MEDIA`, `DESK`, `FLEET`, `MOVE`, `POOL`, `FORK`, `MIGRATE`, and gates `G0`–`G5` (plus `RECOVER` physical cases and `BOARD` candidate qualification) |

Release breakdown (from `planning/auxos.graph.json` and `planning/state.json`):

| Release | Tasks | Ledger passed | Not passed |
| --- | ---: | ---: | ---: |
| Release 0 (First light / G0) | 14 | 12 | 2 (`METAL`, `G0`) |
| Release 1 (Living desktop / G1) | 13 | 7 | 6 (`DMA`, `IO`, `NET`, `UPDATE`, `RECOVER`, `G1`) |
| Release 2 (Agents / G2) | 11 | 4 | 7 (`EFFECT`, `AUDIT`, `GPU`, `NPROBE`, `AGENT`, `VIEWS`, `G2`) |
| Release 3 (Intent / G3) | 13 | 1 (`CORPUS`) | 12 (`NPU`, `RENDER`, `PLACE`, `PLAN`, `SHARE`, `COMPAT`, `RADIO`, `POWER`, `MEDIA`, `ACCESS`, `DESK`, `G3`) |
| Release 4 (Self-host / G4) | 8 | 2 (`HOST`, `PROOF`) | 6 (`COMPILER`, `REGISTRY`, `PATCH`, `FLEET`, `LIFE`, `G4`) |
| Release 5 (Continuity / G5) | 5 | 0 | 5 (`MOVE`, `POOL`, `FORK`, `MIGRATE`, `G5`) |
| **Total** | **64** | **26** | **38** |

`python3 -B planning/ready.py --state planning/state.json` reports `reviewed: 26`,
`ready: ["METAL"]`. All 38 unpassed tasks except `METAL` wait on an unpassed prerequisite
or gate in the graph; software implementations that already exist for later tasks are
therefore **implemented-but-not-ledger-passed**, not graph-ready passes.

### 1.1 Three distinct states (do not conflate)

1. **Clean-clone ledger-passed (26 tasks).** Each task has an independently reviewed
   entry under `planning/state.json` `passed` with an evidence artifact under
   `planning/evidence/<TASK_ID>/report.json` (all 26 artifacts exist and their SHA-256
   digests match the ledger as checked for this document). Ledger-passed tasks:
   `BASE`, `BLOCK`, `BOARD`, `BOOT`, `BUDGET`, `CAPS`, `COMP`, `CORPUS`, `DIRECT`, `HOST`,
   `IPC`, `KEYS`, `LOCAL`, `MEM`, `PORT`, `PROOF`, `RUNE`, `SERV`, `SHELL`, `SMP`, `SPEC`,
   `STORE`, `SURFACE`, `TASK`, `VM`, `WASM`.
2. **Implemented software component / verification harness, not ledger-passed (38 tasks).**
   These have code and/or deterministic harnesses with explicit simulated/model/fixture
   labels where applicable, but lack an independent clean-revision ledger entry and/or are
   graph-blocked behind `METAL`/gates or physical prerequisites. Software markers such as
   `DMA_DRILL status=pass_simulated`, `IO_DRILL status=pass_simulated`,
   `GPU_DRILL status=pass_simulated`, `RADIO_DRILL status=pass_simulated`,
   `MOVE_DRILL status=pass_simulated`, `POOL_DRILL status=pass_simulated`,
   `FORK_DRILL status=pass_simulated`, or `MIGRATE_DRILL status=pass_model` are **not**
   physical acceptance and **not** ledger passes. Gate markers `G0_DRILL`–`G5_DRILL` report
   `incomplete`, `blocked`, `partial`, or `g2_passed=0` where prerequisites are missing.
3. **No unimplemented task remains (0 tasks).** `RADIO` now has a deterministic simulated
   Wi-Fi/Bluetooth software protocol in `drivers/radio` (`RADIO_DRILL status=pass_simulated
   qualification=simulated_fixture ... physical_radios=blocked`), covering consent tickets,
   principal-scoped sealed fixture credentials, bounded rejoin/session resume,
   unpair/forget, radio-off cleanup, and account separation. It is not a native radio driver
   and has no hardware evidence; `DESK` continues to block its Wi-Fi row on physical
   qualification.

### 1.2 What ledger passes do and do not claim

- A ledger pass is a clean-revision verification of the task's stated software contract
  and evidence at the recorded revision (each entry's revision and hash are pinned in
  `planning/state.json`). Several entries predate the latest integrations (for example
  `BASE`, `BOOT`, `SPEC`, `TASK`, `RUNE` were recorded at `6cd168a`; `BLOCK` at `3bab934`;
  and later wave tasks at their own revisions). The current post-wave-3 working tree
  includes newer commits (wave-2/wave-3 service/driver/UI/runtime crates, RADIO software
  protocol, 64 task verifier subcommands, visual theme/desktop showcase, research
  workspaces, and gates) not yet represented by new ledger entries.
- Ledger passes for platform-facing tasks do **not** establish physical hardware
  qualification:
  - `BOARD` selects and validates candidate workstation matrices; all physical workstation
    devices remain `candidate` with documentation gaps, pending `METAL`/physical evidence.
  - `BOOT`, `VM`, `IPC`, `CAPS`, `SMP`, `PORT`, and `SURFACE` were verified with
    deterministic QEMU/UEFI emulation (`qemu-q35-reference`), not a physical board.
  - `PROOF` rechecks the pinned SMT artifacts and leaves
    `concurrent_transfer_weak_memory_refinement` explicitly **open**.
  - `HOST` verifies the host-side runtime surface with real host processes/threads/pipes;
    `toolchain/host/PLATFORM_GAPS.md` records native AuxOS `std`/driver gaps.
  - `KEYS` and `LOCAL` deliberately use labeled test-only key/fixture material.
- **No task with blocked physical evidence is claimed passed.** In particular `METAL`,
  `DMA`, `IO`, `GPU`, `NPROBE`, `NPU`, `RENDER`, `PLACE`, `POWER`, `MEDIA`, `DESK`,
  `FLEET`, `MOVE`, `POOL`, `FORK`, `MIGRATE`, `RADIO`, and gates that depend on them
  remain unpassed and physically blocked as described in the matrix.

## 2. Architecture Overview

AuxOS is a Rust capability microkernel operating system with isolated services, a Rune
desktop surface, protected human approval, and bounded agent execution. The trust
boundaries from `AGENTS.md`/ADR-0002 are preserved across the tree:

- **Memory isolation TCB:** UEFI loader, freestanding kernel, hardware CPU/MMU, and
  DMA/IOMMU configuration. Kernel code owns address spaces, frames, threads, scheduling,
  endpoints, notifications, interrupt routing, capability tables, and device mappings.
  No model logic, file format, or desktop policy belongs in the kernel.
- **Approval integrity TCB:** input path, protected prompt renderer, policy evaluator,
  and effect executor. Human control surfaces are owned by system/compositor policy and
  never depend on agent-generated markup or synthetic input. Every component with a
  hardware-facing requirement labels simulations and emulation honestly.

### 2.1 Layer map and how components compose

```text
Build & evidence spine
  BASE (pins, offline workspace, verify.py) -> TASK/SPEC/PROOF models -> G0..G5 gates
        |                         planning/state.json + planning/evidence/* (ledger)
        v
Boot, kernel, and native UI foundation
  BOOT (UEFI loader + handoff + freestanding kernel)
    -> VM (frames, W^X paging, timer preemption, user processes)
    -> IPC (bounded endpoints/notifications/interrupts) -> CAPS (generation/revocation)
    -> SMP (ACPI MADT AP bring-up, multicore scheduling, TLB shootdown)
    -> PORT (native no_std userspace runtime, Rune CpuPainter)
    -> RUNE (pinned host Rune fixture) + SURFACE (display/input/fences, grant inspector)
        v
Services, identity, storage, and recovery
  SERV (attenuated bootstrap/restart supervision)
    -> KEYS (entropy, sessions, crypto primitives, key storage, owner recovery)
    -> BLOCK (read-only boot volume, CoW scratch, A/B root publication)
    -> STORE (encrypted domain-local chunks, branches, export/restore)
    -> MEM (scoped durable facts, provenance, deletions, backup filtering)
    -> UPDATE (signed metadata, A/B activation, checkpoints, offline recovery)
    -> RECOVER (seeded persistence/merge/update interruption drill)
        v
Agent, effect, knowledge, and collaboration plane
  DIRECT (notes-to-draft local transaction) + PLAN (typed providers, plans, approvals)
  WASM (WIT bindings + isolated component host) + LOCAL (signed CPU fixture model)
  BUDGET (task-tree accounting/reservations/donations/reclaim)
  EFFECT (provenance, policy, durable dispatch, reconciliation, compensation)
    -> AUDIT (tamper-evident hash-chained evidence, redaction, exports)
    -> AGENT (agent groups, leases, handoffs, checkpoints, restart reauthorization)
    -> VIEWS (generated Rune views: validation, declared actions, fallback)
    -> SHARE (CRDT convergence, personal views, three-way merge, commit ownership)
    -> NET (scoped sockets/DNS/fixture authenticated transport, clock checks)
    -> REGISTRY (signed component SDK/registry/marketplace/conformance)
    -> PATCH (isolated patch branches, tests, authority diff, signing, rollback)
        v
Desktop, accessibility, and user-facing policy
  COMP (protected prompts/recovery above untrusted surfaces, focus, quotas, clipboard)
  SHELL (workspaces, launcher, windows, editor, terminal, IME, bidi, accessibility)
  ACCESS (semantic tree, screen-reader speech, magnification, contrast, input methods)
  RENDER (presentation fences, device-loss fallback, CPU recovery)
  COMPAT (isolated browser/legacy guest bridges with revocation)
  MEDIA (bounded audio mixer, capture grants, trusted capture indicator)
  ui/theme ("Ink & Lumen" design tokens) + ui/desktop (deterministic showcase preview)
        v
Devices, platform qualification, and research/gates
  BOARD (candidate workstation matrices) -> METAL (bring-up evidence verifier, blocked)
    -> DMA (simulated PCI/IOMMU model) -> IO (simulated native driver supervisor)
    -> GPU (simulated queue/reset/accounting) -> NPROBE/NPU (simulated probe/matrix)
    -> POWER (simulated suspend/wake) | RADIO (simulated Wi-Fi/Bluetooth protocol)
    -> FLEET (portable x86_64/AArch64 qualification contract) | DESK (daily-driver matrix)
  COMPILER (host trust chain + successor seed, self-host blocked)
  CORPUS (frozen benchmark) | LIFE (workflow fault injection)
  MOVE / POOL / FORK / MIGRATE (Release 5 research software models)
  G0..G5 integration gates; all physical/dependent gates remain incomplete/blocked
```

### 2.2 Composition details by concern

- **Effect -> audit -> approval chain.** `DIRECT` and `PLAN` produce deterministic plans
  binding source digests and approvals; `EFFECT` models policy evaluation, canonical
  approval, durable encrypted dispatch through `STORE`/`block`, reconciliation without
  blind resend, compensation, and executor-confined credentials. `AUDIT` records scoped
  tamper-evident decision logs with hash anchoring, redaction, retention, and signed
  exports. `services/agents` reconciles its lifecycle with `services/accounting` and
  supplies lease/epoch/generation revocation, typed handoffs, restart reauthorization,
  and cascading stop controls. All of these are host-tested deterministic models/fixtures
  (test keys only), and none are ledger-passed beyond the passed foundation tasks.
- **Storage, identity, and updates.** `BLOCK` provides copy-on-write roots with two flush
  boundaries; `STORE` adds HKDF-derived per-domain keys and ChaCha20+HMAC authenticated
  chunks over `BLOCK`; `MEM` builds scoped facts, deletion records, and restore filtering
  on `STORE`; `UPDATE` stages signed A/B slots and schema checkpoints; `RECOVER` exercises
  real block/storage/memory Rust services under seeded torn-write simulation plus a
  software activation model. `KEYS` supplies the reviewed primitive suite and test-key
  VM fixtures. `NET` uses scoped grants and deterministic DNS/AEAD fixtures, while
  `SHARE` and `REGISTRY` reuse identity/principal primitives. Nested `services/*` crates
  are workspace members; physical NVMe/boot-firmware aspects remain blocked.
- **Platform, devices, and drivers.** `BOARD` publishes machine-readable candidate boards
  (Lenovo ThinkStation P3 Tiny Gen 2 primary, Framework Desktop Strix Halo alternate,
  and non-qualifying QEMU Q35 reference) with strict honesty validation. `METAL`
  (`platform/bringup`) is an evidence bundle verifier over synthetic fixtures, explicitly
  reporting `physical_evidence=missing physical_qualification=blocked`. `DMA`
  (`kernel/devices`) simulates PCI discovery, IOMMU domains, interrupt isolation, and
  reset quarantine; `IO` (`drivers/native`) simulates NVMe, USB, wired NIC, display, and
  power-off supervision; `GPU` and `NPROBE`/`NPU` provide bounded simulated protocols and
  capability matrices; `POWER` provides a simulated transactional suspend/wake state
  machine; `RADIO` provides a simulated Wi-Fi/Bluetooth protocol fixture with per-user
  discovery consent, sealed fixture credentials, bounded rejoin/session resume,
  unpair/forget, radio-off cleanup, and account separation while physical radios remain
  blocked. `FLEET` defines portable x86_64/AArch64 qualification
  schemas and reports `second_physical=blocked aarch64_serial=blocked`; `DESK` runs eight
  software probes and marks all seven physical device rows and eight workflows blocked,
  rejecting any daily-driver claim.
- **Desktop and accessibility stack.** `COMP` fixes protected system/recovery layers above
  untrusted surfaces with hardware-only secure attention/approval and bounded quotas;
  `SHELL` models workspaces, commands, windows, editor/terminal/notifications, IME,
  bidi, scale, reduced motion, and STORE persistence; `ACCESS` supplies semantic trees,
  focus history, speech projection, magnification, contrast palettes, IME and alternative
  controls; `VIEWS` validates bounded generated views and denies protected approval;
  `RENDER` models presentation fences, device loss, CPU fallback and tolerance comparison;
  `COMPAT` isolates browser/legacy bridges with fail-closed revocation; `MEDIA` mixes
  bounded audio and models scoped capture/trusted indicators. `ui/theme` and `ui/desktop`
  are newer root-workspace crates providing the visual design system and deterministic
  desktop SVG showcase (Section 3). The visual layer is documentation/headless test
  evidence, not a display server or physical qualification.
- **Verification and gates.** `build/verify.py` is the single pinned entry point, running
  a pre-compile pin gate before invoking Cargo/Python. It exposes a task verifier
  subcommand for every one of the 64 task IDs (`TASK_EXECUTORS`/`VERIFY_SUBCOMMAND_TO_TASK`),
  plus `verify-r0` (runs all 64 task verifiers in dependency order), `verify-visual`
  (deterministic theme + desktop preview checks), `check-pins`, `repro-build`, `test`, and
  `check-graph`. `G0`–`G5` enforce honest status matrices; none is passed here and their
  markers explicitly record blockers/missing reports. `CORPUS` is the frozen 100-task
  benchmark (ledger-passed); `LIFE` is a software workflow fault-seeding drill.
- **Research prototypes (Release 5).** `MOVE` (`research/continuity`) implements typed
  workspace handoff, fresh grants, conflict reconciliation, and pending-effect fencing
  in simulated dual-architecture mode; `POOL` (`research/compute`) implements delegation
  leases, scoped input/release, authenticated fixture protocol, and modeled energy
  accounting; `FORK` (`research/prediction`) implements immutable snapshot forking and a
  held-out prediction drill on synthetic benchmarks; `MIGRATE` (`research/upgrades`)
  provides a software migration model with crash traces and SMT proof recheck. All are
  explicitly software-only/simulated with physical acceptance blocked.
- **Toolchain and host.** `HOST` (`toolchain/host`) implements the host-side runtime
  surface (real host processes/pipes/threads, rooted file sandbox, anonymous page regions,
  build isolation, clean-checkout multi-process fixture) with `PLATFORM_GAPS.md` honestly
  recording missing native AuxOS `std`/kernel capabilities. `COMPILER`
  (`toolchain/bootstrap`) verifies the pinned host trust chain, rebuilds the unsigned
  fixture cleanly, and runs a successor compiler seed, while reporting self-host and
  AuxOS-rebuild blockers.

### 2.3 Workspace topology and integration notes

- Root `Cargo.toml` is the zero-external-crate workspace for host-buildable crates:
  fixture, boot handoff, drivers (`gpu`, `native`, `npu`, `radio`), kernel (`caps`, `devices`,
  `ipc`, `memory`, `smp`), `platform/power`, runtime (`components`, `guests`, `models`),
  `sdk/registry`, all 17 `services/*` crates, `spec/*`, `toolchain/host`, and UI crates
  (`accessibility`, `compositor`, `desktop`, `generated`, `graphics`, `platform`, `shell`,
  `theme`). It enforces strict workspace lints (`unsafe_op_in_unsafe_fn`,
  `undocumented_unsafe_blocks`, `unwrap_used`, `expect_used`, `panic`, `todo`,
  `unimplemented`, `dbg_macro`, Clippy all deny at workspace level). `Cargo.toml`
  excludes `boot`, `boot/kernel`, `boot/uefi-loader`, `platform/bringup`,
  `platform/qualification` is Python, `research/{compute,continuity,upgrades}` own nested
  Rust workspaces, `research/prediction` is Python, and `ui/host` is a standalone pinned
  Rune host workspace.
- **Documentation consistency:** task READMEs and ADRs document local contracts and
  explicit simulation/physical blockers. Historical stale absence wording in G0/G1/G5,
  RECOVER, and the METAL pre-review evidence label has been corrected, and
  `planning/auxos.graph.json`, `build/verify.py`, and the checked-in files remain
  authoritative for this status snapshot. [HONESTY_AUDIT.md](HONESTY_AUDIT.md) preserves the
  independent claims audit snapshot at revision `0872e80` plus the remediation items.

## 3. "Beautiful OS" Visual Design

AuxOS's visual identity is **Ink & Lumen**: deep ink/slate surfaces with luminous indigo
and teal accents and warm amber reserved for protection/attention decisions. The design is
implemented as deterministic, dependency-free Rust plus checked-in SVG previews, all
generated offline from the same token source.

### 3.1 Ink & Lumen theme (`ui/theme`, crate `auxos-theme`)

- Zero external crates, `#![forbid(unsafe_code)]`, `no_std` outside tests, no floats; WCAG
  contrast and sRGB blends use deterministic integer/Q30 math.
- **49 palette tokens** across **3 appearances**: Dark, Light, and High Contrast. Examples:
  dark `canvas #070B14`, `surface #0E1524`, `surface_raised #141E31`, `accent #8AA8FF`,
  `teal #5EEAD4`, `highlight #FFC56E`, `focus_ring #7DE8DC`, protected pair
  `#2C2211/#FFE7B5/#FFC56E`; light `canvas #EDF1F8`, `accent #2947D8`; high contrast pure
  black/white with `accent #FFE600`, `focus_ring #00FFFF`, protected `#FFFF00` and zero
  shadows.
- **10 typography roles** (`Display 32/40` through `Overline 11/14`, plus `Code`), an
  11-step 4 px spacing scale, 7 radii plus pill sentinel, border widths, 14 metrics, 5
  elevation levels, and 10 motion roles with fixed-point springs (`Snappy 434 ms`,
  `Calm 734 ms`, `Gentle 1134 ms`).
- **20 component roles** (Desktop, Window, titlebar, sidebar/item, command palette and
  rows, editor, terminal, buttons, input, badges, protected prompt) and **6 interaction
  states**; interactive roles honor hover/press/focus/disabled, non-interactive roles
  normalize state to rest.
- **Accessibility built into tokens:** 213 palette contrast checks (plus 300
  component-on-host checks), WCAG thresholds (AA normal/large, AAA), high-contrast ≥15:1
  body text / ≥7:1 semantic UI and fills / 3 px focus ring, 50–300% scale with
  half-away-from-zero rounding, logical RTL mirroring, and **reduced motion collapsing
  every duration/spring to 0 ms linear**.
- **Deterministic preview:** `ui/theme/fixtures/style_guide.svg` (1800×2140, 65,490
  bytes), generated solely from `ui/theme/fixtures/tokens.json` by
  `ui/theme/tools/render_preview.py` (Python stdlib only, no timestamps/fonts/network).
  Rust constants and the manifest are asserted equal by `tests/token_manifest.rs`;
  `tests/theme_contract.rs` audits style resolution and prints:
  `THEME_DRILL status=pass appearance=dark,light,high_contrast palettes=3 tokens=49 ... contrast_checks=213 ... preview=1`.
- **View / regenerate / verify:**
  ```sh
  # View directly (browser or image viewer):
  open ui/theme/fixtures/style_guide.svg

  # Regenerate or verify byte-for-byte:
  python3 -B ui/theme/tools/render_preview.py
  python3 -B ui/theme/tools/render_preview.py --check

  # Crate tests/clippy/fmt (root workspace member):
  cargo +stable test -p auxos-theme --offline --locked -- --nocapture
  cargo +stable clippy -p auxos-theme --all-targets --offline --locked -- -D warnings
  ```
- **Current limitation:** `ui/theme` is a root workspace crate wired into `ui/desktop`; it is
  not yet wired into `ui/compositor`, `ui/shell`, or `ui/accessibility` (migration steps are
  documented in its removal/migration plan).

![AuxOS Ink & Lumen style guide preview](../ui/theme/fixtures/style_guide.svg)

### 3.2 Deterministic desktop showcase (`ui/desktop`, crate `auxos-desktop-showcase`)

- Composes the real semantic crates (`auxos-shell`, `auxos-compositor`,
  `auxos-generated-ui`, `auxos-accessibility`, `auxos-graphics`,
  `auxos-surface-platform`) into one 1440×900 scene (exact 2.25× projection of the
  canonical 640×400 logical surface), resolving colors, typography, spacing, radii,
  elevation shadows, and motion from the shared `auxos-theme` Ink & Lumen tokens through
  `src/theme.rs` (`dark`, `light`, and `high-contrast` appearances).
- **Scene:** top bar with workspace switcher (`Studio · 1/2`), command palette trigger,
  mesh/battery/clock/notification pills; **Files & Editor**, **Terminal**, **Notes &
  Assistant** (live compiled generated Rune view), **System Monitor**, **Control
  Center**; and the full-width **system-owned protected approval band**
  (`[0,320,640,80]` logical mapped to `[0,720,1440,180]` preview) in amber with
  hardware-only approval copy and Cancel / "Approve with hardware key" controls.
- **Interaction model:** modal-aware Tab/arrow/Home/End focus traversal, Enter activation,
  Escape cancel/close, command palette filtering/navigation, editor/terminal/generated
  note editing, window close/reopen, workspace cycle, scale 100/125/150%,
  reduced-motion toggle, LTR/RTL mirroring, contrast Normal/Increased/High, and
  provenance-gated secure attention: synthetic `Enter`/`Escape` on the protected prompt
  is denied and counted; only hardware-trusted provenance can approve/cancel.
- **Accessibility and trust:** every scene change rebuilds a validated semantic tree and
  synchronized `AccessibilitySession` with live announcements, modal focus trap,
  protected-confirmation subtree, logical/physical rect mapping under RTL/scale, WCAG
  contrast palettes, and protected-layout validation through `auxos-graphics`.
- **Deterministic previews:** `ui/desktop/fixtures/auxos_desktop.svg` (1440×900 dark,
  45,122 bytes) plus light (`auxos_desktop_light.svg`) and high-contrast
  (`auxos_desktop_high_contrast.svg`) variants, generated by `render_svg` / `showcase_svg`
  and verified by the `auxos-desktop-render` binary (`--check` covers all three). Contract
  suite prints:
  `DESKTOP_SHOWCASE_DRILL status=pass scene=1 focus_order=1 protected_prompt=1 accessibility=1 rtl_scale_motion=1 keyboard=1 deterministic_render=1`.
- **View / regenerate / verify:**
  ```sh
  # View directly (browser or image viewer):
  open ui/desktop/fixtures/auxos_desktop.svg

  # Regenerate, byte-check, or print SVG (root workspace member):
  cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --write
  cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --check
  cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --stdout
  cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --appearance light --check

  # Contract tests:
  cargo +stable test -p auxos-desktop-showcase --offline --locked -- --nocapture
  ```
- **Current limitation:** this is a deterministic headless showcase and static
  font-stack-dependent SVG preview (no bundled fonts, no PNG rasterizer, no display
  server/GPU/input stack). It is not physical display qualification; GPU/render/physical
  desktop blockers remain in `GPU`/`RENDER`/`DESK`.

![AuxOS desktop showcase preview](../ui/desktop/fixtures/auxos_desktop.svg)

## 4. Known Limitations and Documentation Assumptions

- **Ledger vs current HEAD:** the ledger's 26 entries were verified at their recorded
  revisions; the post-wave-3 working tree contains subsequent integrations (wave-2/wave-3
  crates, RADIO software protocol, 64 task verifier subcommands, review fixes, and the
  theme/desktop showcase). No new independent clean-clone ledger entries were added for
  this status snapshot. Existing entries were not re-run or re-signed here; only evidence
  file presence/hash consistency and graph readiness were checked.
- **Simulation honesty:** `GPU`, `NPROBE`/`NPU`, `DMA`, `IO`, `RADIO`, `POWER`, `MEDIA`,
  `RENDER`, `PLACE`, `MOVE`, `POOL`, `FORK`, `MIGRATE`, `RECOVER` (physical cases),
  `CORPUS`/`LIFE` workflow simulations, and gate harnesses carry explicit simulated/blocked
  labels.
  Passing software/unit markers never establishes physical qualification, real energy,
  real inference, real boot firmware, or production signing.
- **Test-only material:** HMAC test keys and deterministic fixture keys appear in
  `services/identity`, `services/update`, `services/evolution`, `sdk/registry`,
  `runtime/models`, and recovery/activation models. They are labeled test-only and must
  not enter production builds or be treated as production custody.
- **Verification subcommands:** `build/verify.py` exposes subcommands for all 64 task IDs
  plus `verify-r0` (runs all 64 task verifiers), `verify-visual` (theme/desktop previews),
  `check-pins`, `repro-build`, `test`, and `check-graph`. Exact commands/markers per task
  are in [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md).
- **Preview and docs are not verification evidence:** this file and the visual previews
  are documentation artifacts. Ledger updates remain reserved for independent
  clean-revision verification under the repository's evidence rules.

## 5. Recommended Next Physical-Hardware Evidence Steps

The graph's blocking bottleneck is `METAL` (the only ready task), followed by `G0` and
the physical device chain. Recommended order:

1. **METAL physical bring-up on the selected board (`BOARD` -> `METAL` -> `G0`).**
   - Confirm the primary board identity/configuration per `platform/boards/README.md`
     and `SELECTION.md` (Lenovo ThinkStation P3 Tiny Gen 2, no discrete GPU, rear
     RS-232 FRU installed/AMT SOL available, VT-d/IOMMU enabled, Intel VMD disabled,
     pure UEFI/no CSM), or use the Framework Desktop alternate if the primary fails the
     documented migration triggers.
   - Capture immutable physical evidence: native serial boot log at `115200 8N1`
     containing `AUXOS_BOOT_RECORD`, `AUXOS_MACHINE`, `AUXOS_KERNEL_LAYOUT`,
     `AUXOS_HANDOFF`, `AUXOS_MEASUREMENT`, `AUXOS_MEMORY_SUMMARY`, memory regions, IDT
     selftest and `AUXOS_BOOT_READY status=ok`; board revision, CPUID, firmware
     version/build SHA-256; raw ACPI `SPCR`, `DMAR`/`IVRS`, `MCFG`, `FADT`; PCIe
     topology and IOMMU groups. Hash artifacts into the dedicated evidence directory.
   - Validate the captured bundle with the `platform/bringup` verifier (still requires
     independent review; fixture values must never be copied into board matrices),
     update only measured fields in `platform/boards`, and run the validation tests.
   - Run `verify/g0/run_g0.py --release0-scope full --cold-boots 100
     --physical-serial-evidence <path>` only after the full software/image checks pass;
     record raw logs and independent review. Gate G0 requires 100 consecutive cold QEMU
     boots, SURFACE grant demonstration, 10,000 matching CAPS/IPC histories, and
     physical serial evidence.
2. **DMA and IO physical qualification (`DMA`, `IO`, `NET`, `UPDATE`, `RECOVER`).**
   - Implement and test real PCI ECAM/legacy discovery, ACPI `DMAR`/`IVRS` parsing,
     VT-d/AMD-Vi root/context/second-level tables, IOTLB invalidation, MSI-X interrupt
     remapping, PCIe ACS/group capture, and hardware FLR/reset confirmation to replace
     the simulated `kernel/devices` fixture.
   - Bring up supervised native NVMe, xHCI/USB input, wired NIC, display scanout, and
     ACPI power-off in `drivers/native`, exercising real hotplug, timeouts, bounded
     failures, driver restarts, and resource reclamation on a named board.
   - Capture physical network exchange/DNS/certificate/clock evidence for `NET`;
     implement real firmware/TPM/asymmetric signing, A/B partition activation, and
     hardware-backed key storage for `UPDATE`; then execute physical power-interruption
     cases for `RECOVER` (the 8 blocked cases `PHYS-PWR-01..06`, `PHYS-COR-01` plus
     white-box media fault cases) with a relay-switched power-cut rig.
3. **GPU and NPU physical qualification (`GPU`, `NPROBE`, `NPU`, `RENDER`, `PLACE`).**
   - Attach a named qualified GPU (primary Intel Xe-LPG or alternate Radeon 8060S) and
     NPU (Intel AI Boost or XDNA 2), capture measured PCI IDs/subsystem/silicon
     revision/firmware hashes and probe diagnostics, and update candidate matrices only
     from hardware measurements.
   - Implement real driver backends behind the existing protocol cores (BAR/MMIO, DMA
     domains, interrupts, command submission, reset/quarantine confirmation, VRAM clear
     verification). Run real compute/inference workloads, reconcile against independent
     reference measurements, publish error bounds/thermal/clock conditions, and verify
     reset/quarantine recovery. Simulators are insufficient for GPU/NPU qualification.
   - Measure real interaction latency, energy (both ends/transfers/standby for `POOL`),
     and render acceleration/recovery for `PLACE`/`RENDER`.
4. **Radio and power/media daily-driver hardware (`RADIO`, `POWER`, `MEDIA`, `ACCESS`, `DESK`).**
   - Implement native Wi-Fi/Bluetooth controllers behind the simulated `drivers/radio`
     protocol for pairing, protected per-user credentials, link-loss rejoin/resume,
     unpairing, radio-off, and account separation on real hardware.
   - Exercise 100 physical suspend/wake cycles under mixed load with real EC/ACPI
     battery/thermal sensors, locked-session unlock gating, no revived grants, restored
     device mappings/mounts/input, and preserved edits.
   - Run physical audio/camera/screen capture under inference load with real devices,
     muted-input/capture-denial/revocation, visible trusted recording indicator, and
     measured audio underruns; verify screen-reader/audio/input and variable
     scale/RTL/reduced motion for `ACCESS`.
   - Populate `verify/desktop/drill.py` physical evidence with real
     `evidence_kind=physical`, `real_device=true`, `device_id`, and `evidence_ref` rows
     for the 7 devices and 8 workflows; claim daily-driver support only when all rows
     pass (`DESK` honesty rule rejections currently apply).
5. **FLEET second configuration and AArch64 serial boot (`FLEET`).**
   - Add a physical AArch64 board candidate to `platform/boards`, bind it in
     `platform/qualification/matrix.json`, implement AArch64 UEFI/device-tree-PSCI boot
     and MMIO UART serial capture, and publish the five required evidence artifacts
     (`board_probe`, `firmware_probe`, `memory_map`, `serial_boot_log`, `boot_trace`)
     with at least two cold boots and zero dropped panic frames. Emulated QEMU paths are
     permanently non-qualifying.
6. **Self-host compiler/host and independent clean machine (`COMPILER`, `HOST`, `G4`).**
   - Close `toolchain/host/PLATFORM_GAPS.md` with native AuxOS process/pipe/thread/file/
     VM/build-isolation contracts and a native Rust `std`/sysroot; extend the successor
     seed to a self-hosted compiler backend that rebuilds AuxOS without a guest/host
     service, compare byte-identical unsigned payloads across two independent clean
     machines, boot the result, interrupt activation, and restore acknowledged data.
7. **Release 5 research evaluations (`MOVE`, `POOL`, `FORK`, `MIGRATE`, `G5`).**
   - Run MOVE handoff between physical x86_64 and AArch64 devices with real transport,
     disconnect-mid-handoff, fresh attenuated grants, conflict reconciliation and no
     duplicate external effects; run POOL on at least two physical worker machines with
     real scoped data release, measured both-ends/transfer/standby energy, and quality
     floor; run FORK against withheld physical hardware/held-out real comparisons; close
     the two reported MIGRATE implementation gaps (`inplace_storage_schema_v2_unimplemented`,
     `migration_coordinator_and_idempotent_resume_missing`) and verify interrupted
     migrations on real storage. Publish structured component/report evidence and let G5
     collect it plus CORPUS/LIFE/RECOVER regressions; remove the frozen environment
     blockers only with genuine evidence.

All hardware evidence should be captured with raw logs, hashes, exact board/firmware
versions, commands, source revision, environment, and independent review before any
`planning/state.json` pass is recorded. Do not use emulation, simulation, test keys, or
self-reviewed fixtures to clear a physical acceptance criterion.
