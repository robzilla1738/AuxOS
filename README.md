# AuxOS

AuxOS is a standalone operating system built around a Rust capability microkernel, isolated system services, a Rune desktop surface, and bounded agent delegation.

> Build a computer where a person can delegate a task, explore alternatives, inspect evidence, and keep control of the outcome.

## Repository Layout

| Path | Workspace / Role |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Unified root Rust workspace (`boot/handoff`, `build/fixture`, `drivers/gpu`, `drivers/native`, `drivers/npu`, `drivers/radio`, `kernel/caps`, `kernel/devices`, `kernel/ipc`, `kernel/memory`, `kernel/smp`, `platform/power`, `runtime/components`, `runtime/guests`, `runtime/models`, `sdk/registry`, `services/accounting`, `services/actions`, `services/agents`, `services/block`, `services/collaboration`, `services/effects`, `services/evidence`, `services/evolution`, `services/identity`, `services/intent`, `services/media`, `services/memory`, `services/network`, `services/placement`, `services/storage`, `services/supervisor`, `services/update`, `spec/authority`, `spec/tasks`, `toolchain/host`, `ui/accessibility`, `ui/compositor`, `ui/desktop`, `ui/generated`, `ui/graphics`, `ui/platform`, `ui/shell`, `ui/theme`) with zero external crates (`external_crates_allowed = 0`) and strict workspace lints. Nested standalone workspaces (`boot/`, `platform/bringup/`, `research/compute/`, `research/continuity/`, `research/upgrades/`) and `ui/host` are excluded from the root workspace. |
| `rust-toolchain.toml`, `.cargo/config.toml` | Offline toolchain channel selection and deterministic Cargo defaults. |
| `planning/` | Verbatim design handoff (`AuxOS-Roadmap.md`, `auxos.graph.json`, `ready.py`, tests) and working evidence ledger (`state.json`). |
| `build/` | Offline pin manifest (`pins.lock.json`), deterministic unsigned fixture crate (`build/fixture/`), single verification CLI (`verify.py`), and verifier tests (`build/tests/`). |
| `platform/boards/` | Reference x86-64 workstation selection, silicon-diverse alternate, QEMU virtual target, and strict honesty validator (`BOARD`). |
| `platform/power/` | `#![forbid(unsafe_code)]` `no_std` power service: idle states, validated battery/thermal telemetry, transactional suspend/wake, lock-on-resume, power-epoch grant invalidation, device/mount/input restoration, and simulated 100-cycle drill with physical suspend explicitly blocked (`POWER`, root workspace member). |
| `platform/bringup/` | `#![forbid(unsafe_code)]` standalone-workspace METAL bring-up evidence verifier: sealed serial/firmware/memory-map bundles, boot-measurement and kernel-layout checks, bidirectional firmware↔kernel memory reconciliation, board/firmware identity validation, deterministic text/JSON reports, and explicit synthetic-fixture `physical_evidence=missing physical_qualification=blocked` status (`METAL`). |
| `platform/qualification/` | Python stdlib-only FLEET portable board qualification matrix and AArch64 PSCI/MMIO interface schemas: per-configuration evidence manifests with bound SHA-256 artifacts, emulated-reference labeling, strict `--require-qualified` mode, and explicit `second_physical=blocked aarch64_serial=blocked` drill (`FLEET`). |
| `drivers/gpu/` | `#![forbid(unsafe_code)]` `no_std` simulated GPU protocol fixture: bounded FIFO queue, reservation/charge accounting, reset/quarantine, memory clearing, exclusive safety classes, reference error bounds, and explicit `simulated_fixture` / physical qualification blocked reporting (`GPU`, root workspace member). |
| `drivers/npu/` | `#![forbid(unsafe_code)]` `no_std` NPROBE/NPU software surface: candidate capability matrix aligned to `platform/boards`, simulation-only protocol fixture for firmware/model/ops/memory/teardown/reset, unavailable-counter honesty, and physical qualification blocked (`NPROBE`/`NPU`, root workspace member). |
| `drivers/radio/` | `#![forbid(unsafe_code)]` `no_std` simulated radio protocol: deterministic Wi-Fi/Bluetooth catalog, per-user discovery consent, principal-scoped sealed credential vault, link-loss bounded rejoin/session resume, unpair/forget, radio power-off cleanup, and explicit `physical_radios=blocked` (`RADIO`, root workspace member). |
| `drivers/native/` | `#![forbid(unsafe_code)]` `no_std` native-driver supervision protocol: bounded restart/quarantine policy, generation-tagged handles, deterministic clock/deadline faults, reclamation accounting, simulated NVMe/USB/wired-net/display/orderly-power-off fixtures, and explicit `physical_devices=blocked` (`IO`, root workspace member). |
| `boot/` | Versioned UEFI handoff library (`boot/handoff/`, root workspace member), nested target workspace (`boot/Cargo.toml`: `boot/uefi-loader/` for `x86_64-unknown-uefi`, `boot/kernel/` for `x86_64-unknown-none`), and deterministic QEMU UEFI harnesses (`BOOT`, `VM`, `IPC`, `CAPS`, `SMP`, `PORT`, `SURFACE`). Production kernel includes physical frames, W^X 4-level paging, user processes, LAPIC timer preemption, ACPI MADT SMP AP bring-up and multicore scheduling, cross-core TLB shootdown, fault containment, live IPC/CAPS self-tests, and opt-in `port-runtime`/`surface-runtime` features embedding the native PORT scene or SURFACE grant inspector + unrelated peer (`SYS_CLOCK_NS`/`SYS_MAP_ANON`). The `vm-preview` feature adds the bootable VM desktop path: A/B slot-aware loader, GOP framebuffer/PS2/legacy virtio-blk/rng/net drivers, capability handle table, read-only AuxFS v2 app loader (`desktop.elf`), and preview syscalls 8–16. |
| `runtime/auxos/` | Isolated PORT/SURFACE userspace runtime (`x86_64-auxos-user` target, VM-backed allocator, single-threaded sync, monotonic clock, bundled Inter text/Windfoil, Rune CPU paint path, `procwatch` bridge, native grant inspector scene) plus the interactive `auxos-vm-desktop` VM preview desktop modules (lock/vault, AuxFS v2, effects/audit, snapshots, launcher manifests, theme), offline pinned Rune staging tool, and cold-QEMU verifiers. Root workspace stays zero-dependency. Phase-1 AArch64 target scaffolding (`aarch64-auxos-user.json`, [docs/AARCH64_PORT_NOTES.md](docs/AARCH64_PORT_NOTES.md), [docs/AARCH64_TARGET.md](docs/AARCH64_TARGET.md)) is unbuilt and unbooted. |
| `runtime/guests/` | `#![forbid(unsafe_code)]` `no_std` isolated browser/legacy guest runtime: explicit per-resource display/clipboard/storage/device/network bridge grants, bounded quotas, fail-closed revocation tombstones with monotonic audit events, restart isolation, and isolated host-owned native workspaces (`COMPAT`, root workspace member). |
| `sdk/registry/` | `#![forbid(unsafe_code)]` `no_std` component SDK and registry: canonical HMAC-signed manifests, artifact binding, consumer-bound permission-diff grants, transactional install/update/schema migration for independent consumers, publisher/key revocation audit, marketplace/search, developer simulator, conformance kit, and test-key fixtures (`REGISTRY`, root workspace member). |
| `ui/compositor/` | `#![forbid(unsafe_code)]` `no_std` protected compositor policy: system prompt/recovery layers over untrusted surfaces, focus/secure attention, hardware-only prompt approval, surface quotas, domain-scoped clipboard, and shell-termination recovery UI (`COMP`, root workspace member). |
| `ui/generated/` | `#![forbid(unsafe_code)]` `no_std` generated Rune view model: bounded `rune-view-v1` parsing, layout/accessibility/action validation, protected approval band denial, declared-action-only activation, edit-preserving atomic refresh, focus repair, and built-in editable fallback (`VIEWS`, root workspace member). |
| `ui/graphics/` | `#![forbid(unsafe_code)]` `no_std` Rune presentation pipeline: explicit acquire/render-complete/release fences, staged device-loss detection and CPU fallback, renderer restart preserving canonical protected band and durable edits, semantic/text/image tolerance comparison, and physical acceleration blocked (`RENDER`, root workspace member). |
| `ui/theme/` | `#![forbid(unsafe_code)]` `no_std` AuxOS "Ink & Lumen" semantic design system: 3 appearances/49 palette tokens, 10 typography roles, 20 component roles and 6 interaction states, integer WCAG contrast math, fixed-point spring motion, RTL/scale layout, manifest-locked tokens, and deterministic SVG style guide preview (`ui/theme/fixtures/style_guide.svg`, root workspace member). |
| `ui/desktop/` | `#![forbid(unsafe_code)]` AuxOS desktop showcase: integrated headless scene over shell/compositor/generated-ui/accessibility/graphics/platform, keyboard navigation, accessibility tree/session, protected approval band and hardware-only confirmation, RTL/scale/contrast/reduced-motion variants, and deterministic SVG desktop preview (`ui/desktop/fixtures/auxos_desktop.svg`, root workspace member). |
| `verify/outcomes/` | Frozen CORPUS outcome benchmark: 100 tasks across 5 categories, 1 development + 10 withheld variants per task (1,100 artifacts), paired direct manipulation scripts, independent category graders, published hashes/split/intervention baseline, and failure accounting (`CORPUS`). |
| `verify/recovery/` | Seeded RECOVER power-loss drill suite: 9,000 Rust scenarios against real block/storage/memory services plus 1,000 software A/B update-model scenarios, corrupt-media/update-rejection checks, deterministic transcript digest, and 8 physical power-interruption cases explicitly BLOCKED (`RECOVER`). |
| `verify/workflows/` | Stdlib-only LIFE persistent task-graph and effect-workflow harness: atomic JSON stores, exactly-once local commits, external effect reconciliation/no blind resend/dedup, cancellation propagation, redacted causal history, and 42-transition baseline plus 84 before/after fault seeds under simulated software crashes (`LIFE`). |
| `verify/g0/` | Python stdlib-only G0 First-light gate harness: Release 0 verifier rerun, deterministic cold QEMU boot loop, SURFACE grant demonstration, 10,000-history CAPS/IPC model agreement, exact matrix/marker, and explicit `physical_serial=blocked` until verified physical METAL evidence exists (`G0`). |
| `verify/g1/` | Python stdlib-only G1 Living-desktop gate matrix: required software fixtures (SHELL, DIRECT, KEYS, STORE, NET, UPDATE, RECOVER), on-demand real-crate clean/upgraded/recovered workflow drill, complete Release 1 matrix, and explicit blocked physical / missing VM rows (`G1`). |
| `verify/g2/` | Python stdlib-only G2 controlled-team gate harness: 1,000 seeded lifecycle scenarios, 100-job/1,000-grant deterministic stop test, redacted tamper-evident evidence controls, task-inspector model, and 12-row scorecard with blocked physical GPU/NPU device rows (`g2_passed=0`) (`G2`). |
| `verify/g3/` | Python stdlib-only G3 Release 3 gate harness: independent frozen CORPUS comparison (100 tasks, 80% intervention reduction), two-branch collaboration/interrupted-publication scenario, manual-without-inference route, Utility R3 scorecard, and 14 explicitly blocked physical/desktop rows (`G3`). |
| `verify/g4/` | Python stdlib-only G4 Release 4 gate harness: declared configurations, pinned manifest checks, published PROOF scope/open claims, unsigned payload manifest/byte comparison, software A/B activation interruption rehearsal, prior-gate aggregation, and blocked self-host/clean-machine/physical requirements (`G4`). |
| `verify/g5/` | Python stdlib-only G5 final gate coordinator: frozen protocol IDs/digests/thresholds for MOVE/POOL/FORK/MIGRATE/G4, component report validation, prior regression collection (CORPUS/LIFE/RECOVER), open/failed claim counterexample preservation, and blocked physical/self-host prerequisites (`G5`). |
| `verify/desktop/` | Python stdlib-only DESK daily-driver qualification matrix: eight offline software probes (SHELL, ACCESS, VIEWS, COMPAT, MEDIA, POWER, RECOVER, STORE), seven blocked physical device rows, eight blocked workflows, and a fail-closed honesty rule that rejects unsupported daily-driver claims (`DESK`). |
| `research/continuity/` | Standalone nested `#![forbid(unsafe_code)]` `no_std` Rust research workspace for MOVE: typed workspaces/snapshots/package integrity, fresh attenuated grants and old-token retirement, schema/component gates, explicit three-way conflict resolution, idempotent/fenced external effect ledger, and dual-architecture simulated handoff drill with `physical_devices=blocked` (`MOVE`). |
| `research/compute/` | Standalone nested `#![forbid(unsafe_code)]` Rust research workspace for POOL: HMAC-authenticated simulated workers, scoped input release grants, bounded leases/heartbeats/cancellation/revocation, result/quality verification, frozen 12-case suite, and integer modelled energy ledger with `physical_energy=blocked` (`POOL`). |
| `research/prediction/` | Stdlib-only Python FORK research prototype: content-addressed immutable snapshots, isolated baseline/candidate forks with suppressed external effects, 72-train/20-held-out simulated scheduler/model/desktop benchmarks, ridge+deterministic-bootstrap prediction intervals, and deterministic report/evidence (`FORK`). |
| `research/upgrades/` | Standalone nested Rust research workspace plus Python rechecker for MIGRATE: storage migration property model (6 phases/4 actions/5 faults), 36 native SimDisk scenarios (32 interrupted, 168 trace steps, zero lost), 8 pinned SMT obligations rechecked with Z3, native-vs-model coverage, and explicit schema-v2/coordinator gaps and hardware limits (`MIGRATE`). |
| `ui/shell/` | `#![forbid(unsafe_code)]` `no_std` desktop shell model: workspaces, keyboard launcher/windows, spring/reduced motion, notifications, file view/search/editor, terminal, task inspector, IME, scaling, bidi runs, screen-reader accessibility, and STORE-backed persistent edits (`SHELL`, root workspace member). |
| `ui/accessibility/` | `#![forbid(unsafe_code)]` `no_std` accessibility model: validated semantic tree with modal protected confirmation, focus history, deterministic native screen-reader/speech projections, magnifier/RTL/reduced-motion geometry, WCAG contrast palettes, pinyin/dead-key IME, switch/voice alternatives, and reference workflow (`ACCESS`, root workspace member). |
| `ui/platform/` | `#![forbid(unsafe_code)]` `no_std` surface platform model: double-buffered display handoff with acquire/release completion fences, scoped input endpoint/provenance, grant inspector state, protected approval region validation, and canonical semantic/keyboard fixture projections (`SURFACE`, root workspace member). |
| `kernel/memory/` | `#![forbid(unsafe_code)]` `no_std` page-table encoding and bounded physical-frame bitmap core with host unit tests (`VM`, root workspace member). |
| `kernel/devices/` | `#![forbid(unsafe_code)]` `no_std` simulated kernel device-isolation protocol: synthetic PCI/bridge discovery and firmware binding, IOMMU domains/translation, buffer lifetimes, interrupt routing/acknowledgement, exclusive group assignment with insufficient-isolation refusal, reset quarantine, leak-free audit, and explicit `physical_isolation=blocked` (`DMA`, root workspace member). |
| `kernel/smp/` | `#![forbid(unsafe_code)]` `no_std` deterministic 16-step authority/IPC interleaving script plus host differential tests against `SPEC` and kernel authority models (`SMP`, root workspace member). |
| `kernel/ipc/` | `#![forbid(unsafe_code)]` `no_std` fixed-capacity kernel IPC/authority state machine: bounded endpoints, notifications, interrupt routes, cancellation, atomic moves, model differential tests, and live kernel self-test (`IPC`, root workspace member). |
| `kernel/caps/` | `#![forbid(unsafe_code)]` `no_std` kernel capability facade for derivation/attenuation, generation validation, branch revocation, depth limits, deferred reclamation, 10,000-history model differential verification, and live kernel self-test (`CAPS`, root workspace member). |
| `toolchain/host/` | Host runtime surface: real OS process control/pipes, bounded threads, sandboxed file APIs, anonymous page regions, clean-environment/timeout build-script isolation, clean-checkout multi-process native fixture, and honest `PLATFORM_GAPS.md` (`HOST`, root workspace member). |
| `toolchain/bootstrap/` | Python stdlib-only COMPILER partial bootstrap drill: pinned host trust-chain manifest and drift detection, offline dependency-cache audit, two clean unsigned host-fixture builds and successor-seed bytecode comparisons, a freestanding `.succ` compiler/stack-VM seed, and explicit self-host/AuxOS-rebuild blockers (`COMPILER`). |
| `runtime/models/` | `#![forbid(unsafe_code)]` `no_std` signed local CPU fixture model service: manifest/signature/identity/hash verification, streaming with cancellation and CPU reservation release, privacy-domain caches, fixed 5/5 evaluation set, offline granted-source reports, ledger reconciliation, and operational manual fallback (`LOCAL`, root workspace member). |
| `runtime/components/` | `#![forbid(unsafe_code)]` `no_std` Wasm component host: WIT-file generated host bindings, bounded WebAssembly binary interpreter fixtures, isolated worker fuel/cancel/terminate and handle/budget cleanup, and native Rust authority/effect trace parity (`WASM`, root workspace member). |
| `services/accounting/` | `#![forbid(unsafe_code)]` `no_std` fixed-capacity task-tree accounting ledger: atomic reservations, CPU donations/priorities, pinned/cache pressure reclaim, shared-once charges, process-failure reconciliation, and protected recovery reserves (`BUDGET`, root workspace member). |
| `services/actions/` | `#![forbid(unsafe_code)]` `no_std` notes-to-draft action service: structured intent and restricted host-language direct control routes, canonical plan/approval/source digests, stale-source invalidation, and local STORE branch transaction with branch diff (`DIRECT`, root workspace member). |
| `services/block/` | `#![forbid(unsafe_code)]` `no_std` virtual block service: read-only boot volume, copy-on-write writable scratch banks, SHA-256 checksummed manifests/entries, A/B root publication, crash-boundary tests, and corrupt-media reporting (`BLOCK`, root workspace member). |
| `services/supervisor/` | `#![forbid(unsafe_code)]` `no_std` bootstrap service supervisor: attenuated boot capability distribution with authority reduction, isolated generation-tagged restarts, monotonic clocks, bounded queues/operations, restart-storm quarantine, and pending-operation failure semantics (`SERV`, root workspace member). |
| `services/identity/` | `#![forbid(unsafe_code)]` `no_std` identity/keys service: fail-closed entropy, HMAC/HKDF/PBKDF2/ChaCha20+HMAC AEAD reviewed primitives with KATs, sessions, scoped/expiring credentials, encrypted key storage, master-key rotation, owner recovery, and labeled VM test-key fixtures (`KEYS`, root workspace member). |
| `services/storage/` | `#![forbid(unsafe_code)]` `no_std` encrypted domain-local chunk storage: per-domain HKDF keys, ChaCha20+HMAC AEAD chunks, checksummed durable state manifests, stable object IDs, atomic rename, branches/clone/snapshot/restore/merge, crash-boundary recovery, portable export/restore, and schema validation (`STORE`, root workspace member). |
| `services/memory/` | `#![forbid(unsafe_code)]` `no_std` scoped durable memory: four fact kinds with visible save rules, workspace isolation, source/author/provenance and correction history, monotonic expiry, derived token index, permanent deletion records, and STORE-backed backup/restore filtering with retained-copy reporting (`MEM`, root workspace member). |
| `services/network/` | `#![forbid(unsafe_code)]` `no_std` scoped network service: exact endpoint grants, clock-uncertainty/non-regression validation, offline DNS table, HMAC certificate/trust-anchor fixture, authenticated AEAD fixture transport, socket lifecycle/denial invariants, and software-fixture scope with physical networking blocked (`NET`, root workspace member). |
| `services/update/` | `#![forbid(unsafe_code)]` `no_std` verified update service: canonical signed metadata/freshness, immutable A/B slot staging/activation, verified boot/fallback, rollback floor/schema checkpoints, signing-key rotation/revocation, offline recovery, crash-boundary drill, and test-key fixtures with firmware/power-cut hardware blocked (`UPDATE`, root workspace member). |
| `services/effects/` | `#![forbid(unsafe_code)]` `no_std` effect execution service: source-label propagation, proposal/policy/approval binding, durable encrypted STORE journal dispatch, reconciliation with no blind resend, compensation, restricted-release flow blocking, and executor-confined credential proofs (`EFFECT`, root workspace member). |
| `services/evidence/` | `#![forbid(unsafe_code)]` `no_std` evidence service: scoped hash-chained records, periodic/explicit signed Merkle checkpoints, redaction invariants, retention and keyed purge receipts, fixture lineage tracing, scoped sealed exports, and in-memory test-key scope limitations (`AUDIT`, root workspace member). |
| `services/agents/` | `#![forbid(unsafe_code)]` `no_std` agent-group lifecycle: attenuated delegation, lease tokens/generations/epochs, typed bounded handoffs with backpressure, checkpoints, restart interruption and top-down reauthorization, exactly-once committed outputs, cascading stops, and task-tree ledger reconciliation (`AGENT`, root workspace member). |
| `services/intent/` | `#![forbid(unsafe_code)]` `no_std` intent/planning service: typed provider registry and deterministic alternate plans, effectful plan graph/loop/private-release validation, approval binding and sealed receipts, bounded standing policies with single-use install approvals, and versioned reusable views with preserved manual edits (`PLAN`, root workspace member). |
| `services/collaboration/` | `#![forbid(unsafe_code)]` `no_std` collaboration service: deterministic CRDT text convergence, isolated personal views and shared branches, explicit three-way clean/conflict merges, local-only one-use approvals with imported rejection, designated external commit ownership, pending-effect reconciliation, and ownership transfer (`SHARE`, root workspace member). |
| `services/placement/` | `#![forbid(unsafe_code)]` `no_std` deterministic placement service: fixture engine/precision/batch/residency search, deadline/privacy/memory-pressure/thermal/power admission, LRU eviction, explicit cloud data-release grants, cancellation/failed energy ledger, frozen 14-case suite digest, and hardware qualification blocked (`PLACE`, root workspace member). |
| `services/media/` | `#![forbid(unsafe_code)]` `no_std` software media core: bounded 48 kHz stereo mixer with mute/underrun/overflow accounting, scoped capture grants with expiry/revocation, backend-boundary capture, pure trusted capture indicator, and physical media explicitly blocked (`MEDIA`, root workspace member). |
| `services/evolution/` | `#![forbid(unsafe_code)]` `no_std` agent patch pipeline: isolated STORE branch proposals, pinned evaluator and independent service-owned tests, authority diff/escalation denial, reproducible digest builds, owner-only/no-self HMAC test-key approval, staged activation/rollback, and user-data preservation (`PATCH`, root workspace member). |
| `proofs/authority/` | Mechanized SMT-LIB2 proof artifacts pinned to exact authority/kernel definitions with a rechecker and pinned Z3: attenuation, revocation, `Admit` refinement, bounded atomic-linearization concurrent transfers, assumptions, unsupported cases, and open concurrency claim (`PROOF`). |
| `spec/authority/` | Executable capability & authority state-machine model, invariant oracle, bounded BFS/10,000-history explorer, and negative fault fixtures (`SPEC`, root workspace member). |
| `spec/tasks/` | Versioned `auxos.task.v1` JSON Schemas, canonical JSON, FIPS 180-4 stable IDs, and dual Rust/Python round-trip consumers (`TASK`, root workspace member). |
| `ui/host/` | Excluded host workspace pinning upstream Rune (`rev 4c14c01b…`) for deterministic Grant Inspector CPU rasterization, semantic trees, and target binding audit (`RUNE`). Supports clean-machine offline builds via `AUXOS_VENDOR_DIR` (ADR-0004 Option B). |
| `docs/adr/` | Architecture Decision Records with invariants, verification methods, and migration triggers. |

## Visual Previews

- ["Ink & Lumen" style guide preview](ui/theme/fixtures/style_guide.svg) — deterministic 1800×2140 SVG generated from `ui/theme/fixtures/tokens.json`: dark desktop hero, typography/spacing/radius/elevation/motion specimens, full 49-role palette atlas, light/high-contrast windows, and WCAG contrast table.
- [AuxOS desktop showcase preview](ui/desktop/fixtures/auxos_desktop.svg) — deterministic 1440×900 SVG integrated desktop (plus light and high-contrast variants `auxos_desktop_light.svg`/`auxos_desktop_high_contrast.svg`): top bar, Files & Editor, Terminal, Notes & Assistant, System Monitor, Control Center, and the system-owned protected approval band.

## VM Developer Preview (No Physical Hardware Required)

The current no-hardware pivot is a bootable x86-64 UEFI VM preview that runs the real AuxOS kernel and an unprivileged Ring-3 Rune CPU desktop on the UEFI GOP framebuffer with PS/2 keyboard and mouse input. It is explicitly VM-only scope; physical `METAL`/`G0`/`G1` evidence remains open and deferred until a reference workstation is available (planning ledger untouched at 26/64, `ready: ["METAL"]`). See [docs/VM_PREVIEW.md](docs/VM_PREVIEW.md), [docs/VM_DESIGN.md](docs/VM_DESIGN.md), [docs/VM_TESTING.md](docs/VM_TESTING.md), [docs/VM_MODULES.md](docs/VM_MODULES.md), [docs/VM_AB_SLOTS.md](docs/VM_AB_SLOTS.md), [docs/VM_NET.md](docs/VM_NET.md), and [ADR-0064](docs/adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md).

- Windowed multi-app desktop (640×400): local lock/setup screen with PBKDF2-HMAC-SHA256 (default 120,000 iterations) and XChaCha20-Poly1305 authenticated encryption over every workspace file via `VaultFs` (hardware entropy from `SYS_RANDOM`; setup fails closed with `no_entropy`); Home, Notes, Files, Terminal, Draft, Settings, System, and Grant in overlapping movable windows with a 24 px menu bar (Apps button, centered workspace pill, `Net off` chip, AuxFS status, clock), six colorful desktop icons, title-bar close/minimize/maximize/drag in four cascade slots, and a centered dock above the system-owned protected approval band. Draft applies and snapshot restores are approval-gated in a modal (`Deny` default, 60 s TTL); System has Tasks/Grants/Effects/Audit/Snapshots tabs; persistent encrypted `audit.log`; an Apps overlay lists built-in preview views and installed `app_*.manifest` packages honestly (no separate process launch yet); Terminal supports `snap save/list/restore/delete` over chunked encrypted snapshots. `F1`–`F8` open/raise apps, `Esc` closes the top window, and the PS/2 pointer supports left-click selection and title-bar drag (auto-hiding after 2 s idle or on keyboard input). Flat daylight-sky / midnight-dark palettes with pastel card tints and no neon gradients; see [docs/VM_DESIGN.md](docs/VM_DESIGN.md).
- Kernel and boot: production UEFI loader selects between dual kernel slots (`KERNEL_A.ELF`/`KERNEL_B.ELF` + `BOOT.CFG`) with per-boot fallback (OS-driven slot switching/rollback not wired yet). The kernel exposes syscalls 1–16 (including `SYS_RANDOM=15` and `SYS_NET_INFO=16`), grants 7 capability handles to `VM_PREVIEW`, clears SMAP `AC` on kernel entry, probes RDRAND then legacy virtio-rng (fail-closed without hardware entropy), and probes legacy virtio-net for status/MAC only (no live TCP/IP stack; `vm_net_policy`, storage service/client, `vm_display_proto`, and `vm_upgrade` are library-only modules).
- Persistence: the 97 MiB raw `auxos-vm-preview.img` carries a 48 MiB FAT32 ESP (A/B slot kernels, `BOOT.CFG`, loader) and a 32 MiB AuxFS v2 partition at LBA 131072 (65,536 sectors; magic `AUXFS2\0\0`, crash-consistent journal, dual superblocks, CRC-32, bitmaps, per-file extents, up to 64 files at 8 MiB each). The packager places `desktop.elf` on AuxFS; the kernel's read-only parser validates superblocks/journal/metadata/bitmap and loads it from disk (`AUXOS_VM_APP_LOAD source=disk`), falling back to the embedded ELF on ISO or failure. Raw boot persists the encrypted workspace across reboot; the ~19 MiB El Torito ISO is read-only and uses the in-memory workspace.
- Build outputs: deterministic GPT/FAT32 `auxos-vm-preview.img` (QEMU/UTM raw drive, preferred) and El Torito EFI `auxos-vm-preview.iso`; `build/build_vm_preview.py` wraps the offline build (runtime ELF, loader, kernel, images, `report.json`).
- UTM: create an x86-64 **Emulate** VM with UEFI boot and **Force PS/2 controller** enabled (required for keyboard and mouse), attach the raw image as a writable drive, 2–4 GB RAM. Lock-screen setup needs hardware entropy (`RDRAND` or a virtio-rng device); if entropy is degraded, setup fails closed with `no_entropy`.
- Verification: `verify/vm_preview/drill.py` drives lock setup/unlock, `F2`–`F8` app navigation, Terminal write/snapshot, Draft propose/approve/deny, Settings theme toggle, System tabs, the Grant revoke/deny sequence, title-bar drag, Home dock click, Apps overlay, raw-mode reboot/wrong-passphrase/decrypt/audit/snapshot-restore, and plaintext-canary scanning (20 raw / 16 ISO screenshots). Observed final results: 15 image-packager tests, 43 drill/UI unit tests, 165 runtime module tests across 16 modules, 26 verifier tests, 301 workspace Rust tests across 44 members; `verify/vm_preview/{entropy,net,ab}_drill.py` pass (A/B 8/8 raw and ISO). See [docs/VM_TESTING.md](docs/VM_TESTING.md) and [docs/VM_PREVIEW.md](docs/VM_PREVIEW.md) for commands, markers, and final artifact hashes.
- Verification commands (pin-gated; use `python3` 3.15 and the pinned toolchain/QEMU wrapper on `PATH`):

```sh
./build/verify.py check-pins
./build/verify.py vm-preview --modes both --extended
./build/verify.py repro-vm-preview
```

## Quickstart Verification

Requirements: pinned Rust toolchains (`stable` and `nightly`), Apple linker/SDK, Python 3.10+, and QEMU/EDK2 firmware as specified in [build/pins.lock.json](build/pins.lock.json). All verification commands run 100% offline.

```sh
# Run the complete aggregate suite (BASE, BOARD, BOOT, VM, IPC, CAPS, SMP, SURFACE, BLOCK, SERV, BUDGET, PROOF, LOCAL, COMP, DIRECT, SHELL, CORPUS, WASM, HOST, KEYS, STORE, MEM, SPEC, TASK, RUNE, PORT, NET, UPDATE, RECOVER, EFFECT, AUDIT, AGENT, VIEWS, PLAN, SHARE, GPU, NPROBE, NPU, RADIO, RENDER, PLACE, POWER, MEDIA, ACCESS, COMPAT, REGISTRY, PATCH, LIFE, METAL, DMA, IO, MOVE, POOL, FORK, MIGRATE, COMPILER, FLEET, DESK, G0, G1, G2, G3, G4, G5)
./build/verify.py verify-r0

# Run individual task verifiers (isolated outputs under target/verify-out/<TASK>/)
./build/verify.py verify-base
./build/verify.py verify-board
./build/verify.py verify-boot
./build/verify.py verify-vm
./build/verify.py verify-port
./build/verify.py verify-ipc
./build/verify.py verify-caps
./build/verify.py verify-smp
./build/verify.py verify-surface
./build/verify.py verify-comp
./build/verify.py verify-direct
./build/verify.py verify-shell
./build/verify.py verify-corpus
./build/verify.py verify-wasm
./build/verify.py verify-host
./build/verify.py verify-budget
./build/verify.py verify-proof
./build/verify.py verify-local
./build/verify.py verify-block
./build/verify.py verify-serv
./build/verify.py verify-keys
./build/verify.py verify-store
./build/verify.py verify-mem
./build/verify.py verify-spec
./build/verify.py verify-task
./build/verify.py verify-rune

# Run Release 1-4 task-surface verifiers
./build/verify.py verify-net
./build/verify.py verify-update
./build/verify.py verify-recover
./build/verify.py verify-effect
./build/verify.py verify-audit
./build/verify.py verify-agent
./build/verify.py verify-views
./build/verify.py verify-plan
./build/verify.py verify-share
./build/verify.py verify-gpu
./build/verify.py verify-nprobe
./build/verify.py verify-npu
./build/verify.py verify-radio
./build/verify.py verify-render
./build/verify.py verify-place
./build/verify.py verify-power
./build/verify.py verify-media
./build/verify.py verify-access
./build/verify.py verify-compat
./build/verify.py verify-registry
./build/verify.py verify-patch
./build/verify.py verify-life

# Wave-2 task and gate verifiers (wired in build/verify.py; all 64 task IDs have verifiers)
./build/verify.py verify-metal
./build/verify.py verify-dma
./build/verify.py verify-io
./build/verify.py verify-compiler
./build/verify.py verify-fleet
./build/verify.py verify-desk
./build/verify.py verify-move
./build/verify.py verify-pool
./build/verify.py verify-fork
./build/verify.py verify-migrate
./build/verify.py verify-g0
./build/verify.py verify-g1
./build/verify.py verify-g2
./build/verify.py verify-g3
./build/verify.py verify-g4
./build/verify.py verify-g5
./build/verify.py verify-visual  # ui/theme + ui/desktop deterministic preview/style contracts (or verify-theme / verify-desktop if split)

# Direct visual preview checks (deterministic SVG fixtures)
python3 -B ui/theme/tools/render_preview.py --check
cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --check

# Clean-machine offline RUNE verification using an external vendor bundle (ADR-0004 Option B)
AUXOS_VENDOR_DIR=/path/to/rune-vendor-bundle ./build/verify.py verify-rune

# Focused BASE checks
./build/verify.py check-pins
./build/verify.py check-graph
./build/verify.py test
./build/verify.py repro-build
```

Inspect task readiness directly via the planning helper:

```sh
python3 -B planning/ready.py --state planning/state.json
python3 -B planning/ready.py --show BASE
```

## Governance and Documentation

- [AGENTS.md](AGENTS.md) — Engineering rules, trust boundaries, and evidence discipline
- [CONTRIBUTING.md](CONTRIBUTING.md) — Task dispatch, ADR workflow, and review standards
- [SECURITY.md](SECURITY.md) — Security reporting path, TCB scope, and release blockers
- [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) — Implementation status, architecture overview, and "Beautiful OS" visual design notes
- [docs/VERIFICATION_MATRIX.md](docs/VERIFICATION_MATRIX.md) — Complete 64-task verification matrix and blocker map
- [docs/VM_PREVIEW.md](docs/VM_PREVIEW.md) — VM-first bootable developer preview: build, UTM/QEMU instructions, final artifacts, and honest scope limits
- [docs/VM_DESIGN.md](docs/VM_DESIGN.md) — implemented VM preview desktop geometry, palettes, lock/overlay anatomy, and app behavior
- [docs/VM_TESTING.md](docs/VM_TESTING.md) — VM preview test matrix, drill flow/markers, extended entropy/net/A-B drills, and artifact paths
- [docs/VM_MODULES.md](docs/VM_MODULES.md) — VM preview runtime/kernel module reference (wired vs library-only)
- [docs/VM_SECURITY.md](docs/VM_SECURITY.md) — VM preview threat model and residual risks
- [docs/VM_AB_SLOTS.md](docs/VM_AB_SLOTS.md) — loader A/B kernel slot format and per-boot fallback semantics
- [docs/VM_NET.md](docs/VM_NET.md) — virtio-net bring-up, `SYS_NET_INFO`, and offline network scope
- [docs/VM_ROADMAP.md](docs/VM_ROADMAP.md) — VM-first development roadmap and remaining gaps
- [docs/AARCH64_PORT_NOTES.md](docs/AARCH64_PORT_NOTES.md) / [docs/AARCH64_TARGET.md](docs/AARCH64_TARGET.md) — AArch64 port readiness notes and unbuilt target scaffolding
- [docs/adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md](docs/adr/ADR-0064-vm-first-bootable-preview-and-physical-gate-deferral.md) — Decision to defer physical gates temporarily and ship a VM-bootable preview
- [docs/HONESTY_AUDIT.md](docs/HONESTY_AUDIT.md) — Independent claims audit snapshot and post-audit remediation
- [docs/adr/ADR-0001-reproducible-workspace-and-pinning.md](docs/adr/ADR-0001-reproducible-workspace-and-pinning.md)
- [docs/adr/ADR-0002-capability-microkernel-trust-boundaries.md](docs/adr/ADR-0002-capability-microkernel-trust-boundaries.md)
- [docs/adr/ADR-0003-workspace-layout-and-evidence-ledger.md](docs/adr/ADR-0003-workspace-layout-and-evidence-ledger.md)
- [docs/adr/ADR-0004-workspace-topology-and-offline-vendoring.md](docs/adr/ADR-0004-workspace-topology-and-offline-vendoring.md)
- [docs/adr/ADR-0005-vm-frames-paging-and-preemption.md](docs/adr/ADR-0005-vm-frames-paging-and-preemption.md)
- [docs/adr/ADR-0006-kernel-ipc-endpoints-notifications-interrupts.md](docs/adr/ADR-0006-kernel-ipc-endpoints-notifications-interrupts.md)
- [docs/adr/ADR-0007-kernel-capability-derivation-generation-revocation.md](docs/adr/ADR-0007-kernel-capability-derivation-generation-revocation.md)
- [docs/adr/ADR-0008-block-copy-on-write-root-publication.md](docs/adr/ADR-0008-block-copy-on-write-root-publication.md)
- [docs/adr/ADR-0009-bootstrap-supervisor-restarts-and-queues.md](docs/adr/ADR-0009-bootstrap-supervisor-restarts-and-queues.md)
- [docs/adr/ADR-0010-identity-entropy-keys-and-owner-recovery.md](docs/adr/ADR-0010-identity-entropy-keys-and-owner-recovery.md)
- [docs/adr/ADR-0011-encrypted-domain-local-storage-and-export.md](docs/adr/ADR-0011-encrypted-domain-local-storage-and-export.md)
- [docs/adr/ADR-0012-scoped-memory-facts-provenance-deletions-and-restore-filtering.md](docs/adr/ADR-0012-scoped-memory-facts-provenance-deletions-and-restore-filtering.md)
- [docs/adr/ADR-0013-port-userspace-runtime-and-cpu-paint.md](docs/adr/ADR-0013-port-userspace-runtime-and-cpu-paint.md)
- [docs/adr/ADR-0014-surface-display-input-fences-and-grant-inspector.md](docs/adr/ADR-0014-surface-display-input-fences-and-grant-inspector.md)
- [docs/adr/ADR-0015-protected-compositor-focus-prompts-quotas-clipboard-recovery.md](docs/adr/ADR-0015-protected-compositor-focus-prompts-quotas-clipboard-recovery.md)
- [docs/adr/ADR-0016-direct-notes-to-draft-restricted-adapter-and-transaction.md](docs/adr/ADR-0016-direct-notes-to-draft-restricted-adapter-and-transaction.md)
- [docs/adr/ADR-0017-shell-keyboard-workflow-workspaces-spring-motion-ime-bidi-accessibility-and-persistence.md](docs/adr/ADR-0017-shell-keyboard-workflow-workspaces-spring-motion-ime-bidi-accessibility-and-persistence.md)
- [docs/adr/ADR-0018-frozen-corpus-tasks-withheld-variants-graders-and-direct-scripts.md](docs/adr/ADR-0018-frozen-corpus-tasks-withheld-variants-graders-and-direct-scripts.md)
- [docs/adr/ADR-0019-wasm-component-host-generated-wit-bindings-and-worker-isolation.md](docs/adr/ADR-0019-wasm-component-host-generated-wit-bindings-and-worker-isolation.md)
- [docs/adr/ADR-0020-host-runtime-surface-process-pipes-threads-files-and-build-isolation.md](docs/adr/ADR-0020-host-runtime-surface-process-pipes-threads-files-and-build-isolation.md)
- [docs/adr/ADR-0021-smp-multicore-bringup-scheduling-tlb-shootdown-and-model-comparison.md](docs/adr/ADR-0021-smp-multicore-bringup-scheduling-tlb-shootdown-and-model-comparison.md)
- [docs/adr/ADR-0022-task-tree-accounting-reservations-donations-priorities-pinned-cache-reclaim-and-recovery.md](docs/adr/ADR-0022-task-tree-accounting-reservations-donations-priorities-pinned-cache-reclaim-and-recovery.md)
- [docs/adr/ADR-0023-mechanized-attenuation-revocation-admit-refinement-and-open-concurrent-transfer-claim.md](docs/adr/ADR-0023-mechanized-attenuation-revocation-admit-refinement-and-open-concurrent-transfer-claim.md)
- [docs/adr/ADR-0024-signed-local-cpu-fixture-model-streaming-cancellation-domain-caches-fixed-eval-and-manual-fallback.md](docs/adr/ADR-0024-signed-local-cpu-fixture-model-streaming-cancellation-domain-caches-fixed-eval-and-manual-fallback.md)
- [docs/adr/ADR-0025-scoped-network-service-dns-authenticated-fixture-transport-and-endpoint-restrictions.md](docs/adr/ADR-0025-scoped-network-service-dns-authenticated-fixture-transport-and-endpoint-restrictions.md)
- [docs/adr/ADR-0026-verified-update-ab-activation-schema-checkpoints-and-offline-recovery.md](docs/adr/ADR-0026-verified-update-ab-activation-schema-checkpoints-and-offline-recovery.md)
- [docs/adr/ADR-0027-recovery-power-loss-drill-suite-and-explicit-physical-blockers.md](docs/adr/ADR-0027-recovery-power-loss-drill-suite-and-explicit-physical-blockers.md)
- [docs/adr/ADR-0028-effect-execution-service-provenance-policy-approval-durable-dispatch-and-compensation.md](docs/adr/ADR-0028-effect-execution-service-provenance-policy-approval-durable-dispatch-and-compensation.md)
- [docs/adr/ADR-0029-scoped-tamper-evident-evidence-hash-chain-redaction-retention-and-signed-export.md](docs/adr/ADR-0029-scoped-tamper-evident-evidence-hash-chain-redaction-retention-and-signed-export.md)
- [docs/adr/ADR-0030-agent-groups-attenuated-delegation-typed-handoffs-and-restart-reauthorization.md](docs/adr/ADR-0030-agent-groups-attenuated-delegation-typed-handoffs-and-restart-reauthorization.md)
- [docs/adr/ADR-0031-generated-rune-view-validation-declared-actions-edit-preservation-and-fallback.md](docs/adr/ADR-0031-generated-rune-view-validation-declared-actions-edit-preservation-and-fallback.md)
- [docs/adr/ADR-0032-intent-resolution-effectful-plans-approvals-standing-policies-and-versioned-views.md](docs/adr/ADR-0032-intent-resolution-effectful-plans-approvals-standing-policies-and-versioned-views.md)
- [docs/adr/ADR-0033-collaboration-crdt-views-three-way-merge-approvals-and-external-commit-ownership.md](docs/adr/ADR-0033-collaboration-crdt-views-three-way-merge-approvals-and-external-commit-ownership.md)
- [docs/adr/ADR-0034-simulated-gpu-queue-reset-accounting-memory-clearing-and-physical-blocker.md](docs/adr/ADR-0034-simulated-gpu-queue-reset-accounting-memory-clearing-and-physical-blocker.md)
- [docs/adr/ADR-0035-npu-probe-protocol-capability-matrix-and-simulation-only-qualification.md](docs/adr/ADR-0035-npu-probe-protocol-capability-matrix-and-simulation-only-qualification.md)
- [docs/adr/ADR-0036-rune-presentation-fences-device-loss-cpu-fallback-and-render-tolerance.md](docs/adr/ADR-0036-rune-presentation-fences-device-loss-cpu-fallback-and-render-tolerance.md)
- [docs/adr/ADR-0037-placement-selection-thermal-power-admission-eviction-and-cloud-release-grants.md](docs/adr/ADR-0037-placement-selection-thermal-power-admission-eviction-and-cloud-release-grants.md)
- [docs/adr/ADR-0038-power-idle-telemetry-transactional-suspend-lock-on-resume-and-restoration.md](docs/adr/ADR-0038-power-idle-telemetry-transactional-suspend-lock-on-resume-and-restoration.md)
- [docs/adr/ADR-0039-software-media-mixer-scoped-capture-grants-and-trusted-capture-indicator.md](docs/adr/ADR-0039-software-media-mixer-scoped-capture-grants-and-trusted-capture-indicator.md)
- [docs/adr/ADR-0040-accessibility-semantic-tree-screen-reader-magnifier-contrast-ime-and-alternatives.md](docs/adr/ADR-0040-accessibility-semantic-tree-screen-reader-magnifier-contrast-ime-and-alternatives.md)
- [docs/adr/ADR-0041-isolated-guest-runtime-explicit-bridge-grants-revocation-and-audit.md](docs/adr/ADR-0041-isolated-guest-runtime-explicit-bridge-grants-revocation-and-audit.md)
- [docs/adr/ADR-0042-component-sdk-signed-registry-permission-diff-grants-and-migration.md](docs/adr/ADR-0042-component-sdk-signed-registry-permission-diff-grants-and-migration.md)
- [docs/adr/ADR-0043-agent-patch-pipeline-independent-tests-authority-diff-builds-and-rollback.md](docs/adr/ADR-0043-agent-patch-pipeline-independent-tests-authority-diff-builds-and-rollback.md)
- [docs/adr/ADR-0044-life-persistent-task-graph-effect-workflow-fault-seeding-and-crash-recovery.md](docs/adr/ADR-0044-life-persistent-task-graph-effect-workflow-fault-seeding-and-crash-recovery.md)
- [docs/adr/ADR-0045-metal-bringup-evidence-verifier-serial-measurement-memory-and-physical-blocker.md](docs/adr/ADR-0045-metal-bringup-evidence-verifier-serial-measurement-memory-and-physical-blocker.md)
- [docs/adr/ADR-0046-dma-kernel-device-isolation-simulated-pci-iommu-interrupts-reset-quarantine-and-physical-blocker.md](docs/adr/ADR-0046-dma-kernel-device-isolation-simulated-pci-iommu-interrupts-reset-quarantine-and-physical-blocker.md)
- [docs/adr/ADR-0047-io-native-driver-supervision-simulated-nvme-usb-network-display-power-and-physical-blocker.md](docs/adr/ADR-0047-io-native-driver-supervision-simulated-nvme-usb-network-display-power-and-physical-blocker.md)
- [docs/adr/ADR-0048-g0-first-light-gate-harness-cold-boot-matrix-and-physical-serial-blocker.md](docs/adr/ADR-0048-g0-first-light-gate-harness-cold-boot-matrix-and-physical-serial-blocker.md)
- [docs/adr/ADR-0049-g1-living-desktop-integration-gate-matrix-and-physical-vm-blockers.md](docs/adr/ADR-0049-g1-living-desktop-integration-gate-matrix-and-physical-vm-blockers.md)
- [docs/adr/ADR-0050-g2-controlled-team-integration-gate-software-lifecycle-stop-test-and-hardware-blockers.md](docs/adr/ADR-0050-g2-controlled-team-integration-gate-software-lifecycle-stop-test-and-hardware-blockers.md)
- [docs/adr/ADR-0051-g3-release3-comparison-two-branch-project-gate-and-physical-blockers.md](docs/adr/ADR-0051-g3-release3-comparison-two-branch-project-gate-and-physical-blockers.md)
- [docs/adr/ADR-0052-g4-release4-self-host-gate-unsigned-payload-comparison-proof-scope-recovery-rehearsal-and-blockers.md](docs/adr/ADR-0052-g4-release4-self-host-gate-unsigned-payload-comparison-proof-scope-recovery-rehearsal-and-blockers.md)
- [docs/adr/ADR-0053-g5-final-integration-gate-coordinator-frozen-protocols-regressions-open-claims-and-blocked-prerequisites.md](docs/adr/ADR-0053-g5-final-integration-gate-coordinator-frozen-protocols-regressions-open-claims-and-blocked-prerequisites.md)
- [docs/adr/ADR-0054-compiler-bootstrap-trust-chain-unsigned-artifacts-successor-seed-and-self-host-blocker.md](docs/adr/ADR-0054-compiler-bootstrap-trust-chain-unsigned-artifacts-successor-seed-and-self-host-blocker.md)
- [docs/adr/ADR-0055-fleet-portable-board-qualification-matrix-aarch64-interface-and-physical-blocker.md](docs/adr/ADR-0055-fleet-portable-board-qualification-matrix-aarch64-interface-and-physical-blocker.md)
- [docs/adr/ADR-0056-desk-daily-driver-qualification-matrix-software-probes-and-physical-honesty-rule.md](docs/adr/ADR-0056-desk-daily-driver-qualification-matrix-software-probes-and-physical-honesty-rule.md)
- [docs/adr/ADR-0057-move-cross-architecture-workspace-continuity-snapshot-grants-reconciliation-and-simulation.md](docs/adr/ADR-0057-move-cross-architecture-workspace-continuity-snapshot-grants-reconciliation-and-simulation.md)
- [docs/adr/ADR-0058-pool-compute-pool-delegation-scoped-release-leases-energy-accounting-and-simulation.md](docs/adr/ADR-0058-pool-compute-pool-delegation-scoped-release-leases-energy-accounting-and-simulation.md)
- [docs/adr/ADR-0059-fork-counterfactual-snapshot-forks-held-out-prediction-and-simulated-benchmark.md](docs/adr/ADR-0059-fork-counterfactual-snapshot-forks-held-out-prediction-and-simulated-benchmark.md)
- [docs/adr/ADR-0060-migrate-storage-migration-property-model-smt-proofs-native-trace-gaps-and-limits.md](docs/adr/ADR-0060-migrate-storage-migration-property-model-smt-proofs-native-trace-gaps-and-limits.md)
- [docs/adr/ADR-0061-auxos-ink-and-lumen-visual-theme-system-semantic-tokens-contrast-motion-and-preview.md](docs/adr/ADR-0061-auxos-ink-and-lumen-visual-theme-system-semantic-tokens-contrast-motion-and-preview.md)
- [docs/adr/ADR-0062-auxos-desktop-showcase-integrated-keyboard-scene-accessibility-protected-band-and-svg-preview.md](docs/adr/ADR-0062-auxos-desktop-showcase-integrated-keyboard-scene-accessibility-protected-band-and-svg-preview.md)
- [docs/adr/ADR-0063-simulated-wifi-bluetooth-radio-protocol-credentials-power-control-and-physical-blocker.md](docs/adr/ADR-0063-simulated-wifi-bluetooth-radio-protocol-credentials-power-control-and-physical-blocker.md)
