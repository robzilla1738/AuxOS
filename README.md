# AuxOS

AuxOS is a standalone operating system built around a Rust capability microkernel, isolated system services, a Rune desktop surface, and bounded agent delegation.

> Build a computer where a person can delegate a task, explore alternatives, inspect evidence, and keep control of the outcome.

## Repository Layout

| Path | Workspace / Role |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Unified root Rust workspace (`boot/handoff`, `build/fixture`, `drivers/gpu`, `drivers/npu`, `kernel/caps`, `kernel/ipc`, `kernel/memory`, `kernel/smp`, `platform/power`, `runtime/components`, `runtime/guests`, `runtime/models`, `sdk/registry`, `services/accounting`, `services/actions`, `services/agents`, `services/block`, `services/collaboration`, `services/effects`, `services/evidence`, `services/evolution`, `services/identity`, `services/intent`, `services/media`, `services/memory`, `services/network`, `services/placement`, `services/storage`, `services/supervisor`, `services/update`, `spec/authority`, `spec/tasks`, `toolchain/host`, `ui/accessibility`, `ui/compositor`, `ui/generated`, `ui/graphics`, `ui/platform`, `ui/shell`) with zero external crates (`external_crates_allowed = 0`) and strict workspace lints. |
| `rust-toolchain.toml`, `.cargo/config.toml` | Offline toolchain channel selection and deterministic Cargo defaults. |
| `planning/` | Verbatim design handoff (`AuxOS-Roadmap.md`, `auxos.graph.json`, `ready.py`, tests) and working evidence ledger (`state.json`). |
| `build/` | Offline pin manifest (`pins.lock.json`), deterministic unsigned fixture crate (`build/fixture/`), single verification CLI (`verify.py`), and verifier tests (`build/tests/`). |
| `platform/boards/` | Reference x86-64 workstation selection, silicon-diverse alternate, QEMU virtual target, and strict honesty validator (`BOARD`). |
| `platform/power/` | `#![forbid(unsafe_code)]` `no_std` power service: idle states, validated battery/thermal telemetry, transactional suspend/wake, lock-on-resume, power-epoch grant invalidation, device/mount/input restoration, and simulated 100-cycle drill with physical suspend explicitly blocked (`POWER`, root workspace member). |
| `drivers/gpu/` | `#![forbid(unsafe_code)]` `no_std` simulated GPU protocol fixture: bounded FIFO queue, reservation/charge accounting, reset/quarantine, memory clearing, exclusive safety classes, reference error bounds, and explicit `simulated_fixture` / physical qualification blocked reporting (`GPU`, root workspace member). |
| `drivers/npu/` | `#![forbid(unsafe_code)]` `no_std` NPROBE/NPU software surface: candidate capability matrix aligned to `platform/boards`, simulation-only protocol fixture for firmware/model/ops/memory/teardown/reset, unavailable-counter honesty, and physical qualification blocked (`NPROBE`/`NPU`, root workspace member). |
| `boot/` | Versioned UEFI handoff library (`boot/handoff/`, root workspace member), nested target workspace (`boot/Cargo.toml`: `boot/uefi-loader/` for `x86_64-unknown-uefi`, `boot/kernel/` for `x86_64-unknown-none`), and deterministic QEMU UEFI harnesses (`BOOT`, `VM`, `IPC`, `CAPS`, `SMP`, `PORT`, `SURFACE`). Production kernel includes physical frames, W^X 4-level paging, user processes, LAPIC timer preemption, ACPI MADT SMP AP bring-up and multicore scheduling, cross-core TLB shootdown, fault containment, live IPC/CAPS self-tests, and opt-in `port-runtime`/`surface-runtime` features embedding the native PORT scene or SURFACE grant inspector + unrelated peer (`SYS_CLOCK_NS`/`SYS_MAP_ANON`). |
| `runtime/auxos/` | Isolated PORT/SURFACE userspace runtime (`x86_64-auxos-user` target, VM-backed allocator, single-threaded sync, monotonic clock, bundled Inter text/Windfoil, Rune CPU paint path, `procwatch` bridge, native grant inspector scene) plus offline pinned Rune staging tool and cold-QEMU verifiers. Root workspace stays zero-dependency. |
| `runtime/guests/` | `#![forbid(unsafe_code)]` `no_std` isolated browser/legacy guest runtime: explicit per-resource display/clipboard/storage/device/network bridge grants, bounded quotas, fail-closed revocation tombstones with monotonic audit events, restart isolation, and isolated host-owned native workspaces (`COMPAT`, root workspace member). |
| `sdk/registry/` | `#![forbid(unsafe_code)]` `no_std` component SDK and registry: canonical HMAC-signed manifests, artifact binding, consumer-bound permission-diff grants, transactional install/update/schema migration for independent consumers, publisher/key revocation audit, marketplace/search, developer simulator, conformance kit, and test-key fixtures (`REGISTRY`, root workspace member). |
| `ui/compositor/` | `#![forbid(unsafe_code)]` `no_std` protected compositor policy: system prompt/recovery layers over untrusted surfaces, focus/secure attention, hardware-only prompt approval, surface quotas, domain-scoped clipboard, and shell-termination recovery UI (`COMP`, root workspace member). |
| `ui/generated/` | `#![forbid(unsafe_code)]` `no_std` generated Rune view model: bounded `rune-view-v1` parsing, layout/accessibility/action validation, protected approval band denial, declared-action-only activation, edit-preserving atomic refresh, focus repair, and built-in editable fallback (`VIEWS`, root workspace member). |
| `ui/graphics/` | `#![forbid(unsafe_code)]` `no_std` Rune presentation pipeline: explicit acquire/render-complete/release fences, staged device-loss detection and CPU fallback, renderer restart preserving canonical protected band and durable edits, semantic/text/image tolerance comparison, and physical acceleration blocked (`RENDER`, root workspace member). |
| `verify/outcomes/` | Frozen CORPUS outcome benchmark: 100 tasks across 5 categories, 1 development + 10 withheld variants per task (1,100 artifacts), paired direct manipulation scripts, independent category graders, published hashes/split/intervention baseline, and failure accounting (`CORPUS`). |
| `verify/recovery/` | Seeded RECOVER power-loss drill suite: 9,000 Rust scenarios against real block/storage/memory services plus 1,000 software A/B update-model scenarios, corrupt-media/update-rejection checks, deterministic transcript digest, and 8 physical power-interruption cases explicitly BLOCKED (`RECOVER`). |
| `verify/workflows/` | Stdlib-only LIFE persistent task-graph and effect-workflow harness: atomic JSON stores, exactly-once local commits, external effect reconciliation/no blind resend/dedup, cancellation propagation, redacted causal history, and 42-transition baseline plus 84 before/after fault seeds under simulated software crashes (`LIFE`). |
| `ui/shell/` | `#![forbid(unsafe_code)]` `no_std` desktop shell model: workspaces, keyboard launcher/windows, spring/reduced motion, notifications, file view/search/editor, terminal, task inspector, IME, scaling, bidi runs, screen-reader accessibility, and STORE-backed persistent edits (`SHELL`, root workspace member). |
| `ui/accessibility/` | `#![forbid(unsafe_code)]` `no_std` accessibility model: validated semantic tree with modal protected confirmation, focus history, deterministic native screen-reader/speech projections, magnifier/RTL/reduced-motion geometry, WCAG contrast palettes, pinyin/dead-key IME, switch/voice alternatives, and reference workflow (`ACCESS`, root workspace member). |
| `ui/platform/` | `#![forbid(unsafe_code)]` `no_std` surface platform model: double-buffered display handoff with acquire/release completion fences, scoped input endpoint/provenance, grant inspector state, protected approval region validation, and canonical semantic/keyboard fixture projections (`SURFACE`, root workspace member). |
| `kernel/memory/` | `#![forbid(unsafe_code)]` `no_std` page-table encoding and bounded physical-frame bitmap core with host unit tests (`VM`, root workspace member). |
| `kernel/smp/` | `#![forbid(unsafe_code)]` `no_std` deterministic 16-step authority/IPC interleaving script plus host differential tests against `SPEC` and kernel authority models (`SMP`, root workspace member). |
| `kernel/ipc/` | `#![forbid(unsafe_code)]` `no_std` fixed-capacity kernel IPC/authority state machine: bounded endpoints, notifications, interrupt routes, cancellation, atomic moves, model differential tests, and live kernel self-test (`IPC`, root workspace member). |
| `kernel/caps/` | `#![forbid(unsafe_code)]` `no_std` kernel capability facade for derivation/attenuation, generation validation, branch revocation, depth limits, deferred reclamation, 10,000-history model differential verification, and live kernel self-test (`CAPS`, root workspace member). |
| `toolchain/host/` | Host runtime surface: real OS process control/pipes, bounded threads, sandboxed file APIs, anonymous page regions, clean-environment/timeout build-script isolation, clean-checkout multi-process native fixture, and honest `PLATFORM_GAPS.md` (`HOST`, root workspace member). |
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

## Quickstart Verification

Requirements: pinned Rust toolchains (`stable` and `nightly`), Apple linker/SDK, Python 3.10+, and QEMU/EDK2 firmware as specified in [build/pins.lock.json](build/pins.lock.json). All verification commands run 100% offline.

```sh
# Run the complete aggregate suite (BASE, BOARD, BOOT, VM, PORT, IPC, CAPS, SMP, SURFACE, COMP, DIRECT, SHELL, CORPUS, WASM, HOST, BLOCK, SERV, BUDGET, PROOF, LOCAL, KEYS, STORE, MEM, SPEC, TASK, RUNE, NET, UPDATE, RECOVER, EFFECT, AUDIT, AGENT, VIEWS, PLAN, SHARE, GPU, NPROBE, RENDER, PLACE, POWER, MEDIA, ACCESS, COMPAT, REGISTRY, PATCH, LIFE)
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
./build/verify.py verify-render
./build/verify.py verify-place
./build/verify.py verify-power
./build/verify.py verify-media
./build/verify.py verify-access
./build/verify.py verify-compat
./build/verify.py verify-registry
./build/verify.py verify-patch
./build/verify.py verify-life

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
