# AuxOS

AuxOS is a standalone operating system built around a Rust capability microkernel, isolated system services, a Rune desktop surface, and bounded agent delegation.

> Build a computer where a person can delegate a task, explore alternatives, inspect evidence, and keep control of the outcome.

## Repository Layout

| Path | Workspace / Role |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Unified root Rust workspace (`build/fixture`, `boot/handoff`, `kernel/caps`, `kernel/ipc`, `kernel/memory`, `kernel/smp`, `runtime/components`, `runtime/models`, `services/accounting`, `services/actions`, `services/block`, `services/identity`, `services/memory`, `services/storage`, `services/supervisor`, `spec/authority`, `spec/tasks`, `toolchain/host`, `ui/compositor`, `ui/platform`, `ui/shell`) with zero external crates (`external_crates_allowed = 0`) and strict workspace lints. |
| `rust-toolchain.toml`, `.cargo/config.toml` | Offline toolchain channel selection and deterministic Cargo defaults. |
| `planning/` | Verbatim design handoff (`AuxOS-Roadmap.md`, `auxos.graph.json`, `ready.py`, tests) and working evidence ledger (`state.json`). |
| `build/` | Offline pin manifest (`pins.lock.json`), deterministic unsigned fixture crate (`build/fixture/`), single verification CLI (`verify.py`), and verifier tests (`build/tests/`). |
| `platform/boards/` | Reference x86-64 workstation selection, silicon-diverse alternate, QEMU virtual target, and strict honesty validator (`BOARD`). |
| `boot/` | Versioned UEFI handoff library (`boot/handoff/`, root workspace member), nested target workspace (`boot/Cargo.toml`: `boot/uefi-loader/` for `x86_64-unknown-uefi`, `boot/kernel/` for `x86_64-unknown-none`), and deterministic QEMU UEFI harnesses (`BOOT`, `VM`, `IPC`, `CAPS`, `SMP`, `PORT`, `SURFACE`). Production kernel includes physical frames, W^X 4-level paging, user processes, LAPIC timer preemption, ACPI MADT SMP AP bring-up and multicore scheduling, cross-core TLB shootdown, fault containment, live IPC/CAPS self-tests, and opt-in `port-runtime`/`surface-runtime` features embedding the native PORT scene or SURFACE grant inspector + unrelated peer (`SYS_CLOCK_NS`/`SYS_MAP_ANON`). |
| `runtime/auxos/` | Isolated PORT/SURFACE userspace runtime (`x86_64-auxos-user` target, VM-backed allocator, single-threaded sync, monotonic clock, bundled Inter text/Windfoil, Rune CPU paint path, `procwatch` bridge, native grant inspector scene) plus offline pinned Rune staging tool and cold-QEMU verifiers. Root workspace stays zero-dependency. |
| `ui/compositor/` | `#![forbid(unsafe_code)]` `no_std` protected compositor policy: system prompt/recovery layers over untrusted surfaces, focus/secure attention, hardware-only prompt approval, surface quotas, domain-scoped clipboard, and shell-termination recovery UI (`COMP`, root workspace member). |
| `verify/outcomes/` | Frozen CORPUS outcome benchmark: 100 tasks across 5 categories, 1 development + 10 withheld variants per task (1,100 artifacts), paired direct manipulation scripts, independent category graders, published hashes/split/intervention baseline, and failure accounting (`CORPUS`). |
| `ui/shell/` | `#![forbid(unsafe_code)]` `no_std` desktop shell model: workspaces, keyboard launcher/windows, spring/reduced motion, notifications, file view/search/editor, terminal, task inspector, IME, scaling, bidi runs, screen-reader accessibility, and STORE-backed persistent edits (`SHELL`, root workspace member). |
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
| `proofs/authority/` | Mechanized SMT-LIB2 proof artifacts pinned to exact authority/kernel definitions with a rechecker and pinned Z3: attenuation, revocation, `Admit` refinement, bounded atomic-linearization concurrent transfers, assumptions, unsupported cases, and open concurrency claim (`PROOF`). |
| `spec/authority/` | Executable capability & authority state-machine model, invariant oracle, bounded BFS/10,000-history explorer, and negative fault fixtures (`SPEC`, root workspace member). |
| `spec/tasks/` | Versioned `auxos.task.v1` JSON Schemas, canonical JSON, FIPS 180-4 stable IDs, and dual Rust/Python round-trip consumers (`TASK`, root workspace member). |
| `ui/host/` | Excluded host workspace pinning upstream Rune (`rev 4c14c01b…`) for deterministic Grant Inspector CPU rasterization, semantic trees, and target binding audit (`RUNE`). Supports clean-machine offline builds via `AUXOS_VENDOR_DIR` (ADR-0004 Option B). |
| `docs/adr/` | Architecture Decision Records with invariants, verification methods, and migration triggers. |

## Quickstart Verification (Release 0)

Requirements: pinned Rust toolchains (`stable` and `nightly`), Apple linker/SDK, Python 3.10+, and QEMU/EDK2 firmware as specified in [build/pins.lock.json](build/pins.lock.json). All verification commands run 100% offline.

```sh
# Run the complete aggregate suite (BASE, BOARD, BOOT, VM, PORT, IPC, CAPS, SMP, SURFACE, COMP, DIRECT, SHELL, CORPUS, WASM, HOST, BLOCK, SERV, BUDGET, PROOF, LOCAL, KEYS, STORE, MEM, SPEC, TASK, RUNE)
./build/verify.py verify-r0

# Run individual Release 0 task verifiers (isolated outputs under target/verify-out/<TASK>/)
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
