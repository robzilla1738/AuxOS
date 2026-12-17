# AuxOS

AuxOS is a standalone operating system built around a Rust capability microkernel, isolated system services, a Rune desktop surface, and bounded agent delegation.

> Build a computer where a person can delegate a task, explore alternatives, inspect evidence, and keep control of the outcome.

## Repository Layout

| Path | Ownership / Role |
| --- | --- |
| `planning/` | Verbatim design handoff (`AuxOS-Roadmap.md`, `auxos.graph.json`, `ready.py`, tests) and working evidence ledger (`state.json`). |
| `build/` | Offline pin manifest (`pins.lock.json`), deterministic unsigned fixture crate (`build/fixture/`), verification CLI (`verify.py`), and verifier tests (`build/tests/`). |
| `docs/adr/` | Architecture Decision Records with invariants, verification methods, and migration triggers. |
| `Cargo.toml`, `Cargo.lock` | Root Rust workspace configuration and offline dependency lockfile. |
| `rust-toolchain.toml`, `.cargo/config.toml` | Offline toolchain channel selection and deterministic Cargo defaults. |

Additional subsystem paths (`boot/`, `spec/`, `platform/`, `ui/`, `kernel/`, `runtime/`, `services/`, `drivers/`, `verify/`) follow the dependency graph in [auxos.graph.json](planning/auxos.graph.json).

## Quickstart Verification (BASE)

Requirements: pinned Rust toolchains (`stable` and `nightly`), Python 3.10+, and QEMU/EDK2 firmware as specified in [build/pins.lock.json](build/pins.lock.json). All BASE commands run 100% offline.

```sh
# 1. Verify pinned toolchains, firmware digests, Cargo.lock, and handoff integrity
./build/verify.py check-pins

# 2. Validate task dependency graph and planning unit tests
./build/verify.py check-graph

# 3. Run Rust tests, clippy, rustfmt, fixture checks, and Python verifier tests
./build/verify.py test

# 4. Build two clean unsigned fixtures in separate directories and verify SHA-256 identity
./build/verify.py repro-build

# 5. Run the complete BASE verification suite (outputs written to target/verify-out/BASE/)
./build/verify.py verify-base

# 6. Run individual Release 0 task verifiers or the aggregate Release 0 suite
./build/verify.py verify-board
./build/verify.py verify-boot
./build/verify.py verify-spec
./build/verify.py verify-task
./build/verify.py verify-rune
./build/verify.py verify-r0
```

Inspect task readiness directly via the planning helper:

```sh
python3 planning/ready.py --state planning/state.json
python3 planning/ready.py --show BASE
```

## Governance and Documentation

- [AGENTS.md](AGENTS.md) — Engineering rules, trust boundaries, and evidence discipline
- [CONTRIBUTING.md](CONTRIBUTING.md) — Task dispatch, ADR workflow, and review standards
- [SECURITY.md](SECURITY.md) — Security reporting path, TCB scope, and release blockers
- [docs/adr/ADR-0001-reproducible-workspace-and-pinning.md](docs/adr/ADR-0001-reproducible-workspace-and-pinning.md)
- [docs/adr/ADR-0002-capability-microkernel-trust-boundaries.md](docs/adr/ADR-0002-capability-microkernel-trust-boundaries.md)
- [docs/adr/ADR-0003-workspace-layout-and-evidence-ledger.md](docs/adr/ADR-0003-workspace-layout-and-evidence-ledger.md)
- [docs/adr/ADR-0004-workspace-topology-and-offline-vendoring.md](docs/adr/ADR-0004-workspace-topology-and-offline-vendoring.md)
