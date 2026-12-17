# ADR-0003: Workspace Layout, Ownership Boundaries, and Evidence Ledger

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `BASE` (Release 0)
- **Owners**: Program & Release Engineering

## Problem

AuxOS spans 64 tasks across six releases (`G0`–`G5`) where independent subsystems (`BOOT`, `SPEC`, `RUNE`, `BOARD`, `TASK`, and their descendants) execute concurrently once `BASE` passes. Without crisp repository ownership boundaries, isolated verification output paths, and a tamper-evident distinction between implementation and independent review, parallel workers can corrupt shared manifests, pollute source trees with build artifacts, or prematurely mark unverified tasks as passed.

## Decision

1. **Verbatim planning handoff and working ledger (`planning/`)**:
   - Store all 7 handoff artifacts (`START-HERE.md`, `AuxOS-Roadmap.md`, `AuxOS-Roadmap.pdf`, `auxos.graph.json`, `state.empty.json`, `ready.py`, `test_ready.py`) verbatim in `planning/`.
   - Maintain the working ledger at `planning/state.json` (initialized from `state.empty.json`) and store reviewed evidence bundles under `planning/evidence/<TASK_ID>/` so `ready.py` can validate `graph_sha256`, `roadmap_sha256`, and each evidence artifact's SHA-256 within the ledger directory.
2. **Staged root Cargo workspace registration**:
   - Root `Cargo.toml` starts with `members = ["build/fixture"]` for `BASE` so sibling subsystem tasks can develop in parallel using self-contained local `[workspace]` manifests and isolated target directories without root merge conflicts.
   - Register subsystem crates into the root workspace explicitly during integration after each task passes independent verification.
3. **Directory ownership aligned with `auxos.graph.json`**:
   - Each task maps to its `suggested_path` (`build/`, `boot/`, `spec/authority/`, `spec/tasks/`, `platform/boards/`, `ui/host/`, etc.) as its primary ownership boundary.
4. **Isolated verification outputs**:
   - Routine verification runs write logs, JSON reports, and temporary Cargo target directories to `target/verify-out/<TASK_ID>/` (git-ignored) and OS temporary directories. Source trees remain clean after running `./build/verify.py`.
5. **Implementation vs. evaluation separation**:
   - Implementers never write their own `passed` entry into `planning/state.json`. An independent verifier re-runs checks on a clean committed revision, stores the reviewed evidence file under `planning/evidence/<TASK_ID>/`, and records the pass in `planning/state.json`.

## Rejected Alternatives

- **Pre-register all future crates as empty stubs in root `Cargo.toml`**: Rejected because empty stubs violate the zero-placeholder rule, create immediate merge conflicts across parallel workers, and mask missing implementations.
- **Write verification logs directly into `build/` or `planning/` on every run**: Rejected because routine runs would dirty the git working tree and risk mixing unreviewed scratch outputs with independently signed-off ledger evidence.
- **Allow implementers to self-certify `planning/state.json`**: Rejected by `planning/START-HERE.md` ("Separate implementation from evaluation") and `planning/AuxOS-Roadmap.md` section 17 ("Mark a task passed only after verification").

## Invariant

- The 7 handoff files in `planning/` remain byte-for-byte identical to their pinned digests unless formally re-baselined and revalidated.
- Running `./build/verify.py verify-base` leaves zero untracked or modified files in tracked source directories.
- `python3 planning/ready.py --state planning/state.json` validates every recorded pass's required metadata fields and artifact SHA-256 without error.

## Verification Method

- `./build/verify.py check-graph` validates `planning/state.empty.json`, `planning/state.json`, and all 6 unit tests in `planning/test_ready.py` with `python3 -B`.
- `./build/verify.py check-pins` verifies exact SHA-256 hashes of `planning/auxos.graph.json`, `planning/AuxOS-Roadmap.md`, and `Cargo.lock`.
- `build/tests/test_verify.py` verifies isolated output directories and confirms no `target/` artifacts leak into `build/fixture/`.

## Migration Trigger

Revisit this ADR when:
- Integrating passed Release 0 subsystems (`BOOT`, `SPEC`, `TASK`, `RUNE`) into the root Cargo workspace members list (ensuring `no_std`/bare-metal crates with custom targets remain cleanly partitioned via workspace `exclude` or explicit target configs so `cargo test --workspace` stays green on host).
- Advancing to `G4` self-hosting, where the ledger and verification entry point run natively on AuxOS rather than a development host.
