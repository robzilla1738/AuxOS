# ADR-0053: G5 Final Integration Gate Coordinator — Frozen Protocols, Regression Collection, Open Claims, and Blocked Prerequisites

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G5` (Release 5)
- **Owners**: Release Integration & Final Gate Verification

## Problem

Gate G5 must integrate cross-device continuity (`MOVE`), delegated compute (`POOL`),
comparative testing (`FORK`), verified migration (`MIGRATE`), and the Gate 4
prerequisite (`G4`) on an independently rebuilt release, rerun or collect prior
regressions, preserve failed claims with reproducible counterexamples, and publish an
honest final pass/fail/incomplete report. No component reports, prior regression
reports, or physical/self-host environments are present, and the coordinator must not
implement or fabricate the components it gates.

## Decision

1. **Frozen protocol and environment contract (`verify/g5/`)**:
   - Stdlib-only `g5_gate.py` loads frozen `frozen/protocols.json` (protocol IDs,
     canonical payloads and SHA-256 digests, required metrics, acceptance thresholds,
     and prior-regression scripts/markers) and `frozen/environment.json` prerequisite
     statuses; it never infers protocol IDs from reports.
   - Frozen protocol IDs: `MOVE` `auxos.g5.move.frozen.v1`, `POOL`
     `auxos.g5.pool.frozen.v1`, `FORK` `auxos.g5.fork.frozen.v1`, `MIGRATE`
     `auxos.g5.migrate.frozen.v1`, `G4` `auxos.g5.g4.frozen.v1`, and regressions
     `CORPUS`/`LIFE`/`RECOVER` `auxos.g5.regression.*.frozen.v1`.
   - Frozen thresholds enforce: MOVE physical x86_64+aarch64 handoff with origin
     disconnect, edit preservation, fresh authorization, zero duplicate/unauthorized
     effects; POOL ≥25% modelled median energy reduction with both-ends/transfer/standby
     accounting and ≤1 percentage-point quality loss; FORK 20 held-out comparisons with
     ≥16 correct directions and all errors/uncertainty reported; MIGRATE selected
     property, checked proof artifacts, model coverage, gaps, interrupted migration and
     zero lost acknowledged objects; G4 independent rebuild, ≥2 byte-identical unsigned
     payload digests, booted result, interrupted activation restore, proof scope, zero
     guest native builds, all four separation boundaries true.
2. **Report validation, claims, and regressions**:
   - Component report locations are searched per task (`research/continuity`,
     `research/compute`, `research/prediction`, `research/upgrades`, `verify/g4` or
     `--reports-dir`); reports require schema version, task, protocol ID/hash, status,
     environment class and hardware entries, task metrics, claims, blockers, and
     non-empty redacted artifact digests. Passing reports require empty blockers, all
     claims `pass`, valid metrics, matching environment class, and matching protocol
     digest.
   - Any `fail`/`open` claim must include a reproducible counterexample
     (`reproduction`, `expected`, `observed`; no placeholder values), preserved in
     `open_failed_claims` with deterministic `counterexample_sha256`; a report cannot
     claim `pass` while carrying an open/failed/blocked claim (`claim_conflict`).
   - `--run-regressions` executes the frozen CORPUS, LIFE, and full RECOVER regression
     commands, parses their markers, writes normalized reports/raw outputs under
     `<out-dir>/regressions/<TASK>/`, and keeps missing/failed rows blocking. A
     component report claiming `pass` is downgraded to `blocked` when its frozen
     environment prerequisite is blocked/insufficient.
3. **Honest current status and explicit blockers**:
   - Default marker:
     `G5_DRILL status=incomplete evaluations=MOVE:missing,POOL:missing,FORK:missing,MIGRATE:missing,G4:missing prior_regressions=CORPUS:missing,LIFE:missing,RECOVER:missing open_claims=0 prerequisites=independent_self_host:blocked,native_storage_evidence:available,physical_cross_device:blocked,physical_delegated_compute:blocked,withheld_hardware:blocked blockers=...`;
     exit non-zero unless `status=pass`.
   - **Blocked prerequisites**: `physical_cross_device` (no physical x86_64+aarch64 pair
     with disconnect-mid-handoff), `physical_delegated_compute` (no permitted physical
     worker machines or both-ends/transfer/standby energy measurement),
     `withheld_hardware` (no withheld physical hardware for held-out prediction), and
     `independent_self_host` (no independently rebuilt self-hosted release plus second
     clean machine). `native_storage_evidence` is marked available as tooling exists,
     but no MIGRATE report is present.
   - **Synthetic-report honesty**: even perfect synthetic component reports cannot make
     G5 pass while prerequisites are blocked; the coordinator cannot cryptographically
     prove physical observations and requires independent review of raw artifacts.
   - The harness writes only to `--out-dir`, does not execute component implementations,
     and never updates `planning/state.json`.

## Rejected Alternatives

- **Implementing MOVE/POOL/FORK/MIGRATE/G4 inside the coordinator**: Rejected; G5 is a
  validator/coordinator over frozen protocols and component reports.
- **Inferring protocol IDs/digests, lowering thresholds, or ignoring environment
  blockers when a report says pass**: Rejected; mismatches/threshold violations fail and
  blocked prerequisites downgrade pass claims to blocked.
- **Dropping failed claims/counterexamples or accepting placeholder evidence**: Rejected;
  open/failed claims are preserved with deterministic counterexample digests and
  placeholders are rejected.
- **Letting missing regression reports or prior failures be treated as pass**: Rejected;
  missing/non-pass regression rows block G5, and `--run-regressions` records raw output
  honestly (including RECOVER's blocked physical cases).
- **Modifying planning/state.json or shared service/workspace files from the gate**:
  Rejected; outputs are isolated and ledger decisions require independent verification.

## Invariant

- Gate status is `pass` only when every component report matches its frozen protocol
  digest and thresholds, all environment prerequisites are satisfied, all component
  claims pass with no open/failed claims, all prior regressions are present/pass, and
  every gate honesty boolean holds.
- Missing reports, blocked prerequisites, protocol/threshold mismatches, hidden failed
  claims, missing counterexamples, and non-pass regressions all prevent pass; repeated
  runs with identical inputs produce deterministic output (no timestamps).

## Verification Method

- From the repository root:
  - `python3 -B verify/g5/g5_gate.py`
  - `python3 -B verify/g5/g5_gate.py --out-dir target/verify-out/G5`
  - `python3 -B verify/g5/g5_gate.py --run-regressions --out-dir target/verify-out/G5`
  - `python3 -B -m unittest discover -s verify/g5/tests -v`
- Tests cover missing/failed/blocked rows, protocol mismatches, threshold violations,
  hidden failed claims, missing/placeholder counterexamples, prerequisite overrides,
  regression failures, and deterministic CLI output.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g5`.
- **Blocked**: MOVE/POOL/FORK/MIGRATE/G4 reports and physical/self-host prerequisites
  are absent or blocked; G5 is not passed.

## Migration Trigger

When component reports and qualified environments exist: independently capture
prerequisite evidence (physical x86_64+aarch64 disconnect handoff, two permitted
physical worker machines with measured energy, withheld physical hardware, independent
self-hosted rebuilt release and second clean machine), update the environment file only
through verified capture, and point `--reports-dir`/`--regressions-dir` at authoritative
component reports with frozen protocol IDs unchanged. Preserve any failed claim as an
open reproducible counterexample, never lower thresholds, and require independent
clean-revision verification before any G5 ledger pass. Once G5 evidence is recorded,
fold the coordinator into the release verification entry point while retaining frozen
protocol definitions and honesty tests, and remove the temporary `verify/g5/`
scaffolding/generated output.
