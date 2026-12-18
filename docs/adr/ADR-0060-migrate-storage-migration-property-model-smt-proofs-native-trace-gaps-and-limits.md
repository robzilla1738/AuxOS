# ADR-0060: MIGRATE Storage Migration Property — Software Model, Native SimDisk Traces, SMT Proofs, Reported Gaps, and Hardware Limits

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `MIGRATE` (Release 5)
- **Owners**: Storage & Formal Verification Engineering

## Problem

MIGRATE must specify and check a selected storage migration property over the existing
STORE, UPDATE, and BLOCK concepts, compare observed native transitions against a
deterministic model, report model coverage and implementation gaps, and attach checkable
proof artifacts. No production migration service, storage schema-v2 codec, physical
power-cut rig, flash/NVMe controller caches, or torn-sector hardware exists in this
environment, so the work is scoped as a host software model with native service traces
and explicit hardware/implementation limits.

## Decision

1. **Selected property and abstract model (`research/upgrades/`)**:
   - Property
     `acknowledged_object_retention_across_interrupted_storage_migration`: for every
     acknowledged object `a` on a source STORE branch (stable ID, name, decrypted/
     checksummed bytes) and every interruption `f ∈ {None, BeforeFlush1, AfterFlush1,
     BeforeFlush2, AfterFlush2}` at either the STORE restore publication or the UPDATE
     schema-checkpoint publication, `a` remains readable with identical identity/bytes
     on the unmodified source and on the committed target; target visibility is
     atomic (`Clean` old root with zero objects or `Restored` new root with all objects,
     never partial); schema checkpoint is always 1 or 2, v2 boots under both, v1
     rollback is allowed iff checkpoint=1 and rejected `IncompatibleRollback` after
     checkpoint=2; recovery from durable target/checkpoint state reaches `Migrated`
     (restored target, schema 2, v2 active, v1 rollback denied, zero lost objects) in at
     most two actions.
   - `src/model.rs` defines 6 phases (`SourceReady`, `Exported`, `RestoreInterrupted`,
     `Restored`, `CheckpointInterrupted`, `Migrated`), 4 actions (`Export`, `Restore`,
     `CommitCheckpoint`, `ConfirmComplete`), 5 faults (`None` plus four crash
     boundaries), a deterministic transition table, recovery planner, and 7 model
     invariants checked across 28 phase/transition pairs (120 transition combinations,
     22 valid, 98 invalid rejected).
2. **Native service trace comparison (`src/native.rs`, `src/main.rs`)**:
   - A standalone nested Rust workspace (`auxos-upgrades-drill`, excluded from root
     release workspace) depends by path only on existing `auxos-block-service`,
     `auxos-storage-service` (STORE), and `auxos-update-service` (UPDATE).
   - The native harness performs real stored branch creation/object puts (fixture sizes
     exercising 1 and 3 chunks, `MAX_OBJECTS=4`), STORE `export_branch`,
     `restore_into_clean`, UPDATE signed v1/v2 activation, schema
     `commit_schema_checkpoint(2)`, `verified_boot`, rollback, and reopens durable
     images after every step from a deterministic `SimDisk` that only makes writes
     durable at explicit `flush` boundaries (`BeforeFlush(n)` errors before durability,
     `AfterFlush(n)` makes working bytes durable then errors), matching BLOCK root
     publication's two flush boundaries.
   - For 4 object counts (`0,1,2,4`) × 9 scenarios (clean + 4 restore faults + 4
     checkpoint faults) = 36 scenarios (32 interrupted migrations, 4 clean), 168 trace
     steps compare observed fresh-reopen state (target/source exact objects, lost
     acknowledged objects, checkpoint schema, active version, v2 boot, v1 rollback
     compatibility, result class) to model predictions: 0 mismatches, 0 acknowledged
     objects lost, no partial target ever observed, every interrupted scenario resumed
     to `Migrated` within the bounded recovery loop (≤8 iterations; model proof ≤2
     actions). Native traces cover 14/22 valid model transitions; the remaining 8
     (retry-with-fault while already interrupted) are covered by the Python model check
     and SMT invariant obligations, not single-interruption native runs.
3. **Proof artifacts and rechecker (`proofs/`)**:
   - `proofs/model.json` records the canonical transition table/phases/faults/schema
     ranges/recovery actions/invariants/counts; `proofs/migration.smt2` contains 8
     SMT-LIB2 obligations; `proofs/definitions.json` pins hashes/anchors/extractions
     for 6 source/model files, proof artifact hashes, Z3 pin, assumptions, unsupported
     cases, gaps, and open claims.
   - `proofs/recheck.py` verifies pins/definitions/extractions/proof artifact digests,
     runs an independent Python model/property check (120 combinations, 22 valid
     transitions, invariants, reachability, recovery paths), and runs all SMT
     obligations through pinned Z3 5.5.0 (SHA-256 pinned) requiring each `unsat` when
     available; `--require-z3` makes Z3 mandatory and missing Z3 is recorded as
     `z3.checked=false`, never as a pass.
   - `run_drill.py` builds/runs the native drill, invokes `recheck.py`, writes
     deterministic `native-report.json`, `proof-recheck.json`, and
     `coverage-report.json` under an isolated output directory, and prints:
     `MIGRATE_DRILL status=pass_model scope=software_model hardware=not_tested
     crash_cases=32 clean_cases=4 boundaries=8 object_configs=4 scenarios=36
     trace_steps=168 trace_mismatches=0 acknowledged_objects_lost=0
     model_phases_covered=6/6 model_actions_covered=4/4 model_faults_covered=5/5
     model_boundaries_covered=8/8 model_transitions_checked=22
     native_transitions_covered=14/22 proof_obligations=8 proof_rechecked=1
     z3=5.5.0 z3_checked=1 gaps=2
     gap_ids=inplace_storage_schema_v2_unimplemented,migration_coordinator_and_idempotent_resume_missing`.
4. **Reported implementation gaps and explicit blockers**:
   - **Gap `inplace_storage_schema_v2_unimplemented`**: STORE accepts only state/export
     schema version 1 and `restore_into_clean` requires an empty target; there is no
     in-place schema-v2 layout migration. The native drill observes single-branch
     relocation plus UPDATE checkpoint 1→2, not a v2 storage byte format.
   - **Gap `migration_coordinator_and_idempotent_resume_missing`**: no production
     coordinator/journal binds STORE restore to UPDATE checkpoint commit; retrying
     `restore_into_clean` on a non-empty target fails `TargetNotEmpty`, so the research
     recovery planner inspects durable state to skip/retry. Only one branch/domain within
     fixed STORE caps (`MAX_OBJECTS=4`, `MAX_CHUNKS=12`, `MAX_OBJECT_CHUNKS=3`) is
     covered.
   - **Simulation/assumptions**: `SimDisk` models durability only at explicit flush
     boundaries; fixed test keys (storage master `[0x5a;32]`, UPDATE signing
     `[0x11;32]`) are test-only and never production material; source acknowledged set
     is quiescent with no concurrent writers; UPDATE v1/v2 schema ranges and v2
     active/v1 rollback slots are fixtures; no torn sectors, partial writes,
     reordering, or controller caches are modeled.
   - **Physical**: no physical hardware, real power-cut rig, NVMe/flash controller
     caches, torn-sector behavior, driver/IOMMU integration, source media failure, or
     crashes during source setup/export/UPDATE stage/activation are tested
     (`hardware=not_tested`); this is not a production migration qualification.

## Rejected Alternatives

- **Claiming a completed schema-v2 in-place migration or production coordinator**:
  Rejected; both implementation gaps are detected and reported in every report/marker
  and the drill scopes itself to relocation + checkpoint modeling.
- **Ignoring interruption boundaries or testing only clean migrations**: Rejected; all
  four flush faults at both publish paths are injected across four object counts,
  with fresh-reopen observation after every step.
- **Hiding model transitions not exercised natively or claiming Z3 recheck without
  pinned Z3**: Rejected; coverage reports 14/22 native transitions and the remaining 8
  are covered by model/SMT checks; missing pinned Z3 records `z3_checked=0` unless
  `--require-z3` fails.
- **Editing service sources without re-pinning definitions/proofs or using production
  keys in fixtures**: Rejected; definition hashes are pinned/rechecked and test keys
  are explicitly research-only and excluded from shipped artifacts.
- **Presenting host SimDisk traces as physical power-loss evidence**: Rejected; scope
  is `software_model` with `hardware=not_tested`.

## Invariant

- Every modeled and native transition preserves acknowledged object identity/bytes on
  source and committed target, keeps target visibility atomic (never partial), keeps
  schema checkpoint within {1,2} with correct v2 boot/v1 rollback compatibility, and
  reaches `Migrated` within the bounded recovery bound from every non-initial phase.
- Every native trace step matches the abstract model or fails the scenario; every
  pinned file/definition/proof hash matches; all 8 SMT obligations are `unsat` under
  pinned Z3 when checked; gaps and unsupported hardware/concurrency cases remain
  explicitly reported.

## Verification Method

- From the repository root:
  - `cargo +stable test --offline --locked --manifest-path research/upgrades/Cargo.toml`
  - `cargo +stable clippy --offline --manifest-path research/upgrades/Cargo.toml --all-targets -- -D warnings`
  - `cargo +stable fmt --manifest-path research/upgrades/Cargo.toml -- --check`
  - `python3 -B research/upgrades/run_drill.py --out-dir target/verify-out/MIGRATE`
  - `python3 -B research/upgrades/proofs/recheck.py --report target/verify-out/MIGRATE/proof-recheck.json`
- `recheck.py` standalone marker:
  `MIGRATE_PROOF status=pass_model scope=software_model hardware=not_tested obligations=8 pinned_definitions=6 proof_artifacts=1 model_valid_transitions=22 model_violations=0 z3=5.5.0 z3_checked=1 gaps=2`.
- Tests cover deterministic report/trace stability, acknowledged retention, gap
  evidence, and independent pin/model checking.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-migrate`.
- **Blocked**: physical power-loss/flash/storage qualification, schema-v2 in-place
  migration, and production migration coordination are unverified/missing.

## Migration Trigger

When a production storage schema-v2 migration and persistent migration coordinator
land: replace the research harness restore/checkpoint orchestration with the production
migration API, keep `migration.smt2`/`model.json` as the model contract, extend/re-pin
the model to cover the v2 codec and idempotent/journaled resume transitions, and rerun
proof recheck and native traces against the production implementation. Remove
research-only test keys/`SimDisk` scaffolding from shipped artifacts, keep deterministic
host drill tests where useful, and add real power-cut/torn-sector/controller-cache
hardware testing on qualified media before claiming physical migration evidence. Any
service source change requires re-pinning `proofs/definitions.json` and rechecking all
obligations; only independent clean-revision verification may record a ledger pass.
