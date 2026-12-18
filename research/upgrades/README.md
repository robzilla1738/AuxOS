# AuxOS Release 5 — MIGRATE: Verified Storage Migration Property (Software Model)

Task **MIGRATE** (`research/upgrades`) specifies and checks a selected storage migration
property over the existing `services/storage` (STORE), `services/update` (UPDATE), and
`services/block` (BLOCK) concepts, compares every observed native transition with a
deterministic migration model, and reports model coverage plus implementation gaps.

> **Scope: software model only (`status=pass_model`, `hardware=not_tested`).**
> All evidence comes from a host deterministic model, host `SimDisk` crash injection at
> explicit block flush boundaries, and existing service crates built for the host. This is
> **not** a migration claim for physical hardware, real power cuts, flash/NVMe controller
> caches, torn sectors, or a production migration service.

## Selected property

**Property ID:** `acknowledged_object_retention_across_interrupted_storage_migration`

Let `A` be the acknowledged objects on a source STORE branch, confirmed by STORE writes
before migration starts (stable object IDs, names, and decrypted/checksummed bytes). The
modeled migration protocol is:

1. `Export`: read-only STORE `export_branch` into a checksummed `AUXEXP01` blob.
2. `Restore`: STORE `restore_into_clean` publishes the complete branch onto a clean target
   block volume through BLOCK's two-boundary copy-on-write root publish.
3. `CommitCheckpoint`: UPDATE `commit_schema_checkpoint(2)` publishes schema checkpoint 2
   through the same two-boundary root publish while release v2 (schema range `[1,2]`) is
   active and release v1 (schema range `[1,1]`) is the previous rollback slot.

For every acknowledged object `a ∈ A` and every interruption `f ∈ {None, BeforeFlush1,
AfterFlush1, BeforeFlush2, AfterFlush2}` at either publish:

- **Retention:** `a` remains readable with the same ID, name, and decrypted bytes on the
  unmodified source, and on the restored target once the restore root is durable.
  No acknowledged object is lost.
- **Atomic visibility:** target state is either `Clean` (old root, zero acknowledged
  objects exposed) or `Restored` (new root, all acknowledged objects exact), never a
  partial target. `BeforeFlush1`, `AfterFlush1`, and `BeforeFlush2` mount the old root;
  `AfterFlush2` durably commits the new root even though the API reports `Device(Io)`;
  `None` reports `Ok`.
- **Checkpoint/rollback safety:** checkpoint schema is always 1 or 2. Committed checkpoint
  publish yields schema 2; v2 active boot succeeds under both checkpoints; v1 rollback is
  allowed iff checkpoint = 1 and rejected with `IncompatibleRollback` after checkpoint = 2.
  Uncommitted checkpoint faults leave checkpoint 1 with the restored target intact.
- **Recovery:** the deterministic recovery planner (inspect durable target branch presence
  and UPDATE checkpoint, then skip/retry `Restore` / `CommitCheckpoint` / `ConfirmComplete`)
  drives the native recovery loop from reopened durable observations after every scenario
  and reaches `Migrated` (target fully restored, schema 2, v2 boot active, v1 rollback denied,
  0 acknowledged objects lost) in at most two recovery actions from every non-initial model
  phase, and within eight bounded loop iterations in the native driver.

## Artifacts

| Path | Purpose |
| --- | --- |
| `src/model.rs` | Deterministic abstract state machine: 6 phases, 4 actions, 5 faults (4 crash boundaries), transition table, recovery planner, model invariants. |
| `src/native.rs` | Native host harness over `auxos-block-service`, `auxos-storage-service`, and `auxos-update-service`: fixtures, `SimDisk`, fault injection, state observation, observed-vs-model comparison, gap probe. |
| `src/report.rs` | Deterministic JSON report writer (native traces, coverage counts, gaps). |
| `src/main.rs` | `migrate-drill` binary; writes native report JSON. |
| `tests/migration_drill.rs` | Deterministic tests for trace agreement, acknowledged retention, report stability, and gap evidence. |
| `proofs/migration.smt2` | 8 SMT-LIB2 obligations (all `unsat`), pinned Z3 5.5.0. |
| `proofs/model.json` | Canonical machine-readable transition table, phases, faults, release schema ranges, recovery actions, invariants, expected counts. |
| `proofs/definitions.json` | Pinned hashes and anchors for service/model files, extracted native definitions, proof artifact hash/obligations, pinned Z3, assumptions, unsupported cases, gaps, open claims. |
| `proofs/recheck.py` | Verifies pins/anchors/extractions/proof hashes, cross-checks pinned SMT schema/enum encodings against the model, runs an independent Python model/property check (120 transition combinations, 22 valid transitions, invariants, reachability, recovery paths), and runs all SMT obligations through pinned Z3 when available. |
| `run_drill.py` | Builds/runs `migrate-drill`, runs `recheck.py`, writes the coverage report, and prints the `MIGRATE_DRILL` line. |

The crate is a standalone workspace (`[workspace]` in `Cargo.toml`) with path dependencies
only on existing AuxOS crates; it is **not** part of the release workspace build graph.
The root `Cargo.toml` and all shared files are untouched.

## Observed native transitions vs migration model

The native harness performs the actual service operations and reopens durable volumes after
each step:

- STORE fixture: `StorageService::open`, `create_domain`, `create_branch`, `put_object`
  (`MAX_OBJECTS = 4`; object content sizes exercise 1 and 3 chunks), `export_branch`,
  `restore_into_clean`, and `read_object`/`object_id_by_name`/`branch_object_count` for
  exact retention checks.
- UPDATE fixture: `UpdateService::format`, signed v1/v2 stage/activate (v2 active, v1
  previous), `commit_schema_checkpoint(2)`, `verified_boot`, `checkpoint`, and
  `rollback_to_previous` on a cloned durable image.
- Crash injection: `SimDisk` makes writes durable only at `flush`; `BeforeFlush(n)` errors
  before durability, `AfterFlush(n)` makes working durable then errors. Each fresh disk
  handle starts at flush 1 for the operation under test, matching BLOCK `publish_entry`'s
  flush 1 (bank/manifest) and flush 2 (root slot).

After every action the harness observes a fresh reopen from durable sectors only:
target branch presence/count/exact object matches, source exact object matches,
acknowledged objects lost (missing from both source and committed target), checkpoint
schema, active version, v2 active boot, and v1 rollback compatibility. Every trace step
compares this observation and the result class (`ok` / `err_device_io`) with the model's
predicted post-state (`src/model.rs::ModelState::apply`). A scenario fails on any mismatch.
`native-report.json` contains every scenario and step with predicted and observed fields.

The native matrix runs 4 object configurations (`0, 1, 2, 4` acknowledged objects) × 9
scenarios (`clean`, 4 restore faults, 4 checkpoint faults) = **36 scenarios**
(**32 interrupted migrations**, 4 clean), **168 trace steps**, **0 mismatches**,
**0 acknowledged objects lost**. Every interrupted scenario is also resumed to completion
using the recovery planner over durable state.

## Model coverage and proof results

| Dimension | Coverage |
| --- | --- |
| Model phases | 6/6 (`SourceReady`, `Exported`, `RestoreInterrupted`, `Restored`, `CheckpointInterrupted`, `Migrated`) |
| Model actions | 4/4 (`Export`, `Restore`, `CommitCheckpoint`, `ConfirmComplete`) |
| Faults | 5/5 (`None`, `BeforeFlush1`, `AfterFlush1`, `BeforeFlush2`, `AfterFlush2`) |
| Crash boundaries exercised natively | 8/8 (Restore and CommitCheckpoint × 4 flush faults) |
| Transition combinations mechanized | 120 (6×4×5); 22 valid transitions, 98 invalid combinations rejected |
| Native distinct model transitions covered | 14/22 |
| Remaining model transitions | 8/22: retry-with-fault while already interrupted (`RestoreInterrupted/Restore` × 4 crash faults; `CheckpointInterrupted/CommitCheckpoint` × 4 crash faults); checked by Python model check and SMT invariant obligations, not single-interruption native runs |
| Model invariants | 7 listed in `model.json`; 28 phase/transition invariant checks, 0 violations |
| Recovery paths | 5/5 non-initial phases reach `Migrated` within ≤2 actions (4 phases ≤2; `Migrated` confirms) |
| Native scenarios | 36 (32 crash cases, 4 clean), 0 trace mismatches |
| Acknowledged retention | 0 lost across every observation; source intact in all scenarios; committed target exact in all scenarios; no partial target ever observed |
| Proof obligations | 8/8 `unsat` with pinned Z3 5.5.0 (sha256 `742c...6191`) and 0 mechanized Python violations |
| Pinned definitions | 6 files pinned by SHA-256 plus anchors and runtime extraction from service/model sources |

Proof obligations in `migration.smt2`:

1. `migration.block_publish_old_or_new_no_torn`
2. `migration.restore_faults_retain_acknowledged_object`
3. `migration.restore_target_never_partial`
4. `migration.checkpoint_faults_old_or_new_with_rollback_rule`
5. `migration.migrated_state_schema_safe_and_target_complete`
6. `migration.recovery_plan_reaches_migrated_within_two_steps`
7. `migration.all_transitions_preserve_invariant`
8. `migration.two_step_interruption_to_migrated_retains_acknowledged_object`

Pinned Z3 handling: `recheck.py` locates `AUXOS_Z3`, `/opt/homebrew/bin/z3`,
`/usr/local/bin/z3`, `/usr/bin/z3`, or `PATH`, accepts only Z3 version 5.5.0 with the pinned
SHA-256, and requires every SMT obligation to be `unsat`. If that pinned binary is not
available, it still verifies all pinned hashes/anchors/extractions/proof artifacts and runs
the independent Python model checker, recording `z3.checked=false` rather than claiming an
SMT recheck; `--require-z3` makes Z3 mandatory.

## Implementation gaps (reported, not hidden)

1. **`inplace_storage_schema_v2_unimplemented`** — `services/storage` accepts only
   `STATE_SCHEMA_VERSION = 1` and `EXPORT_SCHEMA_VERSION = 1`; unknown state/export
   schemas return `UnsupportedSchema` / `UnsupportedExportSchema`. There is no schema v2
   state/export codec, no in-place migration API, and `restore_into_clean` requires an empty
   target. The native drill therefore observes **single-branch relocation + UPDATE schema
   checkpoint 1→2**, not a schema v2 STORE byte-layout migration. The formal model proves
   the checkpoint/schema safety contract but does not implement a v2 storage format.
2. **`migration_coordinator_and_idempotent_resume_missing`** — No production coordinator or
   journal binds STORE restore to UPDATE checkpoint commit. `restore_into_clean` rejects a
   non-empty target (`TargetNotEmpty` on retry, confirmed by `probe_implementation_gaps`, which
   also confirms the rejected retry leaves the restored durable target byte-for-byte intact),
   while `commit_schema_checkpoint` is idempotent for an unchanged schema (reopened durable
   checkpoint verified). The research harness recovery planner must inspect target branch
   presence and checkpoint state to skip/retry; only one branch is exported/restored per migration.

## Assumptions

- Scope is the host software model; deterministic test keys and `SimDisk` are used and no
  physical migration result is claimed.
- The acknowledged object set is fixed/quiescent before migration; no concurrent writer
  mutates the source during export, restore, or checkpoint commit.
- `SimDisk` models durability only at explicit flush boundaries; no torn sectors, partial
  writes, reordering, controller caches, or real power-cut behavior.
- Native scope is one branch/domain within STORE fixed caps (`MAX_OBJECTS=4`,
  `MAX_CHUNKS=12`, `MAX_OBJECT_CHUNKS=3`); snapshots/multi-branch/whole-store migration are
  out of scope.
- UPDATE release v1 supports schema `[1,1]`, release v2 supports `[1,2]`, v2 is active
  before migration, and v1 is the previous rollback slot. STORE state/export schema bytes
  remain v1 (gap 1).
- The recovery planner lives in this research harness; it assumes durable target/checkpoint
  state can be inspected and that restore/checkpoint operations are safe to skip or retry.
- Test-only keys: storage master key `[0x5a;32]` and UPDATE signing key `[0x11;32]` are
  deterministic research fixtures only; never use them for production data or releases.

## Verification

```sh
cargo +stable test --offline --locked --manifest-path research/upgrades/Cargo.toml
cargo +stable clippy --offline --manifest-path research/upgrades/Cargo.toml --all-targets -- -D warnings
cargo +stable fmt --manifest-path research/upgrades/Cargo.toml -- --check
python3 -B research/upgrades/run_drill.py --out-dir target/verify-out/MIGRATE
python3 -B research/upgrades/proofs/recheck.py --report target/verify-out/MIGRATE/proof-recheck.json
```

`run_drill.py` writes `native-report.json`, `proof-recheck.json`, and `coverage-report.json`
under the chosen output directory (isolated `target/verify-out/MIGRATE` by default; use
`--verbose` to print paths). It prints:

```
MIGRATE_DRILL status=pass_model scope=software_model hardware=not_tested crash_cases=32 clean_cases=4 boundaries=8 object_configs=4 scenarios=36 trace_steps=168 trace_mismatches=0 acknowledged_objects_lost=0 model_phases_covered=6/6 model_actions_covered=4/4 model_faults_covered=5/5 model_boundaries_covered=8/8 model_transitions_checked=22 native_transitions_covered=14/22 proof_obligations=8 proof_rechecked=1 z3=5.5.0 z3_checked=1 gaps=2 gap_ids=inplace_storage_schema_v2_unimplemented,migration_coordinator_and_idempotent_resume_missing
```

`recheck.py` standalone prints:

```
MIGRATE_PROOF status=pass_model scope=software_model hardware=not_tested obligations=8 pinned_definitions=6 proof_artifacts=1 model_valid_transitions=22 model_violations=0 z3=5.5.0 z3_checked=1 gaps=2
```

Tests are deterministic: `SimDisk` has no randomness or wall-clock dependence, all object
contents/keys/addresses are fixed fixtures, and the report-stability test compares two full
native runs byte-for-byte.

## Limits and unsupported cases

- Physical hardware, power-cut rigs, NVMe/flash controller caches, torn sectors, driver and
  IOMMU integration are not tested (`hardware=not_tested`).
- No in-place storage schema v2 layout conversion, migration journal, or production
  coordinator exists; single-branch export/restore only.
- Concurrent writers, multiple migration coordinators, crashes during source setup/export,
  source media failure, and UPDATE stage/activation interruption are outside this drill
  (UPDATE's own drill covers A/B activation/staging faults).
- Unbounded object counts/depths beyond fixed STORE limits and counter overflow are not
  modeled.

## Temporary scaffolding / removal plan

- `SimDisk`, crash plans, test keys, abstract model, proof artifacts, and the standalone
  `research/upgrades` crate are research-only and excluded from the root release workspace.
  Do not link them into shipped images or production services.
- When a production storage schema-v2 migration and persistent migration coordinator land,
  replace the harness restore/checkpoint orchestration with the production migration API,
  keep `migration.smt2`/`model.json` as the model contract, and re-pin/extend the model to
  cover the v2 codec and in-place journal transitions. Re-run `recheck.py` and native traces
  against the production implementation.
- Keep the deterministic host drill as a regression harness if useful, but remove the
  research-only keys from all shipped artifacts and delete temporary scaffolding once the
  product migration tests cover the same property on supported hardware. Any service source
  change requires re-pinning `proofs/definitions.json` and rechecking all obligations.
