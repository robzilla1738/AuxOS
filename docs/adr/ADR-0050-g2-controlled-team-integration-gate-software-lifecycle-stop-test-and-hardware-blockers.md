# ADR-0050: G2 Controlled Team Integration Gate — Seeded Lifecycle, Stop Test, Scorecard, and Physical Device Blockers

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `G2` (Release 2)
- **Owners**: Release Gating & Agent Systems Verification Engineering

## Problem

Gate G2 must integrate the controlled agent team, task-tree accounting, evidence,
task-inspector, and device-quiescence contracts, run 1,000 seeded lifecycle scenarios,
verify the 100-job/1,000-grant stop test (<50 ms p99 in the modeled control plane), and
publish the Release 2 scorecard. The environment has no qualified physical GPU/NPU or
real device telemetry/reset path, so a deterministic software integration harness is
required that proves the modeled invariants while keeping real hardware rows and G2
itself blocked.

## Decision

1. **Deterministic software integration harness (`verify/g2/`)**:
   - Python stdlib-only `model.py` and `drill.py` model the task-tree budget ledger,
     agent-group lifecycle (parent + two child agents, attenuated rights, typed
     handoffs, leases/generations, checkpoints, halt/revoke, restart/reboot,
     top-down reauthorization), bounded software device queue (reservation, reset and
     quarantine outcomes), hash-chained/HMAC-anchored redacted evidence, and task
     inspector snapshots/actions.
   - Default 1,000 seeded lifecycle scenarios (`DEFAULT_SCENARIOS = 1000`, default seed
     `0x47325F32303236`) shuffle four required events with note work: **halt one
     child**, **revoke the parent**, **restart the model host**, and **reboot the
     machine**. Scenarios verify one exactly-once local report commit per scenario,
     no post-revocation/stale-lease/branch admissions, no duplicate commits, no revived
     authority tokens, zero unexplained budget overruns/leaked allocations, balanced
     accounting, quiescent post-stop ledger, anchored redacted evidence with no secret
     leaks, deterministic quarantine/CPU fallback, and inspector protected-action
     denial (`approve_release` refused).
   - `run_stop_test(seed)` models 100 active jobs × 10 grants (1,000 grants) under a
     revoked root branch with 4 deterministic software control-plane shards and job
     admission gates closed after all 10 grants revoke. It reports conservative p99
     software ticks (`p99_stop_to_closed_ms = 24.863`, target `< 50 ms`), a pre-stop
     admission control probe, 3,005 later-admission probes all denied
     (`later_admissions=0`), separate CPU quiescence (100 completions, 0 timeouts/
     quarantines), and separate software device quiescence (20 jobs: 16 simulated GPU +
     4 simulated NPU; reset/clear/timeout/quarantine accounting).
   - Evidence controls explicitly test hash-chain tamper, checkpoint tamper, deletion,
     and secret-leak redaction. Reports/markers are deterministic with
     `transcript_sha256` and `scenario_digest`.
2. **Release 2 scorecard and honesty semantics**:
   - 12 rows: 9 software-model rows (seed coverage, zero post-revocation admission, zero
     duplicate commit, zero unexplained overrun/leak, integrated team/effects/evidence/
     inspector, stop p99 target, zero later admissions, CPU quiescence, software device
     quiescence) and 3 hardware rows always `blocked` (`real_gpu_accounting_error_bound`,
     `real_device_quiescence`, `physical_npu_qualification`).
   - Software status is `pass_software_model_hardware_blocked` with
     `gate_status=blocked_missing_hardware_evidence`, `g2_passed=0`, `scorecard_met=0`,
     and top-level `device_quiescence=blocked`. The harness never claims G2 passed and
     never writes `planning/state.json`.
   - Failures in any lifecycle invariant, stop target, evidence control, or software
     scorecard row produce `G2_DRILL status=fail` and exit 1; default markers remain
     deterministic for a seed/scenario count.
3. **Explicit software/simulation/physical blockers**:
   - **Physical**: no qualified physical GPU connected via PCIe/IOMMU/MMIO with
     firmware/VBIOS, command processor, hardware reset/VRAM-clear confirmation,
     telemetry/energy/thermal counters, or independent reference harness; no physical
     NPU attached (`pending_physical_probe`); no native DMA/IO/BUDGET integration with
     hardware.
   - **Simulation**: GPU/NPU fixtures, device reset/clear/quarantine outcomes, CPU/device
     energy and latency ticks, control-plane p99, and agent/ledger/evidence/inspector
     models are deterministic software models (`qualification=simulated_fixture_model`,
     `software_integration_harness`, `latency_model=deterministic_software_ticks`,
     `wall_clock_claimed=false`), not production services or wall-clock measurements.
   - **Gate status**: G2 is **not passed**; `g2_passed=0` while hardware rows remain
     blocked, and independent clean-revision verification of real services/hardware is
     required before any ledger pass.

## Rejected Alternatives

- **Reporting G2 pass from the passing software lifecycle/stop-test rows**: Rejected;
  any missing hardware row yields `blocked_missing_hardware_evidence`, `g2_passed=0`,
  and exit non-zero unless explicitly evaluating software-only status.
- **Replacing the 1,000-seed lifecycle or 100-job/1,000-grant stop probe with a trivial
  sample**: Rejected; default/authoritative runs require 1,000 scenarios and the full
  1,000-grant probe with deterministic seeding and 3,005 later-admission probes.
- **Modeling p99 ticks as measured latency or fixture reset outcomes as hardware
  quiescence**: Rejected; labels separate deterministic ticks, software device
  quiescence, and blocked real-device quiescence.
- **Flattening CPU, software-device, and real-device quiescence into one claim**:
  Rejected; the three are reported separately with real device rows blocked.
- **Allowing hidden secret details or unprotected inspector actions**: Rejected;
  evidence chain/checkpoint controls and protected-action denial are enforced and
  tested.

## Invariant

- All 1,000 seeded lifecycle scenarios preserve exactly-once local report commitment,
  revoked/stale authority rejection, generation/epoch invalidation without token
  revival, atomic budget conservation, zero leaks/unexplained charges, and redacted
  tamper-evident evidence.
- The stop test admits pre-stop control, closes all 100 job gates only after all 10
  grants per job revoke, denies every later-admission probe, and keeps CPU/software-
  device quiescence separate from blocked real-device quiescence.
- Scorecard hardware rows remain blocked and `g2_passed=0`; any software/hardware
  failure fails closed with deterministic reporting.

## Verification Method

- From the repository root:
  - `python3 -B verify/g2/drill.py`
  - `python3 -B verify/g2/drill.py --seed 0x1234 --report /tmp/auxos-g2-report.json --out-dir /tmp/auxos-g2-out`
  - `python3 -B -m unittest discover -s verify/g2/tests -v`
- Expected deterministic markers (default seed):
  - `G2_LIFECYCLE status=pass_software_model scenarios=1000 required_scenarios=1000 acceptance_scenarios_met=1 seed=20040107791757878 passed=1000 failures=0 reports_committed=1000 post_revocation_admissions=0 duplicate_local_commits=0 unexplained_budget_overruns=0 leaked_allocations=0 evidence_integrity_failures=0 secret_leaks=0 ...`,
  - `G2_STOP_TEST status=pass_software_model active_jobs=100 grants=1000 p99_stop_to_closed_ms=24.863 ... target_ms=50.0 p99_target_met=1 later_admissions=0 later_admission_probes=3005 ...`,
  - `G2_DRILL status=pass_lifecycle_software gate_status=blocked_missing_hardware_evidence g2_passed=0 scenarios=1000 ... scorecard=pass_software_model_hardware_blocked scorecard_met=0 hardware_rows_missing=1 ... device_quiescence=blocked ... physical_gpu=blocked physical_npu=blocked ...`.
- Tests cover determinism, lifecycle safety invariants, stop workload/latency/probe
  invariants, scorecard failure enforcement, timeout/quarantine separation, evidence
  redaction/tamper, inspector denial, and CLI end-to-end behavior.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-g2`.
- **Blocked**: qualified physical GPU/NPU, real telemetry/error bounds, hardware
  reset/VRAM clear quiescence, and integrated native device/budget paths are absent.

## Migration Trigger

When real integrated G2 runtime and qualified GPU/NPU hardware exist: replace the
Python lifecycle/evidence/device/inspector models with thin adapters over the real
`services/agents`, `services/effects`, `services/evidence`, `services/accounting`,
task inspector, and native driver/control-plane paths; run the same 1,000 seeded
sequences and 100-job/1,000-grant stop probe with reproducible control-plane timestamps
and real device queues; wire real hardware reset/memory-clear/counters/telemetry and
independent reference measurements on a named qualified target. Only after independent
clean-revision verification accepts the measured error bounds and full CPU/device
quiescence evidence may hardware scorecard rows and `g2_passed` change; keep the
deterministic lifecycle/stop/evidence/scorecard tests as regression coverage and delete
the temporary `verify/g2` scaffolding and software-only warnings once the real gate owns
the suite.
