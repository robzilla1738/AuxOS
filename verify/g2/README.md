# AuxOS Release 2 — Integration Gate G2 Software Harness (`verify/g2`)

Deterministic, offline, Python 3.10+ standard-library software integration harness implementing
roadmap task **G2** (Release 2): controlled agent team, device accounting and task inspector
integration, 1,000 seeded lifecycle runs, the 100-job/1,000-grant stop test, Release 2 scorecard
rows, and a separate honest report for real device quiescence.

## Scope label and pass semantics (read first)

**This is a software integration harness, not a physical device qualification.** Every lifecycle
fault, device queue, counter, reset, quarantine, quiescence completion and stop-test latency tick
in this directory is a deterministic software model (`software_integration_harness`,
`simulated_fixture_model`). Physical GPU/NPU qualification is **BLOCKED** in this environment:

- The harness prints `G2_DRILL status=pass_lifecycle_software ... device_quiescence=blocked ...`
  when all software-model lifecycle, stop-test, evidence and software-scorecard rows pass.
- It also prints `gate_status=blocked_missing_hardware_evidence`, `g2_passed=0`,
  `hardware_rows_missing=1`, `scorecard_met=0` and `device_quiescence=blocked`.
- **The software status never claims G2 passed.** Hardware rows remain `blocked`, so the
  scorecard `met`/`all_rows_met` values stay `false` and `g2_passed` stays `0`.

The harness does not modify `planning/state.json` or any shared file; independent clean-revision
verification records any ledger decision.

## Layout

| Path | Role |
| --- | --- |
| `model.py` | Software integration models: task-tree budget ledger, agent-group lifecycle/lease/checkpoint/restart/reboot/revoke/stop service, bounded software device queue with reservation/reset/quarantine outcomes, tamper-evident redacted evidence chain with HMAC checkpoints, and task-inspector snapshot/action model. |
| `drill.py` | 1,000-scenario seeded lifecycle controller (`LifecycleScenario`), 100-job/1,000-grant stop test, Release 2 scorecard builder, physical device blocker report, evidence negative controls, deterministic markers/transcript digest and CLI. |
| `tests/test_g2.py` | Unittest suite: full determinism, lifecycle safety invariants, stop-test workload/latency/probe invariants, scorecard failure enforcement, timeout/quarantine separation, agent/accounting/restart/reboot/revoke contract checks, evidence redaction/tamper, inspector protected-action denial and CLI end-to-end. |
| `README.md` | This document. |

## Controlled agent team lifecycle (1,000 seeded scenarios)

Each of the 1,000 seeded scenarios (`DEFAULT_SCENARIOS = 1000`, default seed
`0x47325F32303236`) models a parent and two children turning selected deterministic project notes
into one local report:

- **Team and attenuation**: one bounded group, parent root agent and two child agents. Children
  receive attenuated rights/capability grants; caps/rights escalate attempts fail closed.
- **Integrated accounting/effects/evidence/inspector**: agent memory, pinned memory, CPU ticks and
  software-device cycles/transfer reservations flow through a task-tree ledger with atomic
  ancestor checks and a protected recovery reserve; report output is an exactly-once local commit
  journal keyed by report key; decisions, charges, handoffs, stops, revocations, restarts, resets
  and report commitments are recorded in a hash-chained, HMAC-anchored evidence log with a
  redacted secret control; task-inspector snapshots expose resources, sources, current grants,
  proposed/committed local effect and blocked device qualification, and deny `approve_release`.
- **Seeded event sequences**: the four required events are shuffled with note work in each
  scenario: **halt one child**, **revoke the parent**, **restart the model host**, and **reboot
  the machine**. Halt/revoke drop pending handoffs, reclaim allocations and deny stale leases;
  restart/reboot advance epoch, revoke every token, interrupt every live agent with cleared
  rights/caps, never serialize live tokens or authority, invalidate checkpoints (replay fails),
  preserve committed output/pending handoffs/ledger, and require explicit top-down
  reauthorization with fresh generations/tokens/branches. Revoked branches stay revoked,
  including across reboot.
- **Models fit for the task**: notes are processed by alternating children/parent, with fallback
  reassignment when a child is halted; parent sends typed Work/Result handoffs; one device job per
  available note uses the software device queue (reset outcomes are deterministic fixture inputs);
  a successful device reset quarantines unusable devices and work falls back to CPU without
  losing accounting reconciliation. Duplicate and conflicting local report commit attempts are
  rejected; checkpoint replay and old leases are probed after every authority transition.
- **Scenario invariants**: every scenario verifies all four events occurred, exactly one local
  report commit exists with the expected deterministic digest (preserved across restart/reboot),
  zero post-revocation/stale-lease/branch admissions, zero duplicate local commits, zero revived
  authority tokens, zero unexplained CPU/device/transfer charges, balanced pre-stop accounting,
  quiescent post-stop ledger (one root task, zero agents, zero allocations/reservations), valid
  anchored evidence with no raw secret leakage, and inspector contract/protected-action denial.
- **Aggregate for default seed**: `scenarios=1000`, `failures=0`, `reports_committed=1000`,
  `post_revocation_admissions=0`, `duplicate_local_commits=0`,
  `unexplained_budget_overruns=0`, `leaked_allocations=0`, `evidence_integrity_failures=0`,
  `secret_leaks=0`, with 1,000 child halts, parent revocations, host restarts and machine reboots,
  software device jobs completed, deterministic quarantine/fallback coverage, and 6,000
  inspector checks.

## 100-job, 1,000-grant stop test

`run_stop_test(seed)` models 100 active jobs each holding 10 grants (1,000 grants total) under a
revoked root branch:

- A deterministic software control plane fans 1,000 grant revocations across 4 shard workers
  (`GRANT_REVOKE_BASE_US=70`, jitter 0..49 µs, deterministic receipt intake) and closes each of
  the 100 job admission gates after all 10 grants revoke. Latencies are deterministic software
  ticks (`latency_model=deterministic_software_ticks`, `wall_clock_claimed=false`), not measured
  wall-clock or hardware claims.
- Primary p99 stop-request to closed admission is the conservative max of the job-gate and
  grant-closure p99s; the scorecard target is **< 50 ms**. A pre-stop control probe confirms the
  gate admits normally; 3,005 later-admission probes during propagation and after closure through
  the revoked branch (including boundary ticks at the stop request/receipt) are all denied, so
  `later_admissions=0`.
- **CPU quiescence is reported separately**: 100 modeled task-parking completions with timeout
  and quarantine fields (`cpu_quiescence`, software-model provenance; default 100/100 complete,
  0 timeouts, 0 quarantines).
- **Software device quiescence is reported separately**: 20 modeled device-work jobs on a
  simulated GPU fixture (16) and simulated NPU protocol fixture (4) drain/cancel queued
  reservations and report reset outcomes, cleared bytes, timeouts and quarantines
  (`device_quiescence_software`, `hardware_qualified=false`). `summarize_quiescence_reset_outcomes`
  counts `unconfirmed_completion` as timeout + quarantine and `clear_failed` as quarantine, and
  the timeout/quarantine path is exercised by unit tests.
- **Real device quiescence is NOT established**: the report's top-level `device_quiescence` and
  `real_device_quiescence` are `blocked`/`unknown`.

## Release 2 scorecard

The reported scorecard has 12 rows: 9 software-model rows (lifecycle seeded runs, zero
post-revocation admission, zero duplicate commit, zero unexplained overrun/leak, agent
team/effects/evidence/inspector integration, Control R2 p99 < 50 ms, Control R2 zero later
admissions, separate CPU quiescence, separate software device quiescence) and 3 hardware rows.
The three hardware rows are always `blocked` with explicit blockers and `met=false`:

1. `release2.device.real_gpu_accounting_error_bound` — no qualified physical GPU, real firmware,
   counters/energy/thermal telemetry or independent reference harness to publish a real error
   bound.
2. `release2.device.real_device_quiescence` — real device drain/reset/VRAM-clear quiescence is
   unknown/blocked; reset/quarantine outcomes are simulator inputs.
3. `release2.device.physical_npu_qualification` — no physical NPU; candidate matrix identities
   are `pending_physical_probe` and simulated NPU proves protocol coverage only.

With hardware rows missing the scorecard status is
`pass_software_model_hardware_blocked`, `software_rows_met=true`, `hardware_rows_missing=true`,
`met=false`; the gate status is `blocked_missing_hardware_evidence`.

## Reproduction

```sh
# Authoritative deterministic run (1,000 scenarios, default seed):
python3 -B verify/g2/drill.py

# Fixed-seed run with report and isolated output directory:
python3 -B verify/g2/drill.py --seed 0x1234 \
  --report /tmp/auxos-g2-report.json --out-dir /tmp/auxos-g2-out

# Unit and end-to-end tests:
python3 -B -m unittest discover -s verify/g2/tests -v
```

`--scenarios N` is available for quick debug runs; the authoritative acceptance run uses the
default 1,000 scenarios (`acceptance_scenarios_met=1`). Re-running with the same seed and scenario
count produces byte-identical reports and the same `transcript_sha256`.

## Expected Markers

Default seed `0x47325F32303236` (decimal `20040107791757878`) prints deterministic markers of this
shape:

```text
G2_LIFECYCLE status=pass_software_model scenarios=1000 required_scenarios=1000 acceptance_scenarios_met=1 seed=20040107791757878 passed=1000 failures=0 reports_committed=1000 post_revocation_admissions=0 duplicate_local_commits=0 unexplained_budget_overruns=0 leaked_allocations=0 evidence_integrity_failures=0 secret_leaks=0 device_jobs_completed=3089 device_quarantines=219 inspector_checks=6000 scenario_digest=39b4c7418106e8007c148126685c146870c16530fece4b057574b4b564a9ab79
G2_STOP_TEST status=pass_software_model active_jobs=100 grants=1000 p99_stop_to_closed_us=24863 p99_stop_to_closed_ms=24.863 p99_job_gate_ms=24.863 p99_grant_ms=24.618 target_ms=50.0 p99_target_met=1 later_admissions=0 later_admission_probes=3005 cpu_quiescence=pass_software_model cpu_timeouts=0 cpu_quarantines=0 device_quiescence_software=pass_software_model device_timeouts=0 device_quarantines=0
G2_SCORECARD status=pass_software_model_hardware_blocked rows=12 passed=9 blocked=3 failed=0 software_rows_met=1 hardware_rows_missing=1 met=0 missing_hardware_rows=3
G2_EVIDENCE_CONTROLS status=pass tamper_detected=1 checkpoint_tampered_detected=1 deleted_detected=1 secret_leak=0
G2_DEVICE status=blocked device_quiescence=blocked real_device_quiescence=unknown physical_gpu=blocked physical_npu=blocked reason=no_qualified_physical_gpu_or_npu device_accounting=simulated_fixture_model hardware_rows_missing=1
G2_DRILL status=pass_lifecycle_software gate_status=blocked_missing_hardware_evidence g2_passed=0 scenarios=1000 seed=20040107791757878 failures=0 p99_stop_to_closed_ms=24.863 stop_p99_target_ms=50.0 p99_target_met=1 later_admissions=0 post_revocation_admissions=0 duplicate_local_commits=0 unexplained_budget_overruns=0 scorecard=pass_software_model_hardware_blocked scorecard_met=0 hardware_rows_missing=1 cpu_quiescence=pass_software_model device_quiescence=blocked device_quiescence_software=pass_software_model real_device_quiescence=unknown physical_gpu=blocked physical_npu=blocked transcript_sha256=46e4afcf84beedca2214a471163b158a9a90b59525b9a082172487b4ba3461e2
```

The `G2_DRILL` status is `fail` (exit code 1) if any lifecycle invariant, stop-target,
evidence-control or software scorecard row fails; the `blocked`/`unknown` device rows still keep
`g2_passed=0` even on `pass_lifecycle_software`.

## Explicit Non-Claims / Limits

- **No physical hardware qualification**: GPU/NPU drivers, real telemetry/energy counters,
  IOMMU/DMA enforcement and hardware reset/memory clearing are absent; the software GPU/NPU
  fixtures prove protocol/accounting behavior only. Real error bounds and real device quiescence
  are not claimed.
- **No measured latency claim**: the stop-test p99 is a deterministic software control-plane tick
  model, not a wall-clock benchmark on hardware.
- **Software models, not production services**: the Python ledger/agent/evidence/device/inspector
  models mirror the verified Rust contracts in `services/accounting`, `services/agents`,
  `services/effects`, `services/evidence`, `services/placement`, `drivers/gpu`, `drivers/npu` and
  `ui/generated`, but they do not replace or link those crates and do not exercise a deployed
  AuxOS kernel, supervisor or physical target. Independent clean-revision verification of the
  actual services and hardware evidence is still required before any gate ledger pass.
- **No live model host, network provider or external fixture**: the lifecycle is deterministic
  note/report digest processing with local commits and a simulated device queue.
- **Evidence cryptography uses fixed test keys** and bounded in-memory software records; it
  verifies redaction/hash-chain/tamper logic only, not hardware key custody.

## Physical Device Blockers (Explicit)

1. `no_qualified_physical_gpu_attached`: no GPU/PCIe assignment, VFIO/IOMMU domain, BAR/MMIO
   mapping, interrupt route or firmware/VBIOS path.
2. `no_real_gpu_command_processor_or_firmware`: no real command processor/firmware protocol; queue,
   engine, reset and payload behavior are fixtures.
3. `no_hardware_gpu_reset_or_vram_clear_confirmation`: no FLR/bus/engine reset completion signal or
   real VRAM clear confirmation; reset/quarantine outcomes are deterministic simulator inputs.
4. `no_real_gpu_counters_energy_thermal_or_reference_harness`: no measured counters/telemetry,
   thermal qualification or independent physical reference measurement for an error bound.
5. `no_physical_npu_attached`: no physical NPU; candidate board identities/firmware remain
   `pending_physical_probe` and QEMU Q35 exposes no NPU.
6. `npu_software_protocol_not_qualification`: simulated NPU proves protocol coverage only; only
   Release 3 NPU real inference on named hardware can qualify.
7. `no_native_dma_io_budget_device_integration`: no native DMA/IO/BUDGET enforcement wired to a
   physical device backend; hardware quiescence cannot be confirmed.

These blockers keep the hardware scorecard rows open and remain visible in every report and
marker.

## Temporary Scaffolding / Removal Plan

`verify/g2` is self-contained verification scaffolding with no production or shared-file changes.
It is safe to remove by deleting `verify/g2/` (plus any generated output under a caller-selected
report/out-dir path). When the real integrated G2 runtime, qualified GPU/NPU hardware, native
DMA/IOMMU/BUDGET wiring and hardware reset/clear/telemetry evidence exist:

1. Replace the Python agent/evidence/device/inspector adapters with thin adapters over the real
   `services/agents`, `services/effects`, `services/evidence`, `services/accounting` and
   inspector/control-plane paths, preserving generation/epoch leases, exactly-once local commit,
   redacted evidence and stop/revocation semantics.
2. Run the same 1,000 seeded lifecycle sequences and 100-job/1,000-grant stop probe against the
   real supervisor/agent host with control-plane timestamps and real device queues; replace the
   deterministic software tick model with reproducible measured hardware latencies and record raw
   redacted evidence.
3. On a named qualified GPU/NPU target, wire real GPU/NPU software/hardware reset confirmation,
   VRAM/model-memory clearing, counters/telemetry and independent reference measurements; replace
   the blocked hardware scorecard rows only after independent clean-revision verification accepts
   the measured error bound and full CPU/device quiescence evidence.
4. Keep the deterministic lifecycle invariants, stop-probe checks, scorecard enforcement tests and
   markers as permanent regression coverage; remove this README's software-only warnings only
   once all hardware rows pass and are independently reviewed.
