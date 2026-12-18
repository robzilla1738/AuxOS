# AuxOS Release 4 — G4 Integration Gate Software Harness (`verify/g4`)

Stdlib-only deterministic software harness for roadmap task **G4** (Release 4):
self-host the next release on AuxOS, repeat on an independent clean machine, rerun prior
gates on declared configurations, compare byte-identical declared unsigned payloads, boot
the result, interrupt activation and restore the previous release with acknowledged data
intact, and publish the proof scope.

## Honest Gate Status (Read First)

G4 is **not passed** in this environment. The real acceptance requirements require an
AuxOS-native toolchain and bootable next-release image, a second independent clean
machine, and declared physical hardware. None exist in this worktree/environment:

- **Self-host / AuxOS-native rebuild:** **blocked**. No AuxOS-native compiler/toolchain or
  bootable next-release AuxOS image is available; no AuxOS-native build ran.
- **Independent clean machine:** **blocked**. No second clean machine is attached.
- **Physical machine:** **blocked**. The declared `primary-x86_64` and `alternate-x86_64`
  boards in `platform/boards/registry.json` are not attached; physical boot, serial, and
  hardware activation/restore are unverified. `qemu-q35-reference` is declared emulated
  only and is not booted by this harness.
- **Prior gates rerun:** **blocked**. This harness aggregates existing ledger reports and
  verifies their digests/status/clean inputs, but does not rerun prior gates on current
  pins or on declared host/emulated/self-host/clean/physical configurations.
- **Isolated unsigned build comparison:** when two isolated build directories are not
  supplied (`--build-a`, `--build-b`), only declared manifest digests are verified; no
  two-build byte comparison ran.
- **Boot result:** software rehearsal only against `verify/recovery/model.py` using the
  test-only update key fixture; no next-release image booted.

The harness therefore always exits non-zero with `G4_DRILL status=incomplete` (or `fail`
if a software check fails) while these blockers remain, and never claims
`status=pass` unless all blockers are actually resolved. It does not write
`planning/state.json`.

## Declared Configurations (`declared_configs.json`)

| Configuration | Role | Status |
| --- | --- | --- |
| `host-aarch64-apple-darwin` | Development/verification host | available (software checks and evidence aggregation only) |
| `self-host-auxos` | AuxOS-native self-host build/boot | blocked |
| `clean-machine` | Independent second clean machine | blocked |
| `qemu-q35-reference` | Emulated QEMU/OVMF reference | emulated_declared (not booted here) |
| `primary-x86_64` | Declared physical reference workstation | blocked |
| `alternate-x86_64` | Declared physical alternate workstation | blocked |

Configuration IDs for emulated and physical boards are cross-checked against
`platform/boards/registry.json`; the available host target is cross-checked against
`build/pins.lock.json`'s pinned `rust_host.host`.

## Software Checks Performed

| Check | What it verifies |
| --- | --- |
| `manifest_digests` | `build/pins.lock.json` declares matching SHA-256 digests for `planning/auxos.graph.json`, `planning/AuxOS-Roadmap.md`, `Cargo.lock`, and `proofs/authority/definitions.json`; cargo dependencies are offline with zero external crates. Computes a deterministic declared manifest digest. |
| `unsigned_payloads` | With `--build-a DIR --build-b DIR`, walks both isolated directories (rejecting signature sidecars/symlinks), compares every file byte-for-byte, and requires identical canonical unsigned payload manifests. Without build dirs, records `manifest_digests_only` and `unsigned_build_compare=unavailable`. |
| `proof_scope` | Re-verifies all 4 PROOF artifact hashes, 10 pinned definition hashes, 31 obligations/`check-sat` counts, assumptions/unsupported cases, empty `machine_features`, the open weak-memory claim, and recorded `planning/evidence/PROOF` recheck evidence; publishes scope and `scope_sha256`. |
| `activation_rehearsal` | Deterministic software A/B update rehearsal using the existing `verify/recovery/model.py` (`PowerDisk` flush boundaries + `UpdateMachine`): 18 forward activation crash plans (3 flush boundaries × 3 crash modes × torn/no-torn) and 6 rollback crash plans across pre-acknowledged user-data sectors; requires complete previous-or-next boot, acknowledged data intact, explicit restore of previous version, follow-up update with new acknowledged data retained, and 4 rejected-update checks where rejected versions never become active. Also validates `services/update/fixtures/test_update_keys.json` is labeled `TEST_SIGNING_KEYS_ONLY_NOT_FOR_PRODUCTION`. |
| `prior_gates` | Loads `planning/state.json` and `planning/auxos.graph.json`, checks every ledger artifact SHA-256, report status/clean inputs, reports missing G4 prerequisites/prior gates (G0–G3), notes reports predating current pins, and records that prior gates were not rerun. |

## Reproduction

Run from the repository root:

```sh
python3 -B verify/g4/run_g4.py --out-dir target/verify-out/G4
python3 -B -m unittest discover -s verify/g4/tests -v

# Optional byte-for-byte comparison of two isolated unsigned payload directories
python3 -B verify/g4/run_g4.py \
  --build-a /path/to/isolated-build-a \
  --build-b /path/to/isolated-build-b \
  --out-dir target/verify-out/G4
```

`--out-dir` writes `report.json` (deterministic canonical report with
`transcript_sha256`) and `proof-scope.md` (published PROOF scope). The CLI prints one
deterministic marker line and returns `0` only when `status=pass`; while blockers remain
it prints `status=incomplete` and returns `1`.

Expected current marker shape:

```text
G4_DRILL status=incomplete self_host=blocked auxos_native_rebuild=blocked clean_machine=blocked physical_machine=blocked prior_gates=blocked unsigned_payloads=manifest_digests_match unsigned_build_compare=unavailable boot_result=software_rehearsed activation_interruption=software_rehearsed_ok acknowledged_data_intact=1 proof_scope=published proof_artifacts=4 obligations_checked=31 open_claims=1 prior_reports=<n> prior_missing=<n> activation_scenarios=24 rejections=4 failures=0 transcript_sha256=<digest>
```

`report.json` includes `acceptance`, `declared_configs`, `unsigned_payloads`,
`proof_scope` (with full publication), `activation_rehearsal`, `prior_gates`, `blockers`,
`failures`, `software_checks`, and `transcript_sha256`. Tests cover byte-identical build
comparison, signature/mismatch/missing negative controls, manifest digest mismatch,
proof artifact tamper, activation/restore determinism, fixture mislabeling, ledger
tamper, CLI output, and determinism.

## Published Proof Scope

`proof-scope.md` and `report.json.proof_scope.publication` publish: the pinned abstract
authority model, `Admit` refinement, bounded atomic-linearization concurrent-transfer
extension, proof artifact hashes/obligations, pinned definition hashes, assumptions,
unsupported cases, Z3 pin, and the still-open claim
`concurrent_transfer_weak_memory_refinement` (full SMP spinlock implementation
refinement under the x86-64 memory model remains unproven). The publication labels no
hardware memory model or hardware feature assumptions.

## Limits / Non-Claims

- No AuxOS-native self-host build, real next-release image, independent clean machine,
  physical board, firmware A/B selection, or physical power interruption is exercised.
- The activation rehearsal is a software model over `verify/recovery/model.py` with
  test-only signing material; `services/update` production HMAC/TPM/firmware paths and
  physical storage caches are not verified here.
- Prior gate reports are aggregated from `planning/state.json` and are not rerun; missing
  gate/task evidence is reported as blockers rather than inferred complete.
- Manifest digest verification is not a substitute for two isolated builds of the
  declared unsigned release payloads.

## Temporary Scaffolding / Removal Plan

`verify/g4/` is self-contained verification scaffolding with no production code and does
not modify shared crates, `build/verify.py`, or planning ledgers. Remove it by deleting
`verify/g4/` and any generated `target/verify-out/G4/` output. When a real AuxOS-native
toolchain and bootable next-release image land, keep the manifest/proof/activation
checks and replace the blocked paths:

1. Supply actual self-host build outputs from AuxOS and an independent clean machine via
   `--build-a`/`--build-b` (or a native builder wrapper), then demonstrate byte-identical
   unsigned declared payloads and boot the built image.
2. Replace the software A/B model rehearsal with the real `services/update` + firmware
   activation path on declared physical/VM configurations, interrupting at real flush
   boundaries and verifying acknowledged user data and rollback.
3. Rerun G0–G3 and all G4 prerequisites on each declared configuration, remove the
   corresponding blockers only with independent evidence, and update the marker to
   `status=pass` only after every blocker is cleared.
