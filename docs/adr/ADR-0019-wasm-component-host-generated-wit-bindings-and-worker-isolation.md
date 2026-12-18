# ADR-0019: Wasm Component Host, Generated WIT Bindings, Isolated Workers, and Native Parity

- **Status**: Accepted
- **Date**: 2026-12-17
- **Task**: `WASM` (Release 2)
- **Owners**: Runtime Components

## Problem

WASM requires porting a Wasm component host and generated WIT bindings, isolating workers, and
providing native Rust parity for the same actions. Wasm and native fixtures must have equivalent
authority and effect traces; traps, cancellation and termination must leave no stranded budget
or handles.

## Decision

1. **Restricted WIT and deterministic generated bindings**:
   - `runtime/components/wit/action.wit` defines package `auxos:action@1.0.0`, interface
     `worker` imports (`grant-read`, `record-effect`, `charge-budget`, `release-handle`) and
     world `notes-action` export `run(seed)->u32`.
   - `tools/generate_wit.py` parses the restricted WIT subset and emits deterministic Rust
     bindings (`src/generated_bindings.rs`): package/world/interface constants, import module
     `auxos:action/worker@1.0.0`, index/arity/name lookups, and typed dispatch into the
     `ActionHost` trait. `--check` validates checked-in output.
2. **No_std bounded WebAssembly interpreter (`runtime/components/src/lib.rs`)**:
   - Parses actual wasm binary magic/version, type/import/function/export/code sections;
     rejects unsupported sections/types/opcodes/malformed encodings; validates WIT import
     identity/order/arity and required defined `run(i32)->i32` export.
   - Executes i32 constants/locals/set/tee/add/sub/mul/eq/eqz/drop/block/loop/if/call/br/br_if/
     unreachable/end with bounded locals/stack/call depth and fuel counting.
   - Fixtures are generated deterministically by `tools/build_fixture_wasm.py`: parity action,
     trap-after-grant, and loop-spin modules.
3. **Isolated worker lifecycle and cleanup**:
   - `run_wasm(module, WorkerConfig{seed,max_fuel,cancel_at_fuel,terminate_at_fuel}, host)`
     ticks fuel per instruction, checks cancellation/termination thresholds and
     `ActionHost::fuel_tick`, maps host errors explicitly, and tracks created/active handles.
   - On every outcome (completed, trapped unreachable/out-of-fuel/type/stack, cancelled,
     terminated, host denied/failed) remaining active handles are released via
     `host.release_handle`; outcome reports `fuel_used`, `fuel_released` (sums to limit),
     `handles_created`, `handles_released`, and `stranded_handles=0`.
4. **Native Rust parity**:
   - `native_notes_action` performs `grant_read(seed+1)`, `charge_budget(10)`,
     `record_effect(7, seed*3)`, `release_handle(handle)`, return `seed+1`.
   - Fixture host records ordered authority trace, effects, remaining budget and active
     handles; Wasm `notes_action.wasm` and native fixture produce identical result, authority
     trace, effect trace, remaining budget, and empty handles.

## Rejected Alternatives

- **Mock/empty Wasm host**: Rejected; tests execute real wasm binary fixtures parsed by the
  interpreter and compare actual host-call traces.
- **Skipping WIT generation or hand-writing bindings only**: Rejected; bindings are generated
  deterministically from checked WIT and checked in `--check` mode.
- **Ignoring handles/budget on failure**: Rejected; worker cleanup releases handles on all
  termination/trap/cancel paths and outcome accounts for all fuel as used or released.
- **Unbounded interpreter**: Rejected; fuel, locals, stack and call depth bounds fail closed.
- **Claiming full Wasm/component-model coverage**: Rejected; README documents the supported
  numeric/host-call fixture subset and migration trigger for a pinned upstream engine.

## Invariant

- Generated bindings exactly match the WIT source; Wasm imports must match generated module/
  name/order/arity or module validation fails.
- Wasm and native parity fixtures produce identical result, authority trace, effects, remaining
  budget and no active handles.
- Every worker outcome leaves `stranded_handles=0` and `fuel_used + fuel_released == max_fuel`;
  traps/cancel/terminate/denial never mutate host effects or leak handles.

## Verification Method

- `./build/verify.py verify-wasm --out-dir target/verify-out/WASM`:
  - Python `generate_wit.py --check` and isolated fixture regeneration byte-compared with
    checked-in fixtures.
  - `cargo fmt --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, and
    `cargo test -p auxos-components --offline --locked -- --nocapture`.
  - `tests/components_contract.rs` checks WIT lookups, Wasm/native trace parity, trap cleanup,
    host-cancel cleanup, fuel terminate/cancel/out-of-fuel, host `fuel_tick` termination, denied
    grant fail-closed, invalid wasm errors, fuel arithmetic, and marker `WASM_DRILL status=pass`.
- `./build/verify.py verify-r0` includes WASM with the other verifiers.

## Migration Trigger

Revisit this ADR when a pinned upstream Wasm component engine is vendored or canonical ABI/
memory/SIMD/threads are needed: keep WIT-generated interface names/bindings, worker isolation
and cleanup accounting, and parity/negative fixtures; replace interpreter internals behind
`Module`/`run_wasm` and add conformance coverage before enabling additional capabilities.
