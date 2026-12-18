# AuxOS Release 2 — Wasm Component Host and Generated WIT Bindings (`runtime/components`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` bounded Wasm component host
implementing task **WASM**: restricted WIT binding generation, a real WebAssembly binary
interpreter for the numeric/host-call fixture subset, isolated worker execution with fuel
cancellation/termination and resource cleanup, and native Rust parity for the same action.

## Behavior

- **WIT + generated bindings** (`wit/action.wit`, `tools/generate_wit.py`,
  `src/generated_bindings.rs`): package `auxos:action@1.0.0`, interface `worker` import module
  `auxos:action/worker@1.0.0` with `grant-read(grant)->u32`, `record-effect(effect,value)->u32`,
  `charge-budget(units)->u32`, `release-handle(handle)->u32`, and world export
  `run(seed)->u32`. The generator deterministically emits import constants, index/arity/name
  lookups, and typed dispatch to the `ActionHost` trait (`--check` mode verifies checked-in
  output).
- **Wasm binary interpreter** (`src/lib.rs`): parses magic/version, type/import/function/export/
  code sections (rejecting unsupported sections/types/opcodes/malformed bodies), validates WIT
  import module/name/order/arities, requires defined exported `run(i32)->i32`, and executes
  i32 constants/locals/add/sub/mul/eq/eqz/drop/call/block/loop/if/br/br_if/end plus
  `unreachable` with bounded operand/local/depth/stack limits.
- **Isolated worker execution** (`run_wasm`): takes `WorkerConfig { seed, max_fuel,
  cancel_at_fuel, terminate_at_fuel }`, decrements fuel per instruction, checks cancel/terminate
  thresholds and optional `ActionHost::fuel_tick`, tracks created/active handles, and always
  cleans up remaining handles through `host.release_handle` on completion, trap, cancel,
  terminate, or host denial. `WorkerOutcome` reports status, result, exact fuel
  used/released (`used+released == limit`), handle counts, and `stranded_handles=0`.
- **Native parity** (`native_notes_action`): Rust fixture calls `grant_read(seed+1)`,
  `charge_budget(10)`, `record_effect(7, seed*3)`, `release_handle(handle)` and returns
  `seed+1`; the Wasm fixture `fixtures/notes_action.wasm` produces exactly the same result,
  authority event order, effect trace, remaining budget, and empty active-handle set.
- **Fixtures**: `tools/build_fixture_wasm.py` deterministically emits `fixtures/notes_action.wasm`
  (parity action), `fixtures/trap.wasm` (grants handle, charges budget, then `unreachable`),
  and `fixtures/spin.wasm` (loop for fuel cancel/terminate/out-of-fuel tests).

## Verification

```sh
./build/verify.py verify-wasm --out-dir target/verify-out/WASM
python3 -B runtime/components/tools/generate_wit.py --check
python3 -B runtime/components/tools/build_fixture_wasm.py --out /tmp/auxos-wasm-fixtures
cargo +stable clippy -p auxos-components --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-components --offline --locked -- --nocapture
```

Prints:

```
WASM_DRILL status=pass wasm_native_parity=1 wit_bindings=1 trap_cleanup=1 cancel_cleanup=1 terminate_cleanup=1 budget_accounting=1 handle_accounting=1 no_stranded=1
```

## Temporary Scaffolding / Removal Plan

The interpreter covers the frozen numeric/host-call component fixture subset needed for
Release 2 isolation/parity verification; it does not implement full Wasm SIMD/threads/WASI/
memory or full component-model canonical ABI. When a pinned upstream Wasm component engine is
vendored/blessed, keep the WIT binding interface, worker authority/fuel/handle cleanup contract,
and fixture parity/negative tests, replace the interpreter behind `Module`/`run_wasm`, and add
conformance fixtures for newly supported opcodes/canonical ABI before widening worker
capabilities.
