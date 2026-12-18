//! WIT binding, Wasm/native parity, trap/cancel/terminate cleanup, and budget/handle accounting tests.

use auxos_components::generated_bindings::{
    WIT_PACKAGE, WIT_WORLD, import_arity, import_index, import_name,
};
use auxos_components::{
    ActionHost, HostError, Module, TrapKind, WorkerConfig, WorkerError, WorkerStatus,
    native_notes_action, run_wasm,
};

const ACTION_WASM: &[u8] = include_bytes!("../fixtures/notes_action.wasm");
const TRAP_WASM: &[u8] = include_bytes!("../fixtures/trap.wasm");
const SPIN_WASM: &[u8] = include_bytes!("../fixtures/spin.wasm");

#[derive(Debug)]
struct FixtureHost {
    allowed_grants: Vec<u32>,
    active_handles: Vec<u32>,
    next_handle: u32,
    remaining_budget: u32,
    effects: Vec<(u32, u32)>,
    authority: Vec<String>,
    effect_calls: u32,
    cancel_on_effect_call: Option<u32>,
    fail_on_fuel: Option<u64>,
}

impl FixtureHost {
    fn new(allowed_grants: &[u32], budget: u32) -> Self {
        Self {
            allowed_grants: allowed_grants.to_vec(),
            active_handles: Vec::new(),
            next_handle: 0,
            remaining_budget: budget,
            effects: Vec::new(),
            authority: Vec::new(),
            effect_calls: 0,
            cancel_on_effect_call: None,
            fail_on_fuel: None,
        }
    }
}

impl ActionHost for FixtureHost {
    fn grant_read(&mut self, grant: u32) -> Result<u32, HostError> {
        self.authority.push(format!("grant_read({grant})"));
        if !self.allowed_grants.contains(&grant) {
            return Err(HostError::Denied);
        }
        let handle = self.next_handle;
        self.next_handle += 1;
        self.active_handles.push(handle);
        Ok(handle)
    }

    fn record_effect(&mut self, effect: u32, value: u32) -> Result<u32, HostError> {
        self.effect_calls += 1;
        self.authority
            .push(format!("record_effect({effect},{value})"));
        if self.cancel_on_effect_call == Some(self.effect_calls) {
            return Err(HostError::Cancelled);
        }
        self.effects.push((effect, value));
        Ok(0)
    }

    fn charge_budget(&mut self, units: u32) -> Result<u32, HostError> {
        self.authority.push(format!("charge_budget({units})"));
        if units > self.remaining_budget {
            return Err(HostError::Denied);
        }
        self.remaining_budget -= units;
        Ok(self.remaining_budget)
    }

    fn release_handle(&mut self, handle: u32) -> Result<u32, HostError> {
        self.authority.push(format!("release_handle({handle})"));
        let Some(position) = self
            .active_handles
            .iter()
            .position(|&active| active == handle)
        else {
            return Err(HostError::Denied);
        };
        let _ = self.active_handles.remove(position);
        Ok(0)
    }

    fn fuel_tick(&mut self, fuel_used: u64) -> Result<(), HostError> {
        if let Some(limit) = self.fail_on_fuel
            && fuel_used >= limit
        {
            return Err(HostError::Terminated);
        }
        Ok(())
    }
}

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

#[test]
fn wit_bindings_and_wasm_native_fixture_have_equivalent_authority_and_effect_traces() {
    assert_eq!(WIT_PACKAGE, "auxos:action@1.0.0");
    assert_eq!(WIT_WORLD, "notes-action");
    assert_eq!(
        import_index("auxos:action/worker@1.0.0", "grant-read"),
        Some(0)
    );
    assert_eq!(
        import_index("auxos:action/worker@1.0.0", "record-effect"),
        Some(1)
    );
    assert_eq!(
        import_index("auxos:action/worker@1.0.0", "charge-budget"),
        Some(2)
    );
    assert_eq!(
        import_index("auxos:action/worker@1.0.0", "release-handle"),
        Some(3)
    );
    assert_eq!(import_index("other", "grant-read"), None);
    assert_eq!(import_arity(0), Some(1));
    assert_eq!(import_arity(1), Some(2));
    assert_eq!(import_name(3), Some("release-handle"));

    let module = must_ok(Module::parse(ACTION_WASM));
    assert_eq!(module.import_count(), 4);
    assert_eq!(module.run_function_index(), 4);

    let mut wasm_host = FixtureHost::new(&[101], 50);
    let outcome = run_wasm(&module, WorkerConfig::new(100, 10_000), &mut wasm_host);
    assert_eq!(outcome.status, WorkerStatus::Completed);
    assert_eq!(outcome.result, Some(101));
    assert_eq!(outcome.handles_created, 1);
    assert_eq!(outcome.handles_released, 1);
    assert_eq!(outcome.stranded_handles, 0);
    assert_eq!(
        outcome.fuel_used + outcome.fuel_released,
        outcome.fuel_limit
    );
    assert!(outcome.fuel_used > 0);
    assert!(wasm_host.active_handles.is_empty());
    assert_eq!(wasm_host.remaining_budget, 40);
    assert_eq!(wasm_host.effects, vec![(7, 300)]);
    assert_eq!(
        wasm_host.authority,
        vec![
            "grant_read(101)".to_string(),
            "charge_budget(10)".to_string(),
            "record_effect(7,300)".to_string(),
            "release_handle(0)".to_string(),
        ]
    );

    let mut native_host = FixtureHost::new(&[101], 50);
    let native_result = must_ok(native_notes_action(&mut native_host, 100));
    assert_eq!(native_result, outcome.result.unwrap_or(0));
    assert_eq!(native_host.effects, wasm_host.effects);
    assert_eq!(native_host.authority, wasm_host.authority);
    assert_eq!(native_host.remaining_budget, wasm_host.remaining_budget);
    assert!(native_host.active_handles.is_empty());
}

#[test]
fn trap_releases_handles_and_accounts_for_fuel_and_budget() {
    let module = must_ok(Module::parse(TRAP_WASM));
    let mut host = FixtureHost::new(&[5], 50);
    let outcome = run_wasm(&module, WorkerConfig::new(4, 10_000), &mut host);
    assert_eq!(outcome.status, WorkerStatus::Trapped(TrapKind::Unreachable));
    assert_eq!(outcome.result, None);
    assert_eq!(outcome.handles_created, 1);
    assert_eq!(outcome.handles_released, 1);
    assert_eq!(outcome.stranded_handles, 0);
    assert_eq!(
        outcome.fuel_used + outcome.fuel_released,
        outcome.fuel_limit
    );
    assert!(host.active_handles.is_empty());
    assert!(host.effects.is_empty());
    assert_eq!(host.remaining_budget, 40);
    assert!(
        host.authority
            .iter()
            .any(|event| event == "release_handle(0)")
    );
    assert!(host.authority.iter().any(|event| event == "grant_read(5)"));
}

#[test]
fn cancel_terminate_out_of_fuel_and_denied_workers_leave_no_stranded_state() {
    let action_module = must_ok(Module::parse(ACTION_WASM));
    // Host cancellation during record_effect still releases the granted handle.
    let mut cancel_host = FixtureHost::new(&[101], 50);
    cancel_host.cancel_on_effect_call = Some(1);
    let cancelled = run_wasm(
        &action_module,
        WorkerConfig::new(100, 10_000),
        &mut cancel_host,
    );
    assert_eq!(cancelled.status, WorkerStatus::Cancelled);
    assert_eq!(cancelled.result, None);
    assert_eq!(cancelled.handles_created, 1);
    assert_eq!(cancelled.handles_released, 1);
    assert_eq!(cancelled.stranded_handles, 0);
    assert_eq!(
        cancelled.fuel_used + cancelled.fuel_released,
        cancelled.fuel_limit
    );
    assert!(cancel_host.active_handles.is_empty());
    assert!(cancel_host.effects.is_empty());
    assert_eq!(cancel_host.remaining_budget, 40);
    assert!(
        cancel_host
            .authority
            .iter()
            .any(|event| event == "release_handle(0)")
    );

    // Fuel-based termination/cancellation on the loop fixture.
    let spin_module = must_ok(Module::parse(SPIN_WASM));
    let mut terminated_host = FixtureHost::new(&[], 10);
    let mut terminate_config = WorkerConfig::new(50, 1_000);
    terminate_config.terminate_at_fuel = Some(100);
    let terminated = run_wasm(&spin_module, terminate_config, &mut terminated_host);
    assert_eq!(terminated.status, WorkerStatus::Terminated);
    assert_eq!(terminated.result, None);
    assert_eq!(terminated.fuel_used, 100);
    assert_eq!(terminated.fuel_released, 900);
    assert_eq!(terminated.stranded_handles, 0);
    assert_eq!(terminated_host.active_handles.len(), 0);
    assert!(terminated_host.authority.is_empty());

    let mut fuel_cancel_host = FixtureHost::new(&[], 10);
    let mut cancel_config = WorkerConfig::new(50, 1_000);
    cancel_config.cancel_at_fuel = Some(50);
    let fuel_cancelled = run_wasm(&spin_module, cancel_config, &mut fuel_cancel_host);
    assert_eq!(fuel_cancelled.status, WorkerStatus::Cancelled);
    assert_eq!(fuel_cancelled.fuel_used, 50);
    assert_eq!(fuel_cancelled.fuel_released, 950);
    assert_eq!(fuel_cancelled.stranded_handles, 0);

    let mut out_of_fuel_host = FixtureHost::new(&[], 10);
    let exhausted = run_wasm(
        &spin_module,
        WorkerConfig::new(50, 50),
        &mut out_of_fuel_host,
    );
    assert_eq!(exhausted.status, WorkerStatus::Trapped(TrapKind::OutOfFuel));
    assert_eq!(exhausted.fuel_used, 50);
    assert_eq!(exhausted.fuel_released, 0);
    assert_eq!(exhausted.result, None);

    // Host-level termination callback is also fail-closed and cleanup still runs.
    let mut host_control = FixtureHost::new(&[101], 50);
    host_control.fail_on_fuel = Some(2);
    let host_terminated = run_wasm(
        &action_module,
        WorkerConfig::new(100, 100),
        &mut host_control,
    );
    assert_eq!(host_terminated.status, WorkerStatus::Terminated);
    assert_eq!(host_terminated.stranded_handles, 0);
    assert!(host_control.active_handles.is_empty());

    // Denied grant fails without creating handles or recording effects/charging budget.
    let mut denied_host = FixtureHost::new(&[], 50);
    let denied = run_wasm(
        &action_module,
        WorkerConfig::new(100, 10_000),
        &mut denied_host,
    );
    assert_eq!(denied.status, WorkerStatus::HostDenied);
    assert_eq!(denied.result, None);
    assert_eq!(denied.handles_created, 0);
    assert_eq!(denied.handles_released, 0);
    assert_eq!(denied.stranded_handles, 0);
    assert!(denied_host.active_handles.is_empty());
    assert!(denied_host.effects.is_empty());
    assert_eq!(denied_host.remaining_budget, 50);

    // Module validation failures fail closed with explicit errors.
    assert_eq!(
        must_err(Module::parse(b"not wasm")),
        WorkerError::InvalidWasm
    );
    assert!(Module::parse(&ACTION_WASM[..20]).is_err());

    println!(
        "WASM_DRILL status=pass wasm_native_parity=1 wit_bindings=1 trap_cleanup=1 cancel_cleanup=1 terminate_cleanup=1 budget_accounting=1 handle_accounting=1 no_stranded=1"
    );

    fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
        match result {
            Ok(_) => unreachable!(),
            Err(error) => error,
        }
    }
}
