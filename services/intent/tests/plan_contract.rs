//! Contract tests for intent resolution, effectful plan validation, approval bindings,
//! bounded standing policies, versioned reusable views, and preserved manual edits.

use auxos_intent_service::{
    ActionRef, Approval, ApprovalContext, Cancellation, Digest, Edge, EdgeKind, EditStore,
    InputVersion, IntentError, Limits, LoopBound, MAX_EDIT_ENTRIES, MAX_LOOP_ITERATIONS,
    MAX_POLICIES, MAX_TOTAL_LOOP_ITERATIONS, MAX_VIEW_FIELDS, MAX_VIEW_VERSIONS, Name, Plan,
    PolicyApproval, PolicyLimits, PolicyScope, PolicyStore, PolicyUse, PolicyUseReceipt, Privacy,
    ProviderId, ProviderRegistry, ProviderSpec, Rights, StopCondition, TaskSpec, Text, ToolLibrary,
    TypeId, ValidatedPlan, ViewField, Visibility, execute_approved_plan,
    propose_policy_from_receipt, resolve_alternative_plans, validate_plan,
};

fn must_ok<T>(result: Result<T, IntentError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T>(result: Result<T, IntentError>) -> IntentError {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(inner) => inner,
        None => unreachable!(),
    }
}

fn name(bytes: &[u8]) -> Name {
    must_ok(Name::new(bytes))
}

fn text(bytes: &[u8]) -> Text {
    must_ok(Text::new(bytes))
}

fn base_provider(
    id: ProviderId,
    provider_name: &[u8],
    input: TypeId,
    output: TypeId,
) -> ProviderSpec {
    ProviderSpec {
        id,
        name: name(provider_name),
        input_type: input,
        output_type: output,
        rights: Rights::READ_PRIVATE,
        privacy: Privacy::Local,
        quality: 80,
        estimated_ticks: 4,
        compute_units: 2,
        spend: 1,
        revision: 1,
        cancellation: Cancellation::BeforeDispatch,
    }
}

fn register(registry: &mut ProviderRegistry, provider: ProviderSpec) {
    must_ok(registry.register(provider));
}

struct Fixture {
    task: TaskSpec,
    limits: Limits,
    validated: ValidatedPlan,
}

fn simple_fixture() -> Fixture {
    let mut provider = base_provider(1, b"local.draft", 1, 2);
    provider.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    provider.privacy = Privacy::Local;
    provider.quality = 90;
    provider.estimated_ticks = 4;
    provider.compute_units = 2;
    provider.spend = 2;
    provider.cancellation = Cancellation::Cooperative;
    let mut registry = ProviderRegistry::new();
    register(&mut registry, provider);
    let limits = Limits {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        max_spend: 10,
        max_privacy: Privacy::Local,
        deadline_ticks: 20,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        limits,
    ));
    let mut plan = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(plan.push_action(1, 4, 2, Cancellation::Cooperative));
    plan.set_start_goal(0, 0);
    plan.set_bounds(4, 2);
    let validated = must_ok(validate_plan(&plan, &registry, &task, &limits));
    Fixture {
        task,
        limits,
        validated,
    }
}

fn approval_context(
    payload: &[u8],
    destination: &[u8],
    source_version: u64,
    expiry: u64,
    policy_version: u32,
) -> ApprovalContext {
    let inputs = [must_ok(InputVersion::new(name(b"source"), source_version))];
    must_ok(ApprovalContext::new(
        Digest::of(payload),
        name(destination),
        &inputs,
        expiry,
        policy_version,
    ))
}

fn response_flag(value: bool) -> u8 {
    u8::from(value)
}

#[test]
fn effective_limits_intersect_grants_policy_and_request() {
    let grant = Limits {
        rights: Rights::ALL,
        max_spend: 100,
        max_privacy: Privacy::ThirdParty,
        deadline_ticks: 100,
    };
    let org_policy = Limits {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        max_spend: 50,
        max_privacy: Privacy::EncryptedRemote,
        deadline_ticks: 60,
    };
    let request = Limits {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE),
        max_spend: 30,
        max_privacy: Privacy::ThirdParty,
        deadline_ticks: 40,
    };
    let effective = Limits::effective(grant, org_policy, request);
    assert_eq!(
        effective.rights,
        Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL)
    );
    assert_eq!(effective.max_spend, 30);
    assert_eq!(effective.max_privacy, Privacy::EncryptedRemote);
    assert_eq!(effective.deadline_ticks, 40);
}

#[test]
fn resolver_offers_deterministic_alternate_plans() {
    let mut fast = base_provider(1, b"fast.remote", 1, 2);
    fast.rights = Rights::READ_PRIVATE.union(Rights::NETWORK_WRITE);
    fast.privacy = Privacy::ThirdParty;
    fast.quality = 70;
    fast.estimated_ticks = 2;
    fast.compute_units = 1;
    fast.spend = 5;
    fast.cancellation = Cancellation::Cooperative;

    let mut local = base_provider(2, b"local.secure", 1, 2);
    local.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    local.privacy = Privacy::Local;
    local.quality = 90;
    local.estimated_ticks = 8;
    local.compute_units = 3;
    local.spend = 0;
    local.cancellation = Cancellation::BeforeDispatch;

    let mut step_a = base_provider(3, b"two.step.a", 1, 3);
    step_a.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    step_a.privacy = Privacy::Local;
    step_a.quality = 80;
    step_a.estimated_ticks = 3;
    step_a.compute_units = 2;
    step_a.spend = 1;
    step_a.cancellation = Cancellation::BeforeDispatch;

    let mut step_b = base_provider(4, b"two.step.b", 3, 2);
    step_b.rights = Rights::WRITE_LOCAL;
    step_b.privacy = Privacy::Local;
    step_b.quality = 85;
    step_b.estimated_ticks = 4;
    step_b.compute_units = 2;
    step_b.spend = 1;
    step_b.cancellation = Cancellation::Cooperative;

    let mut wrong_type = base_provider(5, b"other.type", 9, 2);
    wrong_type.rights = Rights::READ_PUBLIC;
    wrong_type.estimated_ticks = 1;
    wrong_type.compute_units = 1;
    wrong_type.spend = 0;

    let mut registry = ProviderRegistry::new();
    register(&mut registry, wrong_type);
    register(&mut registry, step_b);
    register(&mut registry, local);
    register(&mut registry, step_a);
    register(&mut registry, fast);

    let limits = Limits {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE)
            .union(Rights::EXPORT_PRIVATE),
        max_spend: 10,
        max_privacy: Privacy::ThirdParty,
        deadline_ticks: 20,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        limits,
    ));
    let plans = must_ok(resolve_alternative_plans(&registry, &task, &limits));
    assert_eq!(plans.len(), 3);
    assert!(!plans.is_empty());
    assert!(plans.get(3).is_none());

    let fastest = must_some(plans.fastest());
    assert_eq!(fastest.summary.total_ticks, 2);
    assert_eq!(fastest.summary.total_compute, 1);
    assert_eq!(fastest.summary.total_spend, 5);
    assert_eq!(fastest.summary.max_privacy, Privacy::ThirdParty);
    assert_eq!(fastest.summary.min_quality, 70);
    assert_eq!(fastest.summary.actions, 1);
    assert_eq!(fastest.summary.loop_factor, 1);
    assert_eq!(
        fastest.required_rights,
        Rights::READ_PRIVATE
            .union(Rights::NETWORK_WRITE)
            .union(Rights::EXPORT_PRIVATE)
    );
    let fastest_action = must_some(fastest.plan.actions[0]);
    assert_eq!(fastest_action.provider, 1);
    let revalidated = must_ok(validate_plan(&fastest.plan, &registry, &task, &limits));
    assert_eq!(revalidated.digest(), fastest.digest);

    let two_step = must_some(plans.get(1));
    let local_plan = must_some(plans.get(2));
    assert_eq!(two_step.summary.total_ticks, 7);
    assert_eq!(two_step.summary.total_compute, 4);
    assert_eq!(two_step.summary.actions, 2);
    assert_eq!(must_some(two_step.plan.actions[0]).provider, 3);
    assert_eq!(must_some(two_step.plan.actions[1]).provider, 4);
    assert_eq!(local_plan.summary.total_ticks, 8);
    assert_eq!(local_plan.summary.total_compute, 3);
    assert_eq!(local_plan.summary.max_privacy, Privacy::Local);
    assert_eq!(
        local_plan.required_rights,
        Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL)
    );

    let most_private = must_some(plans.most_private());
    assert_eq!(most_private.digest, two_step.digest);
    assert_eq!(most_private.summary.max_privacy, Privacy::Local);
    let lowest_compute = must_some(plans.lowest_compute());
    assert_eq!(lowest_compute.digest, fastest.digest);

    let mut registry_reordered = ProviderRegistry::new();
    register(&mut registry_reordered, fast);
    register(&mut registry_reordered, step_b);
    register(&mut registry_reordered, wrong_type);
    register(&mut registry_reordered, step_a);
    register(&mut registry_reordered, local);
    let plans_again = must_ok(resolve_alternative_plans(
        &registry_reordered,
        &task,
        &limits,
    ));
    assert_eq!(plans, plans_again);
}

#[test]
fn private_input_requires_explicit_release_right() {
    let mut remote = base_provider(1, b"remote.compute", 1, 2);
    remote.rights = Rights::READ_PRIVATE.union(Rights::NETWORK_WRITE);
    remote.privacy = Privacy::EncryptedRemote;
    remote.estimated_ticks = 3;
    remote.compute_units = 1;
    remote.spend = 2;
    remote.cancellation = Cancellation::Cooperative;

    let mut local = base_provider(2, b"local.edit", 1, 2);
    local.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    local.privacy = Privacy::Local;
    local.estimated_ticks = 5;
    local.compute_units = 2;
    local.spend = 0;
    local.cancellation = Cancellation::BeforeDispatch;

    let mut inbound = base_provider(3, b"network.read", 1, 2);
    inbound.rights = Rights::READ_PRIVATE.union(Rights::NETWORK_READ);
    inbound.privacy = Privacy::Local;
    inbound.estimated_ticks = 6;
    inbound.compute_units = 4;
    inbound.spend = 0;
    inbound.cancellation = Cancellation::Cooperative;

    let mut registry = ProviderRegistry::new();
    register(&mut registry, remote);
    register(&mut registry, local);
    register(&mut registry, inbound);

    let limits = Limits {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE)
            .union(Rights::NETWORK_READ),
        max_spend: 5,
        max_privacy: Privacy::ThirdParty,
        deadline_ticks: 10,
    };
    let task = must_ok(TaskSpec::new(
        3,
        name(b"private.task"),
        1,
        2,
        Visibility::Private,
        limits,
    ));
    let plans = must_ok(resolve_alternative_plans(&registry, &task, &limits));
    assert_eq!(plans.len(), 2);
    let mut index = 0usize;
    while index < plans.len() {
        let candidate = must_some(plans.get(index));
        assert_ne!(must_some(candidate.plan.actions[0]).provider, 1);
        assert!(!candidate.required_rights.contains(Rights::EXPORT_PRIVATE));
        index += 1;
    }

    let mut remote_plan = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(remote_plan.push_action(1, 3, 2, Cancellation::Cooperative));
    remote_plan.set_start_goal(0, 0);
    remote_plan.set_bounds(3, 2);
    assert_eq!(
        must_err(validate_plan(&remote_plan, &registry, &task, &limits)),
        IntentError::PrivateReleaseNotAuthorized
    );

    let released_limits = Limits {
        rights: limits.rights.union(Rights::EXPORT_PRIVATE),
        ..limits
    };
    let released_task = must_ok(TaskSpec::new(
        3,
        name(b"private.task"),
        1,
        2,
        Visibility::Private,
        released_limits,
    ));
    let released = must_ok(validate_plan(
        &remote_plan,
        &registry,
        &released_task,
        &released_limits,
    ));
    assert!(released.private_release_required());
    assert!(released.required_rights().contains(Rights::EXPORT_PRIVATE));
    assert_eq!(released.summary().total_ticks, 3);
    let released_plans = must_ok(resolve_alternative_plans(
        &registry,
        &released_task,
        &released_limits,
    ));
    assert_eq!(released_plans.len(), 3);
    let fastest = must_some(released_plans.fastest());
    assert_eq!(must_some(fastest.plan.actions[0]).provider, 1);
    assert!(fastest.required_rights.contains(Rights::EXPORT_PRIVATE));
}

#[test]
fn validates_effectful_graphs_and_bounded_loops() {
    let mut step_a = base_provider(1, b"step.a", 1, 3);
    step_a.rights = Rights::READ_PUBLIC.union(Rights::READ_PRIVATE);
    step_a.privacy = Privacy::Local;
    step_a.quality = 80;
    step_a.estimated_ticks = 2;
    step_a.compute_units = 1;
    step_a.spend = 1;
    step_a.cancellation = Cancellation::BeforeDispatch;

    let mut step_b = base_provider(2, b"step.b", 3, 1);
    step_b.rights = Rights::WRITE_LOCAL;
    step_b.privacy = Privacy::Local;
    step_b.quality = 90;
    step_b.estimated_ticks = 3;
    step_b.compute_units = 2;
    step_b.spend = 2;
    step_b.cancellation = Cancellation::Cooperative;

    let mut step_c = base_provider(3, b"step.c", 4, 1);
    step_c.rights = Rights::WRITE_LOCAL;
    step_c.privacy = Privacy::Local;
    step_c.quality = 70;
    step_c.estimated_ticks = 3;
    step_c.compute_units = 2;
    step_c.spend = 2;
    step_c.cancellation = Cancellation::Cooperative;

    let mut registry = ProviderRegistry::new();
    register(&mut registry, step_a);
    register(&mut registry, step_b);
    register(&mut registry, step_c);

    let limits = Limits {
        rights: Rights::READ_PUBLIC
            .union(Rights::READ_PRIVATE)
            .union(Rights::WRITE_LOCAL),
        max_spend: 30,
        max_privacy: Privacy::Local,
        deadline_ticks: 40,
    };
    let task = must_ok(TaskSpec::new(
        5,
        name(b"plan"),
        1,
        1,
        Visibility::Public,
        limits,
    ));

    let mut plan = must_ok(Plan::new(1, 1, Visibility::Public));
    let _ = must_ok(plan.push_action(1, 2, 1, Cancellation::BeforeDispatch));
    let _ = must_ok(plan.push_action(2, 3, 2, Cancellation::Cooperative));
    must_ok(plan.add_edge(0, 1, EdgeKind::Sequence));
    plan.set_start_goal(0, 1);
    plan.set_bounds(5, 3);
    let validated = must_ok(validate_plan(&plan, &registry, &task, &limits));
    assert_eq!(validated.summary().total_ticks, 5);
    assert_eq!(validated.summary().total_compute, 3);
    assert_eq!(validated.summary().total_spend, 3);
    assert_eq!(validated.summary().max_privacy, Privacy::Local);
    assert_eq!(validated.summary().min_quality, 80);
    assert_eq!(validated.summary().actions, 2);
    assert_eq!(validated.summary().loop_factor, 1);
    assert_eq!(
        validated.required_rights(),
        Rights::READ_PUBLIC
            .union(Rights::READ_PRIVATE)
            .union(Rights::WRITE_LOCAL)
    );
    assert!(!validated.private_release_required());
    let again = must_ok(validate_plan(&plan, &registry, &task, &limits));
    assert_eq!(validated.digest(), again.digest());

    let base_plan = *validated.plan();
    let empty = must_ok(Plan::new(1, 1, Visibility::Public));
    assert_eq!(
        must_err(validate_plan(&empty, &registry, &task, &limits)),
        IntentError::EmptyPlan
    );
    assert_eq!(
        must_err(validate_plan(
            &must_ok(Plan::new(1, 1, Visibility::Private)),
            &registry,
            &task,
            &limits
        )),
        IntentError::VisibilityMismatch
    );
    assert_eq!(
        must_err(validate_plan(
            &must_ok(Plan::new(2, 1, Visibility::Public)),
            &registry,
            &task,
            &limits
        )),
        IntentError::InputTypeMismatch
    );
    assert_eq!(
        must_err(validate_plan(
            &must_ok(Plan::new(1, 2, Visibility::Public)),
            &registry,
            &task,
            &limits
        )),
        IntentError::OutputTypeMismatch
    );

    let action_one = must_some(base_plan.actions[1]);
    let mut non_contiguous = base_plan;
    non_contiguous.actions[1] = None;
    non_contiguous.actions[2] = Some(action_one);
    assert_eq!(
        must_err(validate_plan(&non_contiguous, &registry, &task, &limits)),
        IntentError::NonContiguousPlan
    );

    let mut bad = base_plan;
    bad.set_start_goal(0, 2);
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::InvalidEndpoints
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[1].as_mut() {
        action.id = 1;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::DuplicateActionId
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[1].as_mut() {
        action.provider = 99;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::ProviderNotFound
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[1].as_mut() {
        action.cancellation = Cancellation::BeforeDispatch;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::CancellationMismatch
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[0].as_mut() {
        action.deadline_ticks = 0;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::InvalidActionDeadline
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[0].as_mut() {
        action.deadline_ticks = 1;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::ActionDeadlineTooSmall
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[0].as_mut() {
        action.max_spend = 0;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::ActionSpendTooSmall
    );

    let mut bad = base_plan;
    bad.edges[1] = Some(Edge {
        from: 0,
        to: 2,
        kind: EdgeKind::Sequence,
    });
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::EdgeOutOfRange
    );

    let mut bad = base_plan;
    bad.edges[1] = Some(Edge {
        from: 0,
        to: 1,
        kind: EdgeKind::Sequence,
    });
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::DuplicateEdge
    );

    let mut bad = base_plan;
    if let Some(action) = bad.actions[1].as_mut() {
        action.provider = 3;
        action.cancellation = Cancellation::Cooperative;
        action.deadline_ticks = 3;
        action.max_spend = 2;
    }
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::TypeMismatch
    );

    let mut cyclic = base_plan;
    must_ok(cyclic.add_edge(1, 0, EdgeKind::Sequence));
    assert_eq!(
        must_err(validate_plan(&cyclic, &registry, &task, &limits)),
        IntentError::UnboundedCycle
    );

    let mut disconnected = base_plan;
    disconnected.edges[0] = None;
    assert_eq!(
        must_err(validate_plan(&disconnected, &registry, &task, &limits)),
        IntentError::DisconnectedPlan
    );

    let mut looped = base_plan;
    must_ok(looped.add_edge(
        1,
        0,
        EdgeKind::Loop(LoopBound {
            max_iterations: 2,
            stop: Some(StopCondition::GoalSatisfied),
        }),
    ));
    looped.set_bounds(15, 9);
    let loop_validated = must_ok(validate_plan(&looped, &registry, &task, &limits));
    assert_eq!(loop_validated.summary().loop_factor, 3);
    assert_eq!(loop_validated.summary().total_ticks, 15);
    assert_eq!(loop_validated.summary().total_compute, 9);
    assert_eq!(loop_validated.summary().total_spend, 9);
    assert_ne!(loop_validated.digest(), validated.digest());

    let mut under_budget = looped;
    under_budget.set_bounds(5, 3);
    assert_eq!(
        must_err(validate_plan(&under_budget, &registry, &task, &limits)),
        IntentError::PlanDeadlineExceeded
    );

    let mut bad_loop = base_plan;
    must_ok(bad_loop.add_edge(
        1,
        0,
        EdgeKind::Loop(LoopBound {
            max_iterations: 0,
            stop: Some(StopCondition::GoalSatisfied),
        }),
    ));
    assert_eq!(
        must_err(validate_plan(&bad_loop, &registry, &task, &limits)),
        IntentError::LoopBoundInvalid
    );

    let mut bad_loop = base_plan;
    must_ok(bad_loop.add_edge(
        1,
        0,
        EdgeKind::Loop(LoopBound {
            max_iterations: MAX_LOOP_ITERATIONS + 1,
            stop: Some(StopCondition::BudgetExhausted),
        }),
    ));
    assert_eq!(
        must_err(validate_plan(&bad_loop, &registry, &task, &limits)),
        IntentError::LoopBoundInvalid
    );

    let mut bad_loop = base_plan;
    must_ok(bad_loop.add_edge(
        1,
        0,
        EdgeKind::Loop(LoopBound {
            max_iterations: 2,
            stop: None,
        }),
    ));
    assert_eq!(
        must_err(validate_plan(&bad_loop, &registry, &task, &limits)),
        IntentError::LoopStopMissing
    );

    let mut bad = base_plan;
    bad.set_bounds(4, 3);
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::PlanDeadlineExceeded
    );
    let mut bad = base_plan;
    bad.set_bounds(5, 2);
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::PlanSpendExceeded
    );
    let mut bad = base_plan;
    bad.set_bounds(41, 3);
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::DeadlineNotGranted
    );
    let mut bad = base_plan;
    bad.set_bounds(5, 31);
    assert_eq!(
        must_err(validate_plan(&bad, &registry, &task, &limits)),
        IntentError::SpendNotGranted
    );

    let mut private_a = step_a;
    private_a.privacy = Privacy::ThirdParty;
    let mut privacy_registry = ProviderRegistry::new();
    register(&mut privacy_registry, private_a);
    register(&mut privacy_registry, step_b);
    assert_eq!(
        must_err(validate_plan(&base_plan, &privacy_registry, &task, &limits)),
        IntentError::PrivacyExceeded
    );

    let narrow_limits = Limits {
        rights: Rights::READ_PUBLIC.union(Rights::READ_PRIVATE),
        ..limits
    };
    let narrow_task = must_ok(TaskSpec::new(
        5,
        name(b"plan"),
        1,
        1,
        Visibility::Public,
        narrow_limits,
    ));
    assert_eq!(
        must_err(validate_plan(
            &base_plan,
            &registry,
            &narrow_task,
            &narrow_limits
        )),
        IntentError::InsufficientRights
    );

    let mut wrong_goal = must_ok(Plan::new(1, 2, Visibility::Public));
    let _ = must_ok(wrong_goal.push_action(1, 2, 1, Cancellation::BeforeDispatch));
    wrong_goal.set_start_goal(0, 0);
    wrong_goal.set_bounds(2, 1);
    let output_task = must_ok(TaskSpec::new(
        5,
        name(b"plan"),
        1,
        2,
        Visibility::Public,
        limits,
    ));
    assert_eq!(
        must_err(validate_plan(&wrong_goal, &registry, &output_task, &limits)),
        IntentError::OutputTypeMismatch
    );

    let mut wrong_start = must_ok(Plan::new(1, 1, Visibility::Public));
    let _ = must_ok(wrong_start.push_action(2, 3, 2, Cancellation::Cooperative));
    wrong_start.set_start_goal(0, 0);
    wrong_start.set_bounds(3, 2);
    assert_eq!(
        must_err(validate_plan(&wrong_start, &registry, &task, &limits)),
        IntentError::InputTypeMismatch
    );

    let mut capacity = must_ok(Plan::new(1, 1, Visibility::Public));
    let mut push = 0usize;
    while push < 4 {
        let _ = must_ok(capacity.push_action(1, 2, 1, Cancellation::BeforeDispatch));
        push += 1;
    }
    assert_eq!(
        must_err(capacity.push_action(1, 2, 1, Cancellation::BeforeDispatch)),
        IntentError::PlanCapacityExceeded
    );
    let mut edge_capacity = must_ok(Plan::new(1, 1, Visibility::Public));
    let mut edge = 0usize;
    while edge < 8 {
        must_ok(edge_capacity.add_edge(0, 0, EdgeKind::Sequence));
        edge += 1;
    }
    assert_eq!(
        must_err(edge_capacity.add_edge(0, 0, EdgeKind::Sequence)),
        IntentError::PlanCapacityExceeded
    );
}

#[test]
fn approval_binding_invalidates_mismatches_and_stale_versions() {
    let mut fast = base_provider(1, b"local.fast", 1, 2);
    fast.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    fast.quality = 90;
    fast.estimated_ticks = 4;
    fast.compute_units = 2;
    fast.spend = 2;
    fast.cancellation = Cancellation::Cooperative;

    let mut slow = base_provider(2, b"local.slow", 1, 2);
    slow.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    slow.quality = 80;
    slow.estimated_ticks = 6;
    slow.compute_units = 1;
    slow.spend = 1;
    slow.cancellation = Cancellation::BeforeDispatch;

    let mut registry = ProviderRegistry::new();
    register(&mut registry, fast);
    register(&mut registry, slow);
    let limits = Limits {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        max_spend: 10,
        max_privacy: Privacy::Local,
        deadline_ticks: 20,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        limits,
    ));

    let mut plan_a = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(plan_a.push_action(1, 4, 2, Cancellation::Cooperative));
    plan_a.set_start_goal(0, 0);
    plan_a.set_bounds(4, 2);
    let validated_a = must_ok(validate_plan(&plan_a, &registry, &task, &limits));

    let mut plan_b = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(plan_b.push_action(2, 6, 1, Cancellation::BeforeDispatch));
    plan_b.set_start_goal(0, 0);
    plan_b.set_bounds(6, 1);
    let validated_b = must_ok(validate_plan(&plan_b, &registry, &task, &limits));
    assert_ne!(validated_a.digest(), validated_b.digest());

    let context = approval_context(b"payload-v1", b"branch:draft", 1, 100, 1);
    let approval = must_ok(Approval::grant(&validated_a, &context, 42));
    assert_eq!(approval.plan_digest(), validated_a.digest());
    assert_eq!(approval.approver(), 42);
    assert_eq!(approval.expires_at_tick(), 100);
    assert_eq!(approval.policy_version(), 1);

    let receipt = must_ok(execute_approved_plan(&validated_a, &approval, &context, 10));
    assert_eq!(receipt.plan_digest(), validated_a.digest());
    assert_eq!(receipt.approval_digest(), approval.digest());
    assert_eq!(receipt.payload_digest(), Digest::of(b"payload-v1"));
    assert_eq!(receipt.destination(), name(b"branch:draft"));
    assert_eq!(receipt.inputs_digest(), context.inputs_digest);
    assert_eq!(receipt.rights(), validated_a.required_rights());
    assert_eq!(receipt.spent(), 2);
    assert_eq!(receipt.ticks(), 4);
    assert_eq!(receipt.policy_version(), 1);
    assert_eq!(receipt.completed_at_tick(), 10);
    let receipt_again = must_ok(execute_approved_plan(&validated_a, &approval, &context, 10));
    assert_eq!(receipt, receipt_again);
    let later_receipt = must_ok(execute_approved_plan(&validated_a, &approval, &context, 11));
    assert_ne!(receipt.digest(), later_receipt.digest());

    assert_eq!(
        must_err(approval.verify_dispatch(&validated_b, &context, 10)),
        IntentError::ApprovalPlanMismatch
    );
    assert_eq!(
        must_err(execute_approved_plan(&validated_b, &approval, &context, 10)),
        IntentError::ApprovalPlanMismatch
    );

    let changed_payload = ApprovalContext {
        payload_digest: Digest::of(b"payload-v2"),
        ..context
    };
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &changed_payload, 10)),
        IntentError::ApprovalPayloadMismatch
    );
    let changed_destination = ApprovalContext {
        destination: name(b"branch:other"),
        ..context
    };
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &changed_destination, 10)),
        IntentError::ApprovalDestinationMismatch
    );
    let changed_inputs = approval_context(b"payload-v1", b"branch:draft", 2, 100, 1);
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &changed_inputs, 10)),
        IntentError::ApprovalInputsMismatch
    );
    let changed_policy = ApprovalContext {
        policy_version: 2,
        ..context
    };
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &changed_policy, 10)),
        IntentError::ApprovalPolicyMismatch
    );
    let changed_expiry = ApprovalContext {
        expires_at_tick: 200,
        ..context
    };
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &changed_expiry, 10)),
        IntentError::ApprovalExpiryMismatch
    );
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &context, 100)),
        IntentError::ApprovalExpired
    );
    assert_eq!(
        must_err(approval.verify_dispatch(&validated_a, &context, 101)),
        IntentError::ApprovalExpired
    );

    assert_eq!(
        must_err(Approval::grant(&validated_a, &context, 0)),
        IntentError::ApprovalPrincipalInvalid
    );
    assert_eq!(
        must_err(InputVersion::new(name(b"source"), 0)),
        IntentError::InvalidInputVersions
    );
    assert_eq!(
        must_err(ApprovalContext::new(
            context.payload_digest,
            context.destination,
            &[],
            0,
            1
        )),
        IntentError::InvalidApprovalContext
    );
    assert_eq!(
        must_err(ApprovalContext::new(
            context.payload_digest,
            context.destination,
            &[],
            100,
            0
        )),
        IntentError::InvalidApprovalContext
    );
    let duplicates = [
        must_ok(InputVersion::new(name(b"source"), 1)),
        must_ok(InputVersion::new(name(b"source"), 2)),
    ];
    assert_eq!(
        must_err(ApprovalContext::new(
            context.payload_digest,
            context.destination,
            &duplicates,
            100,
            1
        )),
        IntentError::InvalidInputVersions
    );

    let mut fast_revised = fast;
    fast_revised.revision = 2;
    let mut revised_registry = ProviderRegistry::new();
    register(&mut revised_registry, fast_revised);
    register(&mut revised_registry, slow);
    let revised_validated = must_ok(validate_plan(
        validated_a.plan(),
        &revised_registry,
        &task,
        &limits,
    ));
    assert_ne!(revised_validated.digest(), validated_a.digest());
    assert_eq!(
        must_err(approval.verify_dispatch(&revised_validated, &context, 10)),
        IntentError::ApprovalPlanMismatch
    );
}

#[test]
fn standing_policies_are_bounded_and_success_never_expands_authority() {
    let fixture = simple_fixture();
    let context = approval_context(b"payload-policy", b"workspace.notes", 1, 100, 1);
    let approval = must_ok(Approval::grant(&fixture.validated, &context, 42));
    let receipt = must_ok(execute_approved_plan(
        &fixture.validated,
        &approval,
        &context,
        10,
    ));

    let scope = PolicyScope {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        destination: name(b"workspace.notes"),
        max_privacy: Privacy::Local,
    };
    let limits = PolicyLimits {
        expires_at_tick: 1000,
        rate_limit: 2,
        rate_window_ticks: 50,
        budget_limit: 10,
    };
    let proposal = must_ok(propose_policy_from_receipt(&receipt, scope, limits, 20));
    assert_eq!(proposal.scope(), scope);
    assert_eq!(proposal.limits(), limits);
    assert_eq!(proposal.evidence_receipt_digest(), receipt.digest());
    assert_eq!(proposal.issued_at_tick(), 20);

    let mut store = PolicyStore::new();
    assert!(store.policy(1).is_none());
    assert_eq!(
        must_err(store.authorize(
            1,
            PolicyUse {
                rights: Rights::READ_PRIVATE,
                destination: name(b"workspace.notes"),
                privacy: Privacy::Local,
                spend: 1,
            },
            21
        )),
        IntentError::PolicyNotFound
    );

    let narrower = must_ok(propose_policy_from_receipt(
        &receipt,
        PolicyScope {
            rights: Rights::READ_PRIVATE,
            ..scope
        },
        limits,
        20,
    ));
    let wrong_approval = must_ok(PolicyApproval::grant(&narrower, 5, 100, 20));
    assert_eq!(
        must_err(store.install(&proposal, &wrong_approval, 21)),
        IntentError::PolicyApprovalMismatch
    );

    assert_eq!(
        must_err(PolicyApproval::grant(&proposal, 0, 100, 20)),
        IntentError::PolicyApprovalPrincipalInvalid
    );
    assert_eq!(
        must_err(PolicyApproval::grant(&proposal, 5, 20, 20)),
        IntentError::PolicyApprovalExpired
    );
    let policy_approval = must_ok(PolicyApproval::grant(&proposal, 5, 100, 20));
    assert_eq!(policy_approval.proposal_digest(), proposal.digest());
    assert_eq!(policy_approval.approver(), 5);
    assert_eq!(policy_approval.expires_at_tick(), 100);
    assert_eq!(
        must_err(store.install(&proposal, &policy_approval, 19)),
        IntentError::PolicyClockRegression
    );
    assert_eq!(
        must_err(store.install(&proposal, &policy_approval, 100)),
        IntentError::PolicyApprovalExpired
    );
    let policy_id = must_ok(store.install(&proposal, &policy_approval, 30));
    assert_eq!(policy_id, 1);
    let installed = must_some(store.policy(1));
    assert_eq!(installed.id(), 1);
    assert_eq!(installed.version(), 1);
    assert_eq!(installed.scope(), scope);
    assert_eq!(installed.limits(), limits);
    assert_eq!(installed.evidence_receipt_digest(), receipt.digest());
    assert!(installed.active());
    assert_eq!(installed.rate_used(), 0);
    assert_eq!(installed.budget_used(), 0);
    assert_eq!(installed.window_started_tick(), 30);
    assert_eq!(installed.last_used_tick(), 30);

    let allowed = PolicyUse {
        rights: Rights::READ_PRIVATE,
        destination: name(b"workspace.notes"),
        privacy: Privacy::Local,
        spend: 5,
    };
    let first = must_ok(store.authorize(1, allowed, 31));
    assert_eq!(
        first,
        PolicyUseReceipt {
            policy_id: 1,
            policy_version: 1,
            rights: Rights::READ_PRIVATE,
            spend: 5,
            rate_used: 1,
            budget_used: 5,
            used_at_tick: 31,
            window_started_tick: 30,
        }
    );
    let second = must_ok(store.authorize(1, allowed, 32));
    assert_eq!(second.rate_used, 2);
    assert_eq!(second.budget_used, 10);
    assert_eq!(
        must_err(store.authorize(
            1,
            PolicyUse {
                spend: 1,
                ..allowed
            },
            33
        )),
        IntentError::PolicyRateLimited
    );
    let after_rate = must_some(store.policy(1));
    assert_eq!(after_rate.budget_used(), 10);
    assert_eq!(after_rate.rate_used(), 2);
    assert_eq!(after_rate.last_used_tick(), 32);

    let after_window = must_ok(store.authorize(
        1,
        PolicyUse {
            spend: 0,
            ..allowed
        },
        81,
    ));
    assert_eq!(after_window.rate_used, 1);
    assert_eq!(after_window.budget_used, 10);
    assert_eq!(after_window.window_started_tick, 81);
    let after_window_again = must_ok(store.authorize(
        1,
        PolicyUse {
            spend: 0,
            ..allowed
        },
        82,
    ));
    assert_eq!(after_window_again.rate_used, 2);
    assert_eq!(
        must_err(store.authorize(
            1,
            PolicyUse {
                spend: 0,
                ..allowed
            },
            83
        )),
        IntentError::PolicyRateLimited
    );

    let after_budget = must_some(store.policy(1));
    assert_eq!(after_budget.budget_used(), 10);
    assert_eq!(after_budget.rate_used(), 2);
    assert_eq!(after_budget.window_started_tick(), 81);
    assert_eq!(after_budget.last_used_tick(), 82);

    let mut fresh_store = PolicyStore::new();
    let fresh_id = must_ok(fresh_store.install(&proposal, &policy_approval, 30));
    assert_eq!(fresh_id, 1);
    assert_eq!(
        must_err(fresh_store.install(&proposal, &policy_approval, 31)),
        IntentError::PolicyAlreadyInstalled
    );
    let _ = must_ok(fresh_store.authorize(1, allowed, 31));
    let _ = must_ok(fresh_store.authorize(1, allowed, 32));
    assert_eq!(
        must_err(fresh_store.authorize(
            1,
            PolicyUse {
                spend: 1,
                ..allowed
            },
            33
        )),
        IntentError::PolicyRateLimited
    );
    let before_window = must_some(fresh_store.policy(1));
    assert_eq!(before_window.budget_used(), 10);
    assert_eq!(before_window.rate_used(), 2);
    assert_eq!(before_window.window_started_tick(), 30);
    assert_eq!(
        must_err(fresh_store.authorize(
            1,
            PolicyUse {
                spend: 1,
                ..allowed
            },
            81
        )),
        IntentError::PolicyBudgetExceeded
    );
    let after_budget_error = must_some(fresh_store.policy(1));
    assert_eq!(after_budget_error.budget_used(), 10);
    assert_eq!(after_budget_error.rate_used(), 0);
    assert_eq!(after_budget_error.window_started_tick(), 81);
    assert_eq!(after_budget_error.last_used_tick(), 32);

    let out_of_scope_rights = PolicyUse {
        rights: Rights::READ_PRIVATE.union(Rights::NETWORK_WRITE),
        ..allowed
    };
    assert_eq!(
        must_err(fresh_store.authorize(1, out_of_scope_rights, 82)),
        IntentError::PolicyOutOfScope
    );
    let out_of_scope_destination = PolicyUse {
        destination: name(b"other.dest"),
        ..allowed
    };
    assert_eq!(
        must_err(fresh_store.authorize(1, out_of_scope_destination, 82)),
        IntentError::PolicyOutOfScope
    );
    let out_of_scope_privacy = PolicyUse {
        privacy: Privacy::EncryptedRemote,
        ..allowed
    };
    assert_eq!(
        must_err(fresh_store.authorize(1, out_of_scope_privacy, 82)),
        IntentError::PolicyOutOfScope
    );
    assert_eq!(
        must_err(fresh_store.authorize(1, allowed, 31)),
        IntentError::PolicyClockRegression
    );
    assert_eq!(
        must_err(fresh_store.authorize(1, allowed, 1000)),
        IntentError::PolicyExpired
    );

    let broad_scope = PolicyScope {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE),
        destination: name(b"workspace.notes"),
        max_privacy: Privacy::ThirdParty,
    };
    let broad_limits = PolicyLimits {
        expires_at_tick: 2000,
        rate_limit: 10,
        rate_window_ticks: 50,
        budget_limit: 100,
    };
    let broad = must_ok(propose_policy_from_receipt(
        &receipt,
        broad_scope,
        broad_limits,
        40,
    ));
    assert_ne!(broad.digest(), proposal.digest());
    assert_eq!(
        must_err(fresh_store.install(&broad, &policy_approval, 41)),
        IntentError::PolicyApprovalMismatch
    );
    assert!(fresh_store.policy(2).is_none());

    let original_scope = must_some(fresh_store.policy(1)).scope();
    let original_limits = must_some(fresh_store.policy(1)).limits();
    let original_version = must_some(fresh_store.policy(1)).version();
    assert_eq!(original_scope, scope);
    assert_eq!(original_limits, limits);
    assert_eq!(original_version, 1);
    assert_eq!(
        must_some(fresh_store.policy(1)).evidence_receipt_digest(),
        receipt.digest()
    );

    let mut remote = base_provider(1, b"publish.provider", 1, 2);
    remote.rights = Rights::READ_PRIVATE.union(Rights::NETWORK_WRITE);
    remote.privacy = Privacy::Local;
    remote.estimated_ticks = 2;
    remote.spend = 1;
    remote.cancellation = Cancellation::Cooperative;
    let mut registry = ProviderRegistry::new();
    register(&mut registry, remote);
    let mut broad_plan = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(broad_plan.push_action(1, 2, 1, Cancellation::Cooperative));
    broad_plan.set_start_goal(0, 0);
    broad_plan.set_bounds(2, 1);
    assert_eq!(
        must_err(validate_plan(
            &broad_plan,
            &registry,
            &fixture.task,
            &fixture.limits
        )),
        IntentError::PrivateReleaseNotAuthorized
    );

    must_ok(fresh_store.revoke(1));
    assert!(!must_some(fresh_store.policy(1)).active());
    assert_eq!(
        must_err(fresh_store.authorize(1, allowed, 90)),
        IntentError::PolicyRevoked
    );
    assert_eq!(must_err(fresh_store.revoke(1)), IntentError::PolicyRevoked);
    assert_eq!(must_err(fresh_store.revoke(2)), IntentError::PolicyNotFound);
    assert_eq!(
        must_err(fresh_store.authorize(0, allowed, 90)),
        IntentError::PolicyNotFound
    );
    assert_eq!(
        must_err(fresh_store.authorize(2, allowed, 90)),
        IntentError::PolicyNotFound
    );
    assert!(fresh_store.policy(0).is_none());
    assert!(fresh_store.policy(9).is_none());

    let invalid_scope = PolicyScope {
        rights: Rights::NONE,
        ..scope
    };
    assert_eq!(
        must_err(propose_policy_from_receipt(
            &receipt,
            invalid_scope,
            limits,
            20
        )),
        IntentError::InvalidPolicy
    );
    for bad_limits in [
        PolicyLimits {
            expires_at_tick: 20,
            ..limits
        },
        PolicyLimits {
            rate_limit: 0,
            ..limits
        },
        PolicyLimits {
            rate_window_ticks: 0,
            ..limits
        },
        PolicyLimits {
            budget_limit: 0,
            ..limits
        },
    ] {
        assert_eq!(
            must_err(propose_policy_from_receipt(&receipt, scope, bad_limits, 20)),
            IntentError::InvalidPolicy
        );
    }

    let mut full = PolicyStore::new();
    let mut installed = 0usize;
    while installed < MAX_POLICIES {
        let destination = name(format!("dest.{installed}").as_bytes());
        let unique_proposal = must_ok(propose_policy_from_receipt(
            &receipt,
            PolicyScope {
                destination,
                ..scope
            },
            limits,
            20,
        ));
        let unique_approval = must_ok(PolicyApproval::grant(&unique_proposal, 5, 100, 20));
        let id = must_ok(full.install(&unique_proposal, &unique_approval, 30));
        assert_eq!(id as usize, installed + 1);
        installed += 1;
    }
    let extra_proposal = must_ok(propose_policy_from_receipt(
        &receipt,
        PolicyScope {
            destination: name(b"dest.extra"),
            ..scope
        },
        limits,
        20,
    ));
    let extra_approval = must_ok(PolicyApproval::grant(&extra_proposal, 5, 100, 20));
    assert_eq!(
        must_err(full.install(&extra_proposal, &extra_approval, 30)),
        IntentError::PolicyLimitReached
    );
}

#[test]
fn versioned_reusable_views_preserve_manual_edits_and_separate_actions() {
    let layout1 = [
        ViewField {
            key: name(b"title"),
            value: text(b"Draft v1"),
        },
        ViewField {
            key: name(b"body"),
            value: text(b"Generated body v1"),
        },
    ];
    let actions1 = [ActionRef {
        slot: name(b"primary"),
        action: name(b"save_draft"),
    }];
    let mut library = ToolLibrary::new();
    assert_eq!(must_ok(library.pin(1, &layout1, &actions1)), 1);
    assert_eq!(must_ok(library.latest_version(1)), 1);
    let stored_v1 = must_ok(library.version(1, 1));
    assert_eq!(stored_v1.version, 1);
    assert_eq!(stored_v1.layout[0], Some(layout1[0]));
    assert_eq!(stored_v1.actions[0], Some(actions1[0]));

    let mut edits = EditStore::new();
    let clean_v1 = must_ok(library.resolve(1, 1, &edits, 8));
    assert_eq!(clean_v1.view_id, 1);
    assert_eq!(clean_v1.version, 1);
    assert_eq!(
        clean_v1.field_value(name(b"title")),
        Some(text(b"Draft v1"))
    );
    assert_eq!(
        clean_v1.field_value(name(b"body")),
        Some(text(b"Generated body v1"))
    );
    assert_eq!(
        clean_v1.action_for(name(b"primary")),
        Some(name(b"save_draft"))
    );

    let layout2 = [
        ViewField {
            key: name(b"title"),
            value: text(b"Draft v2"),
        },
        ViewField {
            key: name(b"body"),
            value: text(b"Generated body v2"),
        },
        ViewField {
            key: name(b"note"),
            value: text(b"Model refreshed"),
        },
    ];
    let actions2 = [
        ActionRef {
            slot: name(b"primary"),
            action: name(b"save_draft"),
        },
        ActionRef {
            slot: name(b"secondary"),
            action: name(b"publish_draft"),
        },
    ];
    assert_eq!(must_ok(library.publish_version(1, &layout2, &actions2)), 2);
    assert_eq!(must_ok(library.latest_version(1)), 2);

    must_ok(edits.set_override(7, 1, name(b"body"), text(b"User edited body")));
    let edited_v2 = must_ok(library.resolve(1, 2, &edits, 7));
    assert_eq!(edited_v2.version, 2);
    assert_eq!(
        edited_v2.field_value(name(b"title")),
        Some(text(b"Draft v2"))
    );
    assert_eq!(
        edited_v2.field_value(name(b"body")),
        Some(text(b"User edited body"))
    );
    assert_eq!(
        edited_v2.field_value(name(b"note")),
        Some(text(b"Model refreshed"))
    );
    assert_eq!(
        edited_v2.action_for(name(b"primary")),
        Some(name(b"save_draft"))
    );
    assert_eq!(
        edited_v2.action_for(name(b"secondary")),
        Some(name(b"publish_draft"))
    );

    let clean_v2 = must_ok(library.resolve(1, 2, &edits, 8));
    assert_eq!(
        clean_v2.field_value(name(b"title")),
        Some(text(b"Draft v2"))
    );
    assert_eq!(
        clean_v2.field_value(name(b"body")),
        Some(text(b"Generated body v2"))
    );

    must_ok(edits.set_override(7, 1, name(b"title"), text(b"My title")));
    let layout3 = [
        ViewField {
            key: name(b"title"),
            value: text(b"Draft v3"),
        },
        ViewField {
            key: name(b"body"),
            value: text(b"Generated body v3"),
        },
        ViewField {
            key: name(b"note"),
            value: text(b"Model refreshed v3"),
        },
    ];
    assert_eq!(must_ok(library.publish_version(1, &layout3, &actions1)), 3);
    let edited_v3 = must_ok(library.resolve(1, 3, &edits, 7));
    assert_eq!(
        edited_v3.field_value(name(b"title")),
        Some(text(b"My title"))
    );
    assert_eq!(
        edited_v3.field_value(name(b"body")),
        Some(text(b"User edited body"))
    );
    assert_eq!(
        edited_v3.field_value(name(b"note")),
        Some(text(b"Model refreshed v3"))
    );
    assert_eq!(
        edited_v3.action_for(name(b"primary")),
        Some(name(b"save_draft"))
    );
    assert_eq!(edited_v3.action_for(name(b"secondary")), None);
    let clean_v3 = must_ok(library.resolve(1, 3, &edits, 8));
    assert_eq!(
        clean_v3.field_value(name(b"title")),
        Some(text(b"Draft v3"))
    );
    assert_eq!(
        clean_v3.field_value(name(b"body")),
        Some(text(b"Generated body v3"))
    );

    let archived_v1 = must_ok(library.resolve(1, 1, &edits, 8));
    assert_eq!(
        archived_v1.field_value(name(b"title")),
        Some(text(b"Draft v1"))
    );
    let user_archived_v1 = must_ok(library.resolve(1, 1, &edits, 7));
    assert_eq!(
        user_archived_v1.field_value(name(b"title")),
        Some(text(b"My title"))
    );
    assert_eq!(
        user_archived_v1.field_value(name(b"body")),
        Some(text(b"User edited body"))
    );

    assert_eq!(
        must_err(edits.clear_override(7, 1, name(b"missing"))),
        IntentError::EditNotFound
    );
    must_ok(edits.clear_override(7, 1, name(b"body")));
    let cleared_v3 = must_ok(library.resolve(1, 3, &edits, 7));
    assert_eq!(
        cleared_v3.field_value(name(b"title")),
        Some(text(b"My title"))
    );
    assert_eq!(
        cleared_v3.field_value(name(b"body")),
        Some(text(b"Generated body v3"))
    );
    assert_eq!(
        must_err(edits.clear_override(9, 1, name(b"body"))),
        IntentError::EditNotFound
    );

    assert_eq!(
        must_err(library.pin(1, &layout1, &actions1)),
        IntentError::ViewExists
    );
    assert_eq!(
        must_err(library.pin(0, &layout1, &actions1)),
        IntentError::InvalidView
    );
    assert_eq!(
        must_err(library.pin(5, &layout1, &actions1)),
        IntentError::InvalidView
    );
    let duplicate_fields = [
        ViewField {
            key: name(b"title"),
            value: text(b"A"),
        },
        ViewField {
            key: name(b"title"),
            value: text(b"B"),
        },
    ];
    assert_eq!(
        must_err(library.pin(2, &duplicate_fields, &actions1)),
        IntentError::DuplicateViewField
    );
    let duplicate_actions = [
        ActionRef {
            slot: name(b"primary"),
            action: name(b"save_draft"),
        },
        ActionRef {
            slot: name(b"primary"),
            action: name(b"other"),
        },
    ];
    assert_eq!(
        must_err(library.pin(2, &layout1, &duplicate_actions)),
        IntentError::DuplicateActionSlot
    );
    let too_many_fields = [
        layout1[0],
        layout1[1],
        ViewField {
            key: name(b"k3"),
            value: text(b"3"),
        },
        ViewField {
            key: name(b"k4"),
            value: text(b"4"),
        },
        ViewField {
            key: name(b"k5"),
            value: text(b"5"),
        },
    ];
    assert_eq!(
        must_err(library.pin(2, &too_many_fields, &actions1)),
        IntentError::ViewCapacityLimit
    );
    let too_many_actions = [
        actions1[0],
        ActionRef {
            slot: name(b"a2"),
            action: name(b"a2"),
        },
        ActionRef {
            slot: name(b"a3"),
            action: name(b"a3"),
        },
        ActionRef {
            slot: name(b"a4"),
            action: name(b"a4"),
        },
    ];
    assert_eq!(
        must_err(library.pin(2, &layout1, &too_many_actions)),
        IntentError::ViewCapacityLimit
    );

    assert_eq!(must_ok(library.pin(2, &layout1, &actions1)), 1);
    let mut version = 1u32;
    while (version as usize) < MAX_VIEW_VERSIONS {
        let next = must_ok(library.publish_version(2, &layout1, &actions1));
        assert_eq!(next, version + 1);
        version = next;
    }
    assert_eq!(
        must_err(library.publish_version(2, &layout1, &actions1)),
        IntentError::ViewVersionLimit
    );
    assert_eq!(
        must_err(library.publish_version(3, &layout1, &actions1)),
        IntentError::ViewNotFound
    );
    assert_eq!(
        must_err(library.latest_version(3)),
        IntentError::ViewNotFound
    );
    assert_eq!(
        must_err(library.resolve(3, 1, &edits, 7)),
        IntentError::ViewNotFound
    );
    assert_eq!(
        must_err(library.version(2, 0)),
        IntentError::ViewVersionNotFound
    );
    assert_eq!(
        must_err(library.version(2, MAX_VIEW_VERSIONS as u32 + 1)),
        IntentError::ViewVersionNotFound
    );

    assert_eq!(
        must_err(edits.set_override(0, 1, name(b"body"), text(b"x"))),
        IntentError::InvalidEdit
    );
    assert_eq!(
        must_err(edits.set_override(1, 5, name(b"body"), text(b"x"))),
        IntentError::InvalidView
    );

    let mut many = EditStore::new();
    let mut user = 1u32;
    while (user as usize) <= MAX_EDIT_ENTRIES {
        must_ok(many.set_override(user, 1, name(b"body"), text(b"x")));
        user += 1;
    }
    assert_eq!(
        must_err(many.set_override(9, 1, name(b"body"), text(b"x"))),
        IntentError::EditLimitReached
    );
    let mut one = EditStore::new();
    let mut index = 0u8;
    while (index as usize) < MAX_VIEW_FIELDS {
        let key_bytes = [b'k', b'0' + index];
        must_ok(one.set_override(1, 1, name(&key_bytes), text(b"v")));
        index += 1;
    }
    assert_eq!(
        must_err(one.set_override(1, 1, name(b"extra"), text(b"v"))),
        IntentError::EditLimitReached
    );

    let mut publish_provider = base_provider(1, b"publish.provider", 1, 2);
    publish_provider.rights = Rights::PUBLISH;
    publish_provider.privacy = Privacy::Local;
    publish_provider.estimated_ticks = 2;
    publish_provider.compute_units = 1;
    publish_provider.spend = 0;
    let mut registry = ProviderRegistry::new();
    register(&mut registry, publish_provider);
    let limits = Limits {
        rights: Rights::READ_PRIVATE,
        max_spend: 1,
        max_privacy: Privacy::Local,
        deadline_ticks: 10,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"publish_task"),
        1,
        2,
        Visibility::Private,
        limits,
    ));
    assert_eq!(
        must_err(resolve_alternative_plans(&registry, &task, &limits)),
        IntentError::NoCompatiblePlan
    );
    let mut publish_plan = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(publish_plan.push_action(1, 2, 0, Cancellation::BeforeDispatch));
    publish_plan.set_start_goal(0, 0);
    publish_plan.set_bounds(2, 0);
    assert_eq!(
        must_err(validate_plan(&publish_plan, &registry, &task, &limits)),
        IntentError::PrivateReleaseNotAuthorized
    );
}

#[test]
fn rejects_invalid_descriptors_and_typed_bounds() {
    assert_eq!(must_err(Name::new(b"")), IntentError::InvalidName);
    assert_eq!(must_err(Name::new(b"has space")), IntentError::InvalidName);
    assert_eq!(must_err(Name::new(&[b'a'; 33])), IntentError::InvalidName);
    assert_eq!(name(b"valid.name-1:ok").as_str(), "valid.name-1:ok");
    assert_eq!(must_err(Text::new(&[0u8])), IntentError::InvalidText);
    assert_eq!(must_err(Text::new(&[0xFF, 0xFE])), IntentError::InvalidText);
    assert_eq!(must_err(Text::new(&[b'x'; 65])), IntentError::InvalidText);
    assert_eq!(text("caf\u{e9}".as_bytes()).as_str(), "caf\u{e9}");
    assert_eq!(
        must_err(Rights::from_bits(0x8000)),
        IntentError::InvalidRights
    );
    assert_eq!(must_ok(Rights::from_bits(Rights::ALL.bits())), Rights::ALL);
    assert_eq!(
        Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .intersection(Rights::WRITE_LOCAL),
        Rights::WRITE_LOCAL
    );
    assert!(Rights::READ_PRIVATE.intersects(Rights::READ_PRIVATE.union(Rights::PUBLISH)));
    assert!(Rights::NONE.is_empty());

    let mut registry = ProviderRegistry::new();
    let mut bad = base_provider(0, b"zero.id", 1, 2);
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::InvalidProvider
    );
    bad.id = 9;
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::InvalidProvider
    );
    let mut bad = base_provider(1, b"bad.type", 0, 2);
    assert_eq!(must_err(registry.register(bad)), IntentError::InvalidType);
    bad.input_type = 1;
    bad.output_type = 0;
    assert_eq!(must_err(registry.register(bad)), IntentError::InvalidType);
    let mut bad = base_provider(1, b"bad.quality", 1, 2);
    bad.quality = 101;
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::InvalidProvider
    );
    bad.quality = 100;
    bad.estimated_ticks = 0;
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::InvalidProvider
    );
    bad.estimated_ticks = 1;
    bad.revision = 0;
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::InvalidProvider
    );
    bad.revision = 1;
    register(&mut registry, bad);
    assert_eq!(registry.provider(1), Some(&bad));
    assert!(registry.provider(0).is_none());
    assert!(registry.provider(2).is_none());
    assert_eq!(
        must_err(registry.register(bad)),
        IntentError::ProviderExists
    );

    let limits = Limits {
        rights: Rights::READ_PUBLIC,
        max_spend: 1,
        max_privacy: Privacy::Local,
        deadline_ticks: 1,
    };
    assert_eq!(
        must_err(TaskSpec::new(
            0,
            name(b"task"),
            1,
            2,
            Visibility::Public,
            limits
        )),
        IntentError::InvalidTask
    );
    assert_eq!(
        must_err(TaskSpec::new(
            1,
            name(b"task"),
            0,
            2,
            Visibility::Public,
            limits
        )),
        IntentError::InvalidTask
    );
    assert_eq!(
        must_err(Plan::new(0, 2, Visibility::Public)),
        IntentError::InvalidType
    );
    assert_eq!(
        must_err(Plan::new(1, 0, Visibility::Public)),
        IntentError::InvalidType
    );
}

#[test]
fn plan_drill_reports_acceptance() {
    let mut local = base_provider(1, b"local.draft", 1, 2);
    local.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    local.privacy = Privacy::Local;
    local.quality = 95;
    local.estimated_ticks = 5;
    local.compute_units = 2;
    local.spend = 1;
    local.cancellation = Cancellation::BeforeDispatch;

    let mut remote = base_provider(2, b"remote.draft", 1, 2);
    remote.rights = Rights::READ_PRIVATE.union(Rights::NETWORK_WRITE);
    remote.privacy = Privacy::EncryptedRemote;
    remote.quality = 75;
    remote.estimated_ticks = 2;
    remote.compute_units = 1;
    remote.spend = 2;
    remote.cancellation = Cancellation::Cooperative;

    let mut registry = ProviderRegistry::new();
    register(&mut registry, local);
    register(&mut registry, remote);

    let limits = Limits {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE)
            .union(Rights::EXPORT_PRIVATE),
        max_spend: 5,
        max_privacy: Privacy::EncryptedRemote,
        deadline_ticks: 10,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        limits,
    ));
    let plans = must_ok(resolve_alternative_plans(&registry, &task, &limits));
    let fastest = must_some(plans.fastest());
    let most_private = must_some(plans.most_private());
    let alternate_plans = plans.len() == 2
        && fastest.digest != most_private.digest
        && fastest.summary.total_ticks < most_private.summary.total_ticks
        && fastest.summary.total_compute < most_private.summary.total_compute
        && fastest.summary.max_privacy != most_private.summary.max_privacy;
    assert!(alternate_plans);

    let validated_a = must_ok(validate_plan(
        &must_some(plans.get(0)).plan,
        &registry,
        &task,
        &limits,
    ));
    let validated_b = must_ok(validate_plan(
        &must_some(plans.get(1)).plan,
        &registry,
        &task,
        &limits,
    ));
    assert_eq!(validated_a.digest(), must_some(plans.get(0)).digest);
    assert_eq!(validated_b.digest(), must_some(plans.get(1)).digest);

    let context = approval_context(b"payload", b"branch:draft", 1, 100, 1);
    let approval = must_ok(Approval::grant(&validated_a, &context, 9));
    let approval_mismatch = must_err(approval.verify_dispatch(&validated_b, &context, 10))
        == IntentError::ApprovalPlanMismatch;
    assert!(approval_mismatch);
    let receipt = must_ok(execute_approved_plan(&validated_a, &approval, &context, 10));
    assert_eq!(receipt.plan_digest(), validated_a.digest());

    let no_export_limits = Limits {
        rights: Rights::READ_PRIVATE
            .union(Rights::WRITE_LOCAL)
            .union(Rights::NETWORK_WRITE),
        ..limits
    };
    let no_export_task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        no_export_limits,
    ));
    let private_release_guarded = must_err(validate_plan(
        validated_a.plan(),
        &registry,
        &no_export_task,
        &no_export_limits,
    )) == IntentError::PrivateReleaseNotAuthorized;
    assert!(private_release_guarded);

    let scope = PolicyScope {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        destination: name(b"branch:draft"),
        max_privacy: Privacy::Local,
    };
    let policy_limits = PolicyLimits {
        expires_at_tick: 1000,
        rate_limit: 1,
        rate_window_ticks: 50,
        budget_limit: 2,
    };
    let proposal = must_ok(propose_policy_from_receipt(
        &receipt,
        scope,
        policy_limits,
        20,
    ));
    let mut uninstalled = PolicyStore::new();
    let not_active_before_approval = !uninstalled
        .authorize(
            1,
            PolicyUse {
                rights: Rights::READ_PRIVATE,
                destination: name(b"branch:draft"),
                privacy: Privacy::Local,
                spend: 1,
            },
            21,
        )
        .is_ok();
    assert!(not_active_before_approval);
    let policy_approval = must_ok(PolicyApproval::grant(&proposal, 5, 100, 20));
    let broad = must_ok(propose_policy_from_receipt(
        &receipt,
        PolicyScope {
            rights: Rights::ALL,
            ..scope
        },
        PolicyLimits {
            budget_limit: 100,
            ..policy_limits
        },
        21,
    ));
    let old_approval_rejected = must_err(uninstalled.install(&broad, &policy_approval, 22))
        == IntentError::PolicyApprovalMismatch;
    assert!(old_approval_rejected);
    let mut store = PolicyStore::new();
    let policy_id = must_ok(store.install(&proposal, &policy_approval, 30));
    assert_eq!(policy_id, 1);
    let allowed = PolicyUse {
        rights: Rights::READ_PRIVATE,
        destination: name(b"branch:draft"),
        privacy: Privacy::Local,
        spend: 1,
    };
    let first_use = must_ok(store.authorize(1, allowed, 31));
    assert_eq!(first_use.rate_used, 1);
    assert_eq!(first_use.budget_used, 1);
    let rate_bounded = must_err(store.authorize(1, allowed, 32)) == IntentError::PolicyRateLimited;
    assert!(rate_bounded);
    let policy = must_some(store.policy(1));
    let success_no_authority_expansion = policy.version() == 1
        && policy.scope() == scope
        && policy.limits() == policy_limits
        && policy.budget_used() == 1
        && policy.rate_used() == 1;
    assert!(success_no_authority_expansion);

    let layout1 = [
        ViewField {
            key: name(b"title"),
            value: text(b"Draft v1"),
        },
        ViewField {
            key: name(b"body"),
            value: text(b"Generated body v1"),
        },
    ];
    let actions = [ActionRef {
        slot: name(b"primary"),
        action: name(b"draft"),
    }];
    let mut views = ToolLibrary::new();
    assert_eq!(must_ok(views.pin(1, &layout1, &actions)), 1);
    let mut edits = EditStore::new();
    must_ok(edits.set_override(7, 1, name(b"body"), text(b"User body")));
    let layout2 = [
        ViewField {
            key: name(b"title"),
            value: text(b"Draft v2"),
        },
        ViewField {
            key: name(b"body"),
            value: text(b"Generated body v2"),
        },
    ];
    assert_eq!(must_ok(views.publish_version(1, &layout2, &actions)), 2);
    let resolved_user = must_ok(views.resolve(1, 2, &edits, 7));
    let resolved_other = must_ok(views.resolve(1, 2, &edits, 8));
    let manual_edits_preserved = resolved_user.field_value(name(b"body"))
        == Some(text(b"User body"))
        && resolved_user.field_value(name(b"title")) == Some(text(b"Draft v2"))
        && resolved_other.field_value(name(b"body")) == Some(text(b"Generated body v2"));
    assert!(manual_edits_preserved);
    let versioned_views =
        must_ok(views.latest_version(1)) == 2 && must_ok(views.version(1, 1)).version == 1;
    assert!(versioned_views);
    let actions_separate_from_grants = resolved_user.action_for(name(b"primary"))
        == Some(name(b"draft"))
        && !validated_a.required_rights().contains(Rights::PUBLISH)
        && resolved_user.field_value(name(b"body")) == Some(text(b"User body"));

    let flags = format!(
        "PLAN_DRILL status=pass alternate_plans={} approval_mismatch_invalidated={} private_release_guarded={} standing_policy_bounded={} success_no_authority_expansion={} versioned_views={} manual_edits_preserved={} actions_separate_from_grants={}",
        response_flag(alternate_plans),
        response_flag(approval_mismatch),
        response_flag(private_release_guarded),
        response_flag(rate_bounded && not_active_before_approval && old_approval_rejected),
        response_flag(success_no_authority_expansion),
        response_flag(versioned_views),
        response_flag(manual_edits_preserved),
        response_flag(actions_separate_from_grants),
    );
    println!("{flags}");
}

#[test]
fn task_request_limits_cap_validation_and_resolution() {
    let mut provider = base_provider(1, b"local.draft", 1, 2);
    provider.rights = Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL);
    provider.privacy = Privacy::Local;
    provider.estimated_ticks = 4;
    provider.compute_units = 2;
    provider.spend = 2;
    provider.cancellation = Cancellation::Cooperative;
    let mut registry = ProviderRegistry::new();
    register(&mut registry, provider);

    let requested = Limits {
        rights: Rights::READ_PRIVATE.union(Rights::WRITE_LOCAL),
        max_spend: 1,
        max_privacy: Privacy::Local,
        deadline_ticks: 20,
    };
    let wider = Limits {
        rights: requested
            .rights
            .union(Rights::NETWORK_WRITE)
            .union(Rights::EXPORT_PRIVATE),
        max_spend: 20,
        max_privacy: Privacy::ThirdParty,
        deadline_ticks: 40,
    };
    let task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        requested,
    ));
    let mut plan = must_ok(Plan::new(1, 2, Visibility::Private));
    let _ = must_ok(plan.push_action(1, 4, 2, Cancellation::Cooperative));
    plan.set_start_goal(0, 0);
    plan.set_bounds(4, 2);

    assert_eq!(
        must_err(validate_plan(&plan, &registry, &task, &wider)),
        IntentError::SpendNotGranted
    );
    assert_eq!(
        must_err(resolve_alternative_plans(&registry, &task, &wider)),
        IntentError::NoCompatiblePlan
    );

    let granted_task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        wider,
    ));
    let _ = must_ok(validate_plan(&plan, &registry, &granted_task, &wider));
    assert_eq!(
        must_ok(resolve_alternative_plans(&registry, &granted_task, &wider)).len(),
        1
    );

    let restricted_limits = Limits {
        rights: Rights::READ_PRIVATE,
        ..wider
    };
    let restricted_task = must_ok(TaskSpec::new(
        7,
        name(b"draft"),
        1,
        2,
        Visibility::Private,
        restricted_limits,
    ));
    assert_eq!(
        must_err(validate_plan(&plan, &registry, &restricted_task, &wider)),
        IntentError::InsufficientRights
    );
    assert_eq!(
        must_err(resolve_alternative_plans(
            &registry,
            &restricted_task,
            &wider
        )),
        IntentError::NoCompatiblePlan
    );
}

#[test]
fn total_loop_bounds_and_policy_budget_overflow_fail_closed() {
    let mut registry = ProviderRegistry::new();
    let mut provider_id = 1u16;
    while provider_id <= 4 {
        let mut provider = base_provider(provider_id, b"chain.node", 1, 1);
        provider.rights = Rights::READ_PUBLIC;
        provider.privacy = Privacy::Local;
        provider.estimated_ticks = 1;
        provider.compute_units = 1;
        provider.spend = 0;
        provider.cancellation = Cancellation::BeforeDispatch;
        register(&mut registry, provider);
        provider_id += 1;
    }
    let limits = Limits {
        rights: Rights::READ_PUBLIC,
        max_spend: 0,
        max_privacy: Privacy::Local,
        deadline_ticks: 100,
    };
    let task = must_ok(TaskSpec::new(
        4,
        name(b"chain"),
        1,
        1,
        Visibility::Public,
        limits,
    ));
    let mut plan = must_ok(Plan::new(1, 1, Visibility::Public));
    let mut action = 0usize;
    while action < 4 {
        let _ = must_ok(plan.push_action(
            (action + 1) as ProviderId,
            1,
            0,
            Cancellation::BeforeDispatch,
        ));
        action += 1;
    }
    plan.set_start_goal(0, 3);
    plan.set_bounds(4 * (1 + u32::from(MAX_TOTAL_LOOP_ITERATIONS)), 0);
    must_ok(plan.add_edge(0, 1, EdgeKind::Sequence));
    must_ok(plan.add_edge(1, 2, EdgeKind::Sequence));
    must_ok(plan.add_edge(2, 3, EdgeKind::Sequence));
    must_ok(plan.add_edge(
        1,
        0,
        EdgeKind::Loop(LoopBound {
            max_iterations: MAX_LOOP_ITERATIONS,
            stop: Some(StopCondition::GoalSatisfied),
        }),
    ));
    must_ok(plan.add_edge(
        2,
        1,
        EdgeKind::Loop(LoopBound {
            max_iterations: MAX_LOOP_ITERATIONS,
            stop: Some(StopCondition::BudgetExhausted),
        }),
    ));
    let validated = must_ok(validate_plan(&plan, &registry, &task, &limits));
    assert_eq!(
        validated.summary().loop_factor,
        1 + u32::from(MAX_TOTAL_LOOP_ITERATIONS)
    );
    must_ok(plan.add_edge(
        3,
        2,
        EdgeKind::Loop(LoopBound {
            max_iterations: 1,
            stop: Some(StopCondition::IterationCap),
        }),
    ));
    assert_eq!(
        must_err(validate_plan(&plan, &registry, &task, &limits)),
        IntentError::LoopBoundInvalid
    );

    let fixture = simple_fixture();
    let context = approval_context(b"overflow", b"workspace.notes", 1, 100, 1);
    let approval = must_ok(Approval::grant(&fixture.validated, &context, 42));
    let receipt = must_ok(execute_approved_plan(
        &fixture.validated,
        &approval,
        &context,
        10,
    ));
    let scope = PolicyScope {
        rights: Rights::READ_PRIVATE,
        destination: name(b"workspace.notes"),
        max_privacy: Privacy::Local,
    };
    let policy_limits = PolicyLimits {
        expires_at_tick: 1000,
        rate_limit: 5,
        rate_window_ticks: 50,
        budget_limit: u32::MAX,
    };
    let proposal = must_ok(propose_policy_from_receipt(
        &receipt,
        scope,
        policy_limits,
        20,
    ));
    let policy_approval = must_ok(PolicyApproval::grant(&proposal, 5, 100, 20));
    let mut store = PolicyStore::new();
    let _ = must_ok(store.install(&proposal, &policy_approval, 30));
    let allowed = PolicyUse {
        rights: Rights::READ_PRIVATE,
        destination: name(b"workspace.notes"),
        privacy: Privacy::Local,
        spend: u32::MAX,
    };
    let first = must_ok(store.authorize(1, allowed, 31));
    assert_eq!(first.budget_used, u32::MAX);
    assert_eq!(
        must_err(store.authorize(
            1,
            PolicyUse {
                spend: 1,
                ..allowed
            },
            32
        )),
        IntentError::PolicyBudgetExceeded
    );
    let stored = must_some(store.policy(1));
    assert_eq!(stored.budget_used(), u32::MAX);
    assert_eq!(stored.rate_used(), 1);
    assert_eq!(stored.last_used_tick(), 31);
}

#[test]
fn view_resolution_and_edit_store_edges_fail_closed() {
    let layout = [ViewField {
        key: name(b"title"),
        value: text(b"Draft v1"),
    }];
    let actions = [ActionRef {
        slot: name(b"primary"),
        action: name(b"save_draft"),
    }];
    let mut library = ToolLibrary::new();
    assert_eq!(must_ok(library.pin(1, &layout, &actions)), 1);
    let mut edits = EditStore::new();
    assert_eq!(
        must_err(library.resolve(1, 1, &edits, 0)),
        IntentError::InvalidEdit
    );
    assert_eq!(
        must_err(library.resolve(1, 0, &edits, 7)),
        IntentError::ViewVersionNotFound
    );

    let duplicate_layout = [layout[0], layout[0]];
    assert_eq!(
        must_err(library.publish_version(1, &duplicate_layout, &actions)),
        IntentError::DuplicateViewField
    );
    let duplicate_actions = [actions[0], actions[0]];
    assert_eq!(
        must_err(library.publish_version(1, &layout, &duplicate_actions)),
        IntentError::DuplicateActionSlot
    );
    assert_eq!(must_ok(library.latest_version(1)), 1);
    let stored_v1 = must_ok(library.version(1, 1));
    assert_eq!(stored_v1.version, 1);
    assert_eq!(stored_v1.layout[0], Some(layout[0]));
    assert_eq!(stored_v1.actions[0], Some(actions[0]));

    let mut user = 1u32;
    while user as usize <= MAX_EDIT_ENTRIES {
        must_ok(edits.set_override(user, 1, name(b"body"), text(b"x")));
        user += 1;
    }
    assert_eq!(
        must_err(edits.set_override(9, 1, name(b"body"), text(b"y"))),
        IntentError::EditLimitReached
    );
    must_ok(edits.clear_override(1, 1, name(b"body")));
    must_ok(edits.set_override(9, 1, name(b"body"), text(b"y")));

    let mut field_index = 1usize;
    while field_index < MAX_VIEW_FIELDS {
        must_ok(edits.set_override(2, 1, name(format!("k{field_index}").as_bytes()), text(b"v")));
        field_index += 1;
    }
    must_ok(edits.set_override(2, 1, name(b"body"), text(b"updated")));
    assert_eq!(
        must_err(edits.set_override(2, 1, name(b"extra"), text(b"v"))),
        IntentError::EditLimitReached
    );
    must_ok(edits.clear_override(2, 1, name(b"k1")));
    must_ok(edits.set_override(2, 1, name(b"extra"), text(b"v")));
    let resolved = must_ok(library.resolve(1, 1, &edits, 2));
    assert_eq!(
        resolved.field_value(name(b"title")),
        Some(text(b"Draft v1"))
    );
}
