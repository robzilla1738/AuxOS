//! Effectful plan graph model, validation, deterministic digesting, and alternate-plan resolution.

use crate::provider::{
    Limits, MAX_PROVIDERS, ProviderId, ProviderRegistry, ProviderSpec, TaskSpec, TypeId,
};
use crate::types::{Cancellation, Digest, DigestWriter, IntentError, Privacy, Rights, Visibility};

/// Maximum actions in one plan.
pub const MAX_PLAN_ACTIONS: usize = 4;
/// Maximum edges in one plan.
pub const MAX_PLAN_EDGES: usize = 8;
/// Maximum iterations allowed on one supervised loop edge.
pub const MAX_LOOP_ITERATIONS: u16 = 8;
/// Maximum sum of supervised loop bounds across a plan.
pub const MAX_TOTAL_LOOP_ITERATIONS: u16 = 16;
/// Number of alternate plans returned by the resolver.
pub const MAX_PLANS: usize = 4;

const MAX_FOUND_PLANS: usize = 16;
const MAX_SEARCH_STEPS: usize = 192;

/// Action label identifier within a plan (`0` is invalid).
pub type ActionId = u16;

/// Supervised loop stop condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopCondition {
    /// Stop once the goal output has been produced.
    GoalSatisfied,
    /// Stop when the remaining budget reaches zero.
    BudgetExhausted,
    /// Stop at the declared maximum iteration count.
    IterationCap,
}

impl StopCondition {
    const fn code(self) -> u8 {
        match self {
            Self::GoalSatisfied => 0,
            Self::BudgetExhausted => 1,
            Self::IterationCap => 2,
        }
    }
}

/// Finite supervision bound attached to a loop edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopBound {
    /// Maximum traversals of this loop edge (`1..=MAX_LOOP_ITERATIONS`).
    pub max_iterations: u16,
    /// Explicit stop condition; absent bounds are rejected.
    pub stop: Option<StopCondition>,
}

/// Directed edge kind between actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    /// Ordinary forward edge; cycles of only these edges are rejected.
    Sequence,
    /// Supervised bounded loop edge.
    Loop(LoopBound),
}

/// Typed directed edge from action index `from` to action index `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edge {
    /// Source action index.
    pub from: u8,
    /// Destination action index.
    pub to: u8,
    /// Sequence or supervised-loop semantics.
    pub kind: EdgeKind,
}

/// One effectful action declaration in a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSpec {
    /// Unique action id within the plan.
    pub id: ActionId,
    /// Resolved provider id.
    pub provider: ProviderId,
    /// Action time ceiling in ticks.
    pub deadline_ticks: u32,
    /// Action spend ceiling in credits.
    pub max_spend: u32,
    /// Declared cancellation rule; must match the provider's capability.
    pub cancellation: Cancellation,
}

/// Canonical effectful plan graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Expected typed input.
    pub input_type: TypeId,
    /// Expected typed output.
    pub output_type: TypeId,
    /// Input data visibility/taint.
    pub visibility: Visibility,
    /// Start action index.
    pub start: u8,
    /// Goal action index.
    pub goal: u8,
    /// Whole-plan time ceiling in ticks.
    pub deadline_ticks: u32,
    /// Whole-plan spend ceiling in credits.
    pub max_spend: u32,
    /// Contiguous action slots.
    pub actions: [Option<ActionSpec>; MAX_PLAN_ACTIONS],
    /// Contiguous edge slots.
    pub edges: [Option<Edge>; MAX_PLAN_EDGES],
}

impl Plan {
    /// Create an empty plan header with zero bounds.
    pub fn new(
        input_type: TypeId,
        output_type: TypeId,
        visibility: Visibility,
    ) -> Result<Self, IntentError> {
        if input_type == 0 || output_type == 0 {
            return Err(IntentError::InvalidType);
        }
        Ok(Self {
            input_type,
            output_type,
            visibility,
            start: 0,
            goal: 0,
            deadline_ticks: 0,
            max_spend: 0,
            actions: [None; MAX_PLAN_ACTIONS],
            edges: [None; MAX_PLAN_EDGES],
        })
    }

    /// Set whole-plan ceilings.
    pub fn set_bounds(&mut self, deadline_ticks: u32, max_spend: u32) {
        self.deadline_ticks = deadline_ticks;
        self.max_spend = max_spend;
    }

    /// Set the start and goal action indices.
    pub fn set_start_goal(&mut self, start: u8, goal: u8) {
        self.start = start;
        self.goal = goal;
    }

    /// Append one action and return its action index (also assigned as its action id).
    pub fn push_action(
        &mut self,
        provider: ProviderId,
        deadline_ticks: u32,
        max_spend: u32,
        cancellation: Cancellation,
    ) -> Result<u8, IntentError> {
        let mut slot = 0usize;
        while slot < MAX_PLAN_ACTIONS {
            if self.actions[slot].is_none() {
                self.actions[slot] = Some(ActionSpec {
                    id: (slot + 1) as ActionId,
                    provider,
                    deadline_ticks,
                    max_spend,
                    cancellation,
                });
                return Ok(slot as u8);
            }
            slot += 1;
        }
        Err(IntentError::PlanCapacityExceeded)
    }

    /// Append one directed edge.
    pub fn add_edge(&mut self, from: u8, to: u8, kind: EdgeKind) -> Result<(), IntentError> {
        let mut slot = 0usize;
        while slot < MAX_PLAN_EDGES {
            if self.edges[slot].is_none() {
                self.edges[slot] = Some(Edge { from, to, kind });
                return Ok(());
            }
            slot += 1;
        }
        Err(IntentError::PlanCapacityExceeded)
    }
}

/// Deterministic cost/quality/privacy summary of a validated plan (loop-adjusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanSummary {
    /// Estimated provider ticks multiplied by the loop factor.
    pub total_ticks: u32,
    /// Estimated compute units multiplied by the loop factor.
    pub total_compute: u32,
    /// Estimated spend credits multiplied by the loop factor.
    pub total_spend: u32,
    /// Worst provider privacy class in the plan.
    pub max_privacy: Privacy,
    /// Lowest provider quality score in the plan.
    pub min_quality: u8,
    /// Number of actions.
    pub actions: u8,
    /// Conservative execution multiplier `1 + sum(loop bounds)`.
    pub loop_factor: u32,
}

/// Plan that passed graph, typing, cost, privacy, and authority validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPlan {
    plan: Plan,
    digest: Digest,
    required_rights: Rights,
    summary: PlanSummary,
    private_release_required: bool,
}

impl ValidatedPlan {
    /// Validated plan graph.
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Canonical digest bound into approvals.
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    /// Effective rights required by all actions plus private-release taint rules.
    pub const fn required_rights(&self) -> Rights {
        self.required_rights
    }

    /// Deterministic plan summary.
    pub const fn summary(&self) -> PlanSummary {
        self.summary
    }

    /// Whether private input reaches an external sink/provider and requires `EXPORT_PRIVATE`.
    pub const fn private_release_required(&self) -> bool {
        self.private_release_required
    }
}

fn action_count(plan: &Plan) -> Result<usize, IntentError> {
    let mut count = 0usize;
    let mut seen_empty = false;
    for slot in &plan.actions {
        match slot {
            Some(_) => {
                if seen_empty {
                    return Err(IntentError::NonContiguousPlan);
                }
                count += 1;
            }
            None => seen_empty = true,
        }
    }
    Ok(count)
}

fn edge_count(plan: &Plan) -> Result<usize, IntentError> {
    let mut count = 0usize;
    let mut seen_empty = false;
    for slot in &plan.edges {
        match slot {
            Some(_) => {
                if seen_empty {
                    return Err(IntentError::NonContiguousPlan);
                }
                count += 1;
            }
            None => seen_empty = true,
        }
    }
    Ok(count)
}

fn provider_exposes_private(spec: &ProviderSpec) -> bool {
    spec.privacy.rank() > Privacy::Local.rank() || spec.rights.intersects(Rights::EXTERNAL_SINK)
}

/// Validate an effectful plan against installed providers, task contract, and effective authority.
pub fn validate_plan(
    plan: &Plan,
    registry: &ProviderRegistry,
    task: &TaskSpec,
    limits: &Limits,
) -> Result<ValidatedPlan, IntentError> {
    task.validate()?;
    let limits = limits.intersect(task.limits);
    if plan.input_type != task.input_type {
        return Err(IntentError::InputTypeMismatch);
    }
    if plan.output_type != task.output_type {
        return Err(IntentError::OutputTypeMismatch);
    }
    if plan.visibility != task.input_visibility {
        return Err(IntentError::VisibilityMismatch);
    }

    let action_len = action_count(plan)?;
    if action_len == 0 {
        return Err(IntentError::EmptyPlan);
    }
    let edge_len = edge_count(plan)?;
    let start = plan.start as usize;
    let goal = plan.goal as usize;
    if start >= action_len || goal >= action_len {
        return Err(IntentError::InvalidEndpoints);
    }

    let mut providers = [None; MAX_PLAN_ACTIONS];
    let mut required_rights = Rights::NONE;
    let mut max_privacy = Privacy::Local;
    let mut min_quality = 100u8;
    let mut sum_action_deadlines = 0u32;
    let mut sum_action_spend = 0u32;
    let mut sum_provider_ticks = 0u32;
    let mut sum_provider_compute = 0u32;
    let mut sum_provider_spend = 0u32;
    let mut private_release_required = false;

    let mut index = 0usize;
    while index < action_len {
        let Some(spec) = plan.actions[index] else {
            return Err(IntentError::NonContiguousPlan);
        };
        if spec.id == 0 {
            return Err(IntentError::DuplicateActionId);
        }
        let mut previous = 0usize;
        while previous < index {
            if let Some(older) = plan.actions[previous]
                && older.id == spec.id
            {
                return Err(IntentError::DuplicateActionId);
            }
            previous += 1;
        }
        let Some(provider) = registry.provider(spec.provider).copied() else {
            return Err(IntentError::ProviderNotFound);
        };
        if spec.cancellation != provider.cancellation {
            return Err(IntentError::CancellationMismatch);
        }
        if spec.deadline_ticks == 0 {
            return Err(IntentError::InvalidActionDeadline);
        }
        if spec.deadline_ticks < provider.estimated_ticks {
            return Err(IntentError::ActionDeadlineTooSmall);
        }
        if spec.max_spend < provider.spend {
            return Err(IntentError::ActionSpendTooSmall);
        }
        providers[index] = Some(provider);
        required_rights = required_rights.union(provider.rights);
        if provider.privacy.rank() > max_privacy.rank() {
            max_privacy = provider.privacy;
        }
        if provider.quality < min_quality {
            min_quality = provider.quality;
        }
        sum_action_deadlines = sum_action_deadlines
            .checked_add(spec.deadline_ticks)
            .ok_or(IntentError::CostOverflow)?;
        sum_action_spend = sum_action_spend
            .checked_add(spec.max_spend)
            .ok_or(IntentError::CostOverflow)?;
        sum_provider_ticks = sum_provider_ticks
            .checked_add(provider.estimated_ticks)
            .ok_or(IntentError::CostOverflow)?;
        sum_provider_compute = sum_provider_compute
            .checked_add(provider.compute_units)
            .ok_or(IntentError::CostOverflow)?;
        sum_provider_spend = sum_provider_spend
            .checked_add(provider.spend)
            .ok_or(IntentError::CostOverflow)?;
        if task.input_visibility == Visibility::Private && provider_exposes_private(&provider) {
            private_release_required = true;
        }
        index += 1;
    }

    let Some(start_provider) = providers[start] else {
        return Err(IntentError::ProviderNotFound);
    };
    let Some(goal_provider) = providers[goal] else {
        return Err(IntentError::ProviderNotFound);
    };
    if start_provider.input_type != plan.input_type {
        return Err(IntentError::InputTypeMismatch);
    }
    if goal_provider.output_type != plan.output_type {
        return Err(IntentError::OutputTypeMismatch);
    }

    let mut sequence_adj = [0u8; MAX_PLAN_ACTIONS];
    let mut full_adj = [0u8; MAX_PLAN_ACTIONS];
    let mut loop_sum = 0u32;
    let mut edge_index = 0usize;
    while edge_index < edge_len {
        let Some(edge) = plan.edges[edge_index] else {
            return Err(IntentError::NonContiguousPlan);
        };
        let from = edge.from as usize;
        let to = edge.to as usize;
        if from >= action_len || to >= action_len {
            return Err(IntentError::EdgeOutOfRange);
        }
        let mut previous = 0usize;
        while previous < edge_index {
            if let Some(older) = plan.edges[previous]
                && older.from == edge.from
                && older.to == edge.to
            {
                return Err(IntentError::DuplicateEdge);
            }
            previous += 1;
        }
        let Some(from_provider) = providers[from] else {
            return Err(IntentError::ProviderNotFound);
        };
        let Some(to_provider) = providers[to] else {
            return Err(IntentError::ProviderNotFound);
        };
        if from_provider.output_type != to_provider.input_type {
            return Err(IntentError::TypeMismatch);
        }
        let to_bit = 1u8 << to;
        if full_adj[from] & to_bit != 0 {
            return Err(IntentError::DuplicateEdge);
        }
        full_adj[from] |= to_bit;
        match edge.kind {
            EdgeKind::Sequence => {
                sequence_adj[from] |= to_bit;
            }
            EdgeKind::Loop(bound) => {
                if bound.max_iterations == 0 || bound.max_iterations > MAX_LOOP_ITERATIONS {
                    return Err(IntentError::LoopBoundInvalid);
                }
                if bound.stop.is_none() {
                    return Err(IntentError::LoopStopMissing);
                }
                loop_sum = loop_sum
                    .checked_add(bound.max_iterations as u32)
                    .ok_or(IntentError::CostOverflow)?;
                if loop_sum > MAX_TOTAL_LOOP_ITERATIONS as u32 {
                    return Err(IntentError::LoopBoundInvalid);
                }
            }
        }
        edge_index += 1;
    }

    // Sequence-only edges must be acyclic; any cycle needs a bounded supervised loop edge.
    let mut closure = sequence_adj;
    let mut pivot = 0usize;
    while pivot < action_len {
        let pivot_bit = 1u8 << pivot;
        let mut row = 0usize;
        while row < action_len {
            if closure[row] & pivot_bit != 0 {
                closure[row] |= closure[pivot];
            }
            row += 1;
        }
        pivot += 1;
    }
    let mut node = 0usize;
    while node < action_len {
        if closure[node] & (1u8 << node) != 0 {
            return Err(IntentError::UnboundedCycle);
        }
        node += 1;
    }

    let all_mask = ((1u16 << action_len) - 1) as u8;
    let mut reachable = 1u8 << start;
    loop {
        let mut changed = false;
        let mut scan = 0usize;
        while scan < action_len {
            if reachable & (1u8 << scan) != 0 {
                let next = reachable | full_adj[scan];
                if next != reachable {
                    reachable = next;
                    changed = true;
                }
            }
            scan += 1;
        }
        if !changed {
            break;
        }
    }
    if reachable & all_mask != all_mask {
        return Err(IntentError::DisconnectedPlan);
    }
    let mut reaches_goal = 1u8 << goal;
    loop {
        let mut changed = false;
        let mut scan = 0usize;
        while scan < action_len {
            if full_adj[scan] & reaches_goal != 0 && reaches_goal & (1u8 << scan) == 0 {
                reaches_goal |= 1u8 << scan;
                changed = true;
            }
            scan += 1;
        }
        if !changed {
            break;
        }
    }
    if reaches_goal & all_mask != all_mask {
        return Err(IntentError::DisconnectedPlan);
    }

    let loop_factor = 1u32
        .checked_add(loop_sum)
        .ok_or(IntentError::CostOverflow)?;
    let total_action_deadlines = sum_action_deadlines
        .checked_mul(loop_factor)
        .ok_or(IntentError::CostOverflow)?;
    let total_action_spend = sum_action_spend
        .checked_mul(loop_factor)
        .ok_or(IntentError::CostOverflow)?;
    let total_ticks = sum_provider_ticks
        .checked_mul(loop_factor)
        .ok_or(IntentError::CostOverflow)?;
    let total_compute = sum_provider_compute
        .checked_mul(loop_factor)
        .ok_or(IntentError::CostOverflow)?;
    let total_spend = sum_provider_spend
        .checked_mul(loop_factor)
        .ok_or(IntentError::CostOverflow)?;

    if plan.deadline_ticks < total_action_deadlines {
        return Err(IntentError::PlanDeadlineExceeded);
    }
    if plan.max_spend < total_action_spend {
        return Err(IntentError::PlanSpendExceeded);
    }
    if plan.deadline_ticks > limits.deadline_ticks {
        return Err(IntentError::DeadlineNotGranted);
    }
    if plan.max_spend > limits.max_spend {
        return Err(IntentError::SpendNotGranted);
    }
    if max_privacy.rank() > limits.max_privacy.rank() {
        return Err(IntentError::PrivacyExceeded);
    }
    if private_release_required {
        if !limits.rights.contains(Rights::EXPORT_PRIVATE) {
            return Err(IntentError::PrivateReleaseNotAuthorized);
        }
        required_rights = required_rights.union(Rights::EXPORT_PRIVATE);
    }
    if !limits.rights.contains(required_rights) {
        return Err(IntentError::InsufficientRights);
    }

    let summary = PlanSummary {
        total_ticks,
        total_compute,
        total_spend,
        max_privacy,
        min_quality,
        actions: action_len as u8,
        loop_factor,
    };
    let digest = compute_plan_digest(plan, &providers, action_len, edge_len)?;
    Ok(ValidatedPlan {
        plan: *plan,
        digest,
        required_rights,
        summary,
        private_release_required,
    })
}

fn compute_plan_digest(
    plan: &Plan,
    providers: &[Option<ProviderSpec>; MAX_PLAN_ACTIONS],
    action_len: usize,
    edge_len: usize,
) -> Result<Digest, IntentError> {
    let mut writer = DigestWriter::new(b"auxos.intent.plan.v1\0");
    writer.u16(plan.input_type);
    writer.u16(plan.output_type);
    writer.u8(plan.visibility.code());
    writer.u8(plan.start);
    writer.u8(plan.goal);
    writer.u32(plan.deadline_ticks);
    writer.u32(plan.max_spend);
    writer.u8(action_len as u8);
    let mut index = 0usize;
    while index < action_len {
        let Some(action) = plan.actions[index] else {
            return Err(IntentError::NonContiguousPlan);
        };
        let Some(provider) = providers[index] else {
            return Err(IntentError::ProviderNotFound);
        };
        writer.u16(action.id);
        writer.u16(action.provider);
        writer.u32(action.deadline_ticks);
        writer.u32(action.max_spend);
        writer.u8(action.cancellation.code());
        writer.u16(provider.id);
        writer.bytes(provider.name.as_bytes());
        writer.u16(provider.input_type);
        writer.u16(provider.output_type);
        writer.u16(provider.rights.bits());
        writer.u8(provider.privacy.code());
        writer.u8(provider.quality);
        writer.u32(provider.estimated_ticks);
        writer.u32(provider.compute_units);
        writer.u32(provider.spend);
        writer.u32(provider.revision);
        writer.u8(provider.cancellation.code());
        index += 1;
    }
    writer.u8(edge_len as u8);
    let mut edge_index = 0usize;
    while edge_index < edge_len {
        let Some(edge) = plan.edges[edge_index] else {
            return Err(IntentError::NonContiguousPlan);
        };
        writer.u8(edge.from);
        writer.u8(edge.to);
        match edge.kind {
            EdgeKind::Sequence => writer.u8(0),
            EdgeKind::Loop(bound) => {
                writer.u8(1);
                writer.u16(bound.max_iterations);
                match bound.stop {
                    Some(stop) => {
                        writer.u8(1);
                        writer.u8(stop.code());
                    }
                    None => writer.u8(0),
                }
            }
        }
        edge_index += 1;
    }
    Ok(writer.finish())
}

/// Resolved alternate plan with canonical digest, authority, and cost summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanCandidate {
    /// Valid plan graph.
    pub plan: Plan,
    /// Canonical digest bound into approvals.
    pub digest: Digest,
    /// Cost/quality/privacy summary.
    pub summary: PlanSummary,
    /// Effective rights required by the plan.
    pub required_rights: Rights,
}

/// Deterministically ordered alternate plans for one task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanSet {
    plans: [Option<PlanCandidate>; MAX_PLANS],
    count: u8,
}

impl PlanSet {
    /// Number of alternate plans returned.
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether no alternate plans were found.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Alternate plan at `index`.
    pub fn get(&self, index: usize) -> Option<&PlanCandidate> {
        if index >= self.count as usize {
            return None;
        }
        self.plans[index].as_ref()
    }

    /// Fastest alternate (lowest ticks, then deterministic tie-breaks).
    pub fn fastest(&self) -> Option<&PlanCandidate> {
        self.get(0)
    }

    /// Most private alternate (lowest privacy exposure, then lower ticks/compute).
    pub fn most_private(&self) -> Option<&PlanCandidate> {
        let mut best: Option<&PlanCandidate> = None;
        let mut index = 0usize;
        while index < self.count as usize {
            if let Some(candidate) = self.plans[index].as_ref() {
                best = match best {
                    None => Some(candidate),
                    Some(current) => {
                        let key = (
                            candidate.summary.max_privacy.rank(),
                            candidate.summary.total_ticks,
                            candidate.summary.total_compute,
                        );
                        let best_key = (
                            current.summary.max_privacy.rank(),
                            current.summary.total_ticks,
                            current.summary.total_compute,
                        );
                        if key < best_key {
                            Some(candidate)
                        } else {
                            Some(current)
                        }
                    }
                };
            }
            index += 1;
        }
        best
    }

    /// Lowest-compute alternate (then lower ticks).
    pub fn lowest_compute(&self) -> Option<&PlanCandidate> {
        let mut best: Option<&PlanCandidate> = None;
        let mut index = 0usize;
        while index < self.count as usize {
            if let Some(candidate) = self.plans[index].as_ref() {
                best = match best {
                    None => Some(candidate),
                    Some(current) => {
                        let key = (
                            candidate.summary.total_compute,
                            candidate.summary.total_ticks,
                        );
                        let best_key = (current.summary.total_compute, current.summary.total_ticks);
                        if key < best_key {
                            Some(candidate)
                        } else {
                            Some(current)
                        }
                    }
                };
            }
            index += 1;
        }
        best
    }
}

struct Search<'a> {
    registry: &'a ProviderRegistry,
    task: &'a TaskSpec,
    limits: &'a Limits,
    found: [Option<PlanCandidate>; MAX_FOUND_PLANS],
    found_count: usize,
    steps: usize,
}

impl Search<'_> {
    fn record(&mut self, candidate: PlanCandidate) {
        if self.found_count < MAX_FOUND_PLANS {
            self.found[self.found_count] = Some(candidate);
            self.found_count += 1;
        }
    }

    fn build_candidate(
        &self,
        path: [ProviderId; MAX_PLAN_ACTIONS],
        path_len: usize,
    ) -> Result<PlanCandidate, IntentError> {
        let mut plan = Plan::new(
            self.task.input_type,
            self.task.output_type,
            self.task.input_visibility,
        )?;
        plan.set_start_goal(0, (path_len - 1) as u8);
        let mut total_ticks = 0u32;
        let mut total_spend = 0u32;
        let mut index = 0usize;
        while index < path_len {
            let provider_id = path[index];
            let Some(spec) = self.registry.provider(provider_id).copied() else {
                return Err(IntentError::ProviderNotFound);
            };
            let _slot = plan.push_action(
                provider_id,
                spec.estimated_ticks,
                spec.spend,
                spec.cancellation,
            )?;
            total_ticks = total_ticks
                .checked_add(spec.estimated_ticks)
                .ok_or(IntentError::CostOverflow)?;
            total_spend = total_spend
                .checked_add(spec.spend)
                .ok_or(IntentError::CostOverflow)?;
            index += 1;
        }
        plan.set_bounds(total_ticks, total_spend);
        let mut edge = 0usize;
        while edge + 1 < path_len {
            plan.add_edge(edge as u8, (edge + 1) as u8, EdgeKind::Sequence)?;
            edge += 1;
        }
        let validated = validate_plan(&plan, self.registry, self.task, self.limits)?;
        Ok(PlanCandidate {
            plan: validated.plan,
            digest: validated.digest,
            summary: validated.summary,
            required_rights: validated.required_rights,
        })
    }

    fn explore(
        &mut self,
        current_type: TypeId,
        path: [ProviderId; MAX_PLAN_ACTIONS],
        path_len: usize,
        used_mask: u16,
        sum_ticks: u32,
        sum_spend: u32,
    ) -> Result<(), IntentError> {
        if path_len > 0 && current_type == self.task.output_type {
            let candidate = self.build_candidate(path, path_len)?;
            self.record(candidate);
            return Ok(());
        }
        if path_len == MAX_PLAN_ACTIONS || self.steps >= MAX_SEARCH_STEPS {
            return Ok(());
        }
        self.steps += 1;
        let mut provider_index = 0usize;
        while provider_index < MAX_PROVIDERS {
            provider_index += 1;
            let provider_id = provider_index as ProviderId;
            let Some(spec) = self.registry.provider(provider_id).copied() else {
                continue;
            };
            if spec.input_type != current_type {
                continue;
            }
            let bit = 1u16 << (provider_id - 1);
            if used_mask & bit != 0 {
                continue;
            }
            if !self.limits.rights.contains(spec.rights) {
                continue;
            }
            if spec.privacy.rank() > self.limits.max_privacy.rank() {
                continue;
            }
            if self.task.input_visibility == Visibility::Private
                && provider_exposes_private(&spec)
                && !self.limits.rights.contains(Rights::EXPORT_PRIVATE)
            {
                continue;
            }
            let Some(next_ticks) = sum_ticks.checked_add(spec.estimated_ticks) else {
                continue;
            };
            if next_ticks > self.limits.deadline_ticks {
                continue;
            }
            let Some(next_spend) = sum_spend.checked_add(spec.spend) else {
                continue;
            };
            if next_spend > self.limits.max_spend {
                continue;
            }
            let mut next_path = path;
            next_path[path_len] = provider_id;
            self.explore(
                spec.output_type,
                next_path,
                path_len + 1,
                used_mask | bit,
                next_ticks,
                next_spend,
            )?;
            if self.found_count >= MAX_FOUND_PLANS || self.steps >= MAX_SEARCH_STEPS {
                return Ok(());
            }
        }
        Ok(())
    }
}

fn candidate_order(a: &PlanCandidate, b: &PlanCandidate) -> core::cmp::Ordering {
    let left = &a.summary;
    let right = &b.summary;
    left.total_ticks
        .cmp(&right.total_ticks)
        .then_with(|| left.max_privacy.rank().cmp(&right.max_privacy.rank()))
        .then_with(|| left.total_compute.cmp(&right.total_compute))
        .then_with(|| left.total_spend.cmp(&right.total_spend))
        .then_with(|| right.min_quality.cmp(&left.min_quality))
        .then_with(|| a.digest.cmp(&b.digest))
}

fn slot_less(left: Option<PlanCandidate>, right: Option<PlanCandidate>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => candidate_order(&left, &right).is_lt(),
        (Some(_), None) => true,
        _ => false,
    }
}

/// Resolve typed providers into deterministic alternate plans that fit the task and effective limits.
pub fn resolve_alternative_plans(
    registry: &ProviderRegistry,
    task: &TaskSpec,
    limits: &Limits,
) -> Result<PlanSet, IntentError> {
    task.validate()?;
    let limits = limits.intersect(task.limits);
    if limits.deadline_ticks == 0 {
        return Err(IntentError::NoCompatiblePlan);
    }
    let mut search = Search {
        registry,
        task,
        limits: &limits,
        found: [None; MAX_FOUND_PLANS],
        found_count: 0,
        steps: 0,
    };
    search.explore(task.input_type, [0; MAX_PLAN_ACTIONS], 0, 0, 0, 0)?;
    let mut count = search.found_count.min(MAX_FOUND_PLANS);
    if count == 0 {
        return Err(IntentError::NoCompatiblePlan);
    }
    let mut sorted = search.found;
    let mut index = 0usize;
    while index < count {
        let mut best = index;
        let mut scan = index + 1;
        while scan < count {
            if slot_less(sorted[scan], sorted[best]) {
                best = scan;
            }
            scan += 1;
        }
        if best != index {
            sorted.swap(index, best);
        }
        index += 1;
    }
    if count > MAX_PLANS {
        count = MAX_PLANS;
    }
    let mut plans = [None; MAX_PLANS];
    let mut out = 0usize;
    while out < count {
        plans[out] = sorted[out];
        out += 1;
    }
    Ok(PlanSet {
        plans,
        count: count as u8,
    })
}
