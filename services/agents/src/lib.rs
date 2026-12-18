//! AuxOS agent-group and lifecycle service (`AGENT`, Release 2).
//!
//! Fixed-capacity, allocation-free orchestration for bounded agent groups:
//! parent/child attenuation over capability grants and service rights, generation- and
//! epoch-tagged delegation leases, bounded typed handoff queues with explicit backpressure,
//! per-agent and service checkpoints, restart that revokes all authority and interrupts every
//! live agent until explicit reauthorization, exactly-once committed outputs, and descendant
//! cascading stop controls reconciled against the task-tree accounting ledger.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub use auxos_accounting_service::{
    Amounts, BudgetError, CpuCharge, FailureReport, Reconciliation, TaskId, TaskView,
};
use auxos_accounting_service::{Ledger, Priority};
pub use auxos_kernel_caps::Rights;

/// Maximum agent groups retained for the lifetime of one service instance.
pub const MAX_GROUPS: usize = 4;
/// Maximum live agents (one accounting task per live agent).
pub const MAX_AGENTS: usize = 12;
/// Maximum capability grants held by an agent or a group ceiling.
pub const MAX_CAPS_PER_AGENT: usize = 4;
/// Maximum number of pending typed handoffs in one inbox.
pub const MAX_INBOX: usize = 4;
/// Maximum simultaneously active delegation tokens.
pub const MAX_TOKENS: usize = 24;
/// Maximum retained service snapshots before they are consumed or invalidated.
pub const MAX_CHECKPOINTS: usize = 4;
/// Maximum committed output records retained by the service.
pub const MAX_OUTPUTS: usize = 16;
/// Maximum parent-to-child delegation depth (top-level agents have depth 0).
pub const MAX_AGENT_DEPTH: u8 = 4;
/// Maximum members in one group.
pub const MAX_GROUP_AGENTS: u8 = 8;

pub type GroupId = u32;
pub type AgentId = u32;
pub type TokenId = u64;
pub type HandoffId = u64;
pub type OutputId = u64;
pub type CheckpointId = u64;
pub type CapId = u16;

/// Structured service failures. Failed transitions leave authority, ledger, and queue
/// state unchanged; rejected handoff sends only increment backpressure telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentError {
    InvalidConfiguration,
    TooManyGroups,
    GroupNotFound,
    GroupClosed,
    GroupFull,
    TooManyAgents,
    TooManyTokens,
    TooManyCapabilities,
    DuplicateCapability,
    RightsEscalation,
    CapabilityEscalation,
    MissingRight,
    MaxDepthExceeded,
    UnknownAgent,
    AgentNotRunning,
    AgentNotInterrupted,
    NotAncestor,
    StaleEpoch,
    StaleGeneration,
    AuthorityRevoked,
    InvalidTarget,
    QueueFull,
    QueueEmpty,
    DuplicateOutput,
    TooManyOutputs,
    CheckpointNotFound,
    TooManyCheckpoints,
    EpochExhausted,
    Accounting(BudgetError),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accounting(error) => write!(f, "accounting:{error}"),
            other => f.write_str(match other {
                Self::InvalidConfiguration => "invalid_configuration",
                Self::TooManyGroups => "too_many_groups",
                Self::GroupNotFound => "group_not_found",
                Self::GroupClosed => "group_closed",
                Self::GroupFull => "group_full",
                Self::TooManyAgents => "too_many_agents",
                Self::TooManyTokens => "too_many_tokens",
                Self::TooManyCapabilities => "too_many_capabilities",
                Self::DuplicateCapability => "duplicate_capability",
                Self::RightsEscalation => "rights_escalation",
                Self::CapabilityEscalation => "capability_escalation",
                Self::MissingRight => "missing_right",
                Self::MaxDepthExceeded => "max_depth_exceeded",
                Self::UnknownAgent => "unknown_agent",
                Self::AgentNotRunning => "agent_not_running",
                Self::AgentNotInterrupted => "agent_not_interrupted",
                Self::NotAncestor => "not_ancestor",
                Self::StaleEpoch => "stale_epoch",
                Self::StaleGeneration => "stale_generation",
                Self::AuthorityRevoked => "authority_revoked",
                Self::InvalidTarget => "invalid_target",
                Self::QueueFull => "queue_full",
                Self::QueueEmpty => "queue_empty",
                Self::DuplicateOutput => "duplicate_output",
                Self::TooManyOutputs => "too_many_outputs",
                Self::CheckpointNotFound => "checkpoint_not_found",
                Self::TooManyCheckpoints => "too_many_checkpoints",
                Self::EpochExhausted => "epoch_exhausted",
                Self::Accounting(_) => "accounting",
            }),
        }
    }
}

impl From<BudgetError> for AgentError {
    fn from(error: BudgetError) -> Self {
        Self::Accounting(error)
    }
}

/// One capability identifier and the exact rights granted on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapGrant {
    pub cap: CapId,
    pub rights: Rights,
}

impl CapGrant {
    pub const fn new(cap: CapId, rights: Rights) -> Self {
        Self { cap, rights }
    }
}

/// Group policy fixed at creation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupConfig {
    pub rights_ceiling: Rights,
    pub max_agents: u8,
    pub queue_capacity: u8,
}

/// Public snapshot of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupView {
    pub id: GroupId,
    pub closed: bool,
    pub max_agents: u8,
    pub queue_capacity: u8,
    pub rights_ceiling: Rights,
    pub cap_count: u8,
    pub member_count: u8,
}

/// Lifecycle state of a live agent record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    Running,
    Interrupted,
}

/// A delegation lease presented to every agent-scoped operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub agent: AgentId,
    pub generation: u32,
    pub token: TokenId,
    pub epoch: u64,
}

/// Public snapshot of a live agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentView {
    pub id: AgentId,
    pub group: GroupId,
    pub parent: Option<AgentId>,
    pub depth: u8,
    pub task: TaskId,
    pub generation: u32,
    pub state: AgentState,
    pub rights: Rights,
    pub caps: [CapGrant; MAX_CAPS_PER_AGENT],
    pub cap_count: u8,
    pub inbox_len: u8,
    pub inbox_capacity: u8,
    pub has_authority: bool,
    pub checkpoint: Option<AgentCheckpoint>,
}

/// Typed handoff tag, derived from the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffKind {
    Work,
    Result,
    Ack,
    Cancel,
}

/// Closed set of typed handoff payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffBody {
    Work { job: u32, units: u16 },
    Result { job: u32, digest: u32, bytes: u16 },
    Ack { job: u32 },
    Cancel { job: u32 },
}

impl HandoffBody {
    pub const fn kind(self) -> HandoffKind {
        match self {
            Self::Work { .. } => HandoffKind::Work,
            Self::Result { .. } => HandoffKind::Result,
            Self::Ack { .. } => HandoffKind::Ack,
            Self::Cancel { .. } => HandoffKind::Cancel,
        }
    }

    pub const fn job(self) -> u32 {
        match self {
            Self::Work { job, .. }
            | Self::Result { job, .. }
            | Self::Ack { job }
            | Self::Cancel { job } => job,
        }
    }
}

/// Accepted typed handoff in a bounded receiver queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handoff {
    pub id: HandoffId,
    pub from: AgentId,
    pub to: AgentId,
    pub from_generation: u32,
    pub body: HandoffBody,
}

/// Durable committed output record (one per logical key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRecord {
    pub id: OutputId,
    pub key: u64,
    pub digest: u32,
    pub agent: AgentId,
    pub agent_generation: u32,
    pub epoch: u64,
}

/// Explicit per-agent checkpoint watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentCheckpoint {
    pub agent: AgentId,
    pub generation: u32,
    pub epoch: u64,
    pub committed_outputs: u32,
    pub last_handoff_id: HandoffId,
    pub inbox_len: u8,
    pub task: TaskView,
}

/// Summary of a captured whole-service checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointSummary {
    pub id: CheckpointId,
    pub epoch: u64,
    pub live_agents: u32,
    pub running_agents: u32,
    pub interrupted_agents: u32,
    pub checkpointed_agents: u32,
    pub committed_outputs: u32,
    pub pending_handoffs: u32,
    pub active_tasks: u32,
    pub total_cpu_charged: u64,
}

/// Report produced by restarting from a captured checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartReport {
    pub checkpoint: CheckpointId,
    pub previous_epoch: u64,
    pub epoch: u64,
    pub interrupted_agents: u32,
    pub revoked_tokens: u32,
    pub preserved_outputs: u32,
    pub pending_handoffs: u32,
    pub checkpointed_agents: u32,
    pub ledger_reconciled: bool,
    pub restart_count: u32,
}

/// Reason supplied to stop controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Requested,
    Cancelled,
    ParentStopped,
    GroupStopped,
}

/// Result of stopping one subtree or one whole group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopReport {
    pub stopped_agents: u32,
    pub revoked_tokens: u32,
    pub dropped_handoffs: u32,
    pub accounting: FailureReport,
}

/// Cumulative service counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceStats {
    pub handoffs_sent: u64,
    pub handoffs_received: u64,
    pub backpressure_events: u64,
    pub dropped_handoffs: u64,
    pub tokens_revoked: u64,
    pub reauthorizations: u64,
    pub agent_checkpoints: u64,
    pub outputs_committed: u64,
    pub cpu_ticks_charged: u64,
    pub restarts: u64,
    pub stops: u32,
}

/// Accounting reconciliation plus cross-checks against recorded charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountingAudit {
    pub reconciliation: Reconciliation,
    pub expected_cpu_ticks: u64,
    pub unexplained_cpu_ticks: u64,
    pub orphan_tasks: u32,
    pub remaining_allocation_bytes: u64,
    pub outstanding_reserved: Amounts,
    pub live_agents: u32,
    pub balanced: bool,
    pub quiescent_clean: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapSet {
    entries: [CapGrant; MAX_CAPS_PER_AGENT],
    len: u8,
}

impl CapSet {
    const fn empty() -> Self {
        Self {
            entries: [CapGrant::new(0, Rights::NONE); MAX_CAPS_PER_AGENT],
            len: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Inbox {
    capacity: u8,
    items: [Option<Handoff>; MAX_INBOX],
    len: u8,
}

impl Inbox {
    const fn empty(capacity: u8) -> Self {
        Self {
            capacity,
            items: [None; MAX_INBOX],
            len: 0,
        }
    }

    fn push(&mut self, handoff: Handoff) -> Result<(), AgentError> {
        if self.len >= self.capacity || usize::from(self.len) >= MAX_INBOX {
            return Err(AgentError::QueueFull);
        }
        let slot = usize::from(self.len);
        if let Some(entry) = self.items.get_mut(slot) {
            *entry = Some(handoff);
            self.len += 1;
            Ok(())
        } else {
            Err(AgentError::QueueFull)
        }
    }

    fn pop(&mut self) -> Result<Handoff, AgentError> {
        if self.len == 0 {
            return Err(AgentError::QueueEmpty);
        }
        let Some(front) = self.items.first().copied().flatten() else {
            return Err(AgentError::QueueEmpty);
        };
        let mut index = 0usize;
        while index + 1 < usize::from(self.len) {
            self.items[index] = self.items[index + 1];
            index += 1;
        }
        if let Some(last) = self.items.get_mut(usize::from(self.len) - 1) {
            *last = None;
        }
        self.len -= 1;
        Ok(front)
    }

    fn purge_from(&mut self, stopped: &[AgentId]) -> u32 {
        let mut kept = [None; MAX_INBOX];
        let mut kept_len = 0usize;
        let mut dropped = 0u32;
        let mut index = 0usize;
        while index < usize::from(self.len) {
            if let Some(handoff) = self.items[index] {
                if contains_id(stopped, handoff.from) {
                    dropped += 1;
                } else {
                    kept[kept_len] = Some(handoff);
                    kept_len += 1;
                }
            }
            index += 1;
        }
        self.items = kept;
        self.len = kept_len as u8;
        dropped
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Group {
    used: bool,
    closed: bool,
    id: GroupId,
    max_agents: u8,
    queue_capacity: u8,
    rights_ceiling: Rights,
    caps: CapSet,
}

impl Group {
    const fn empty() -> Self {
        Self {
            used: false,
            closed: false,
            id: 0,
            max_agents: 0,
            queue_capacity: 0,
            rights_ceiling: Rights::NONE,
            caps: CapSet::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Token {
    used: bool,
    id: TokenId,
    agent: AgentId,
    generation: u32,
    epoch: u64,
}

impl Token {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            agent: 0,
            generation: 0,
            epoch: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Agent {
    used: bool,
    id: AgentId,
    group: GroupId,
    parent: Option<AgentId>,
    depth: u8,
    task: TaskId,
    generation: u32,
    state: AgentState,
    active_token: Option<TokenId>,
    rights: Rights,
    caps: CapSet,
    inbox: Inbox,
    checkpoint: Option<AgentCheckpoint>,
}

impl Agent {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            group: 0,
            parent: None,
            depth: 0,
            task: 0,
            generation: 0,
            state: AgentState::Interrupted,
            active_token: None,
            rights: Rights::NONE,
            caps: CapSet::empty(),
            inbox: Inbox::empty(0),
            checkpoint: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutputEntry {
    used: bool,
    record: OutputRecord,
}

impl OutputEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            record: OutputRecord {
                id: 0,
                key: 0,
                digest: 0,
                agent: 0,
                agent_generation: 0,
                epoch: 0,
            },
        }
    }
}

#[derive(Debug, Clone)]
struct CoreState {
    epoch: u64,
    ledger: Ledger,
    groups: [Group; MAX_GROUPS],
    agents: [Agent; MAX_AGENTS],
    tokens: [Token; MAX_TOKENS],
    outputs: [OutputEntry; MAX_OUTPUTS],
    next_group_id: GroupId,
    next_agent_id: AgentId,
    next_token_id: TokenId,
    next_handoff_id: HandoffId,
    next_output_id: OutputId,
    stats: ServiceStats,
}

#[derive(Debug, Clone)]
struct SavedCheckpoint {
    summary: CheckpointSummary,
    snapshot: CoreState,
}

/// Fixed-capacity agent-group lifecycle service.
#[derive(Debug, Clone)]
pub struct AgentService {
    core: CoreState,
    checkpoints: [Option<SavedCheckpoint>; MAX_CHECKPOINTS],
    next_checkpoint_id: CheckpointId,
}

fn contains_id(ids: &[AgentId], id: AgentId) -> bool {
    let mut index = 0usize;
    while index < ids.len() {
        if ids[index] == id {
            return true;
        }
        index += 1;
    }
    false
}

fn parse_caps(caps: &[CapGrant]) -> Result<CapSet, AgentError> {
    if caps.len() > MAX_CAPS_PER_AGENT {
        return Err(AgentError::TooManyCapabilities);
    }
    let mut set = CapSet::empty();
    let mut index = 0usize;
    while index < caps.len() {
        let grant = caps[index];
        let mut prior = 0usize;
        while prior < index {
            if caps[prior].cap == grant.cap {
                return Err(AgentError::DuplicateCapability);
            }
            prior += 1;
        }
        set.entries[index] = grant;
        index += 1;
    }
    set.len = caps.len() as u8;
    Ok(set)
}

fn caps_subset(requested: &CapSet, container: &CapSet) -> bool {
    let mut index = 0usize;
    while index < usize::from(requested.len) {
        let want = requested.entries[index];
        let mut found = false;
        let mut candidate = 0usize;
        while candidate < usize::from(container.len) {
            let have = container.entries[candidate];
            if have.cap == want.cap {
                found = want.rights.is_subset_of(have.rights);
                break;
            }
            candidate += 1;
        }
        if !found {
            return false;
        }
        index += 1;
    }
    true
}

fn empty_failure_report() -> FailureReport {
    FailureReport {
        failed_tasks: 0,
        released_reservations: Amounts::zero(),
        canceled_donations: 0,
        returned_donation_ticks: 0,
        reclaimed_private_bytes: 0,
        reclaimed_pinned_bytes: 0,
        reclaimed_cache_bytes: 0,
        reclaimed_shared_bytes: 0,
        transferred_shared_bytes: 0,
        preserved_cpu_ticks: 0,
    }
}

fn merge_failure(total: &mut FailureReport, report: &FailureReport) {
    total.failed_tasks = total.failed_tasks.saturating_add(report.failed_tasks);
    total.released_reservations.cpu = total
        .released_reservations
        .cpu
        .saturating_add(report.released_reservations.cpu);
    total.released_reservations.memory = total
        .released_reservations
        .memory
        .saturating_add(report.released_reservations.memory);
    total.released_reservations.pinned = total
        .released_reservations
        .pinned
        .saturating_add(report.released_reservations.pinned);
    total.released_reservations.cache = total
        .released_reservations
        .cache
        .saturating_add(report.released_reservations.cache);
    total.canceled_donations = total
        .canceled_donations
        .saturating_add(report.canceled_donations);
    total.returned_donation_ticks = total
        .returned_donation_ticks
        .saturating_add(report.returned_donation_ticks);
    total.reclaimed_private_bytes = total
        .reclaimed_private_bytes
        .saturating_add(report.reclaimed_private_bytes);
    total.reclaimed_pinned_bytes = total
        .reclaimed_pinned_bytes
        .saturating_add(report.reclaimed_pinned_bytes);
    total.reclaimed_cache_bytes = total
        .reclaimed_cache_bytes
        .saturating_add(report.reclaimed_cache_bytes);
    total.reclaimed_shared_bytes = total
        .reclaimed_shared_bytes
        .saturating_add(report.reclaimed_shared_bytes);
    total.transferred_shared_bytes = total
        .transferred_shared_bytes
        .saturating_add(report.transferred_shared_bytes);
    total.preserved_cpu_ticks = total
        .preserved_cpu_ticks
        .saturating_add(report.preserved_cpu_ticks);
}

impl CoreState {
    fn new(limits: Amounts, recovery: Amounts) -> Result<Self, AgentError> {
        let ledger = Ledger::new(limits, recovery)?;
        Ok(Self {
            epoch: 1,
            ledger,
            groups: [Group::empty(); MAX_GROUPS],
            agents: [Agent::empty(); MAX_AGENTS],
            tokens: [Token::empty(); MAX_TOKENS],
            outputs: [OutputEntry::empty(); MAX_OUTPUTS],
            next_group_id: 1,
            next_agent_id: 1,
            next_token_id: 1,
            next_handoff_id: 1,
            next_output_id: 1,
            stats: ServiceStats::default(),
        })
    }

    fn group_index(&self, id: GroupId) -> Option<usize> {
        self.groups
            .iter()
            .position(|group| group.used && group.id == id)
    }

    fn agent_index(&self, id: AgentId) -> Option<usize> {
        self.agents
            .iter()
            .position(|agent| agent.used && agent.id == id)
    }

    fn free_group_slot(&self) -> Option<usize> {
        self.groups.iter().position(|group| !group.used)
    }

    fn free_agent_slot(&self) -> Option<usize> {
        self.agents.iter().position(|agent| !agent.used)
    }

    fn free_token_slot(&self) -> Option<usize> {
        self.tokens.iter().position(|token| !token.used)
    }

    fn free_output_slot(&self) -> Option<usize> {
        self.outputs.iter().position(|entry| !entry.used)
    }

    fn live_agent_count(&self) -> usize {
        self.agents.iter().filter(|agent| agent.used).count()
    }

    fn member_count(&self, group: GroupId) -> usize {
        self.agents
            .iter()
            .filter(|agent| agent.used && agent.group == group)
            .count()
    }

    fn committed_output_count(&self) -> usize {
        self.outputs.iter().filter(|entry| entry.used).count()
    }

    fn pending_handoffs(&self) -> usize {
        self.agents
            .iter()
            .filter(|agent| agent.used)
            .map(|agent| usize::from(agent.inbox.len))
            .sum()
    }

    fn checkpointed_agent_count(&self) -> usize {
        self.agents
            .iter()
            .filter(|agent| agent.used && agent.checkpoint.is_some())
            .count()
    }

    fn validate_lease(&self, lease: Lease) -> Result<usize, AgentError> {
        if lease.epoch != self.epoch {
            return Err(AgentError::StaleEpoch);
        }
        let index = self
            .agent_index(lease.agent)
            .ok_or(AgentError::UnknownAgent)?;
        let agent = self.agents[index];
        if agent.state != AgentState::Running {
            return Err(AgentError::AgentNotRunning);
        }
        if agent.generation != lease.generation {
            return Err(AgentError::StaleGeneration);
        }
        if agent.active_token != Some(lease.token) {
            return Err(AgentError::AuthorityRevoked);
        }
        let token_ok = self.tokens.iter().any(|token| {
            token.used
                && token.id == lease.token
                && token.agent == lease.agent
                && token.generation == lease.generation
                && token.epoch == self.epoch
        });
        if !token_ok {
            return Err(AgentError::AuthorityRevoked);
        }
        Ok(index)
    }

    fn authorized_agent(&self, lease: Lease, right: Option<Rights>) -> Result<usize, AgentError> {
        let index = self.validate_lease(lease)?;
        if let Some(required) = right
            && !self.agents[index].rights.contains(required)
        {
            return Err(AgentError::MissingRight);
        }
        Ok(index)
    }

    fn is_descendant_or_self(&self, candidate: AgentId, ancestor: AgentId) -> bool {
        let mut cursor = candidate;
        let mut steps = 0usize;
        loop {
            if cursor == ancestor {
                return true;
            }
            let Some(index) = self.agent_index(cursor) else {
                return false;
            };
            let Some(parent) = self.agents[index].parent else {
                return false;
            };
            cursor = parent;
            steps += 1;
            if steps > MAX_AGENTS {
                return false;
            }
        }
    }

    fn spawn_agent(
        &mut self,
        group_id: GroupId,
        parent_index: Option<usize>,
        limits: Amounts,
        rights: Rights,
        caps: &[CapGrant],
    ) -> Result<Lease, AgentError> {
        let group_index = self
            .group_index(group_id)
            .ok_or(AgentError::GroupNotFound)?;
        let group = self.groups[group_index];
        if group.closed {
            return Err(AgentError::GroupClosed);
        }
        if self.member_count(group_id) >= usize::from(group.max_agents) {
            return Err(AgentError::GroupFull);
        }
        let requested_caps = parse_caps(caps)?;
        if !rights.is_subset_of(group.rights_ceiling) {
            return Err(AgentError::RightsEscalation);
        }
        if !caps_subset(&requested_caps, &group.caps) {
            return Err(AgentError::CapabilityEscalation);
        }

        let (parent_agent_id, parent_task, depth) = if let Some(candidate) = parent_index {
            let parent_agent = self.agents[candidate];
            if !parent_agent.used {
                return Err(AgentError::UnknownAgent);
            }
            if !parent_agent.rights.contains(Rights::DERIVE) {
                return Err(AgentError::MissingRight);
            }
            if !rights.is_subset_of(parent_agent.rights) {
                return Err(AgentError::RightsEscalation);
            }
            if !caps_subset(&requested_caps, &parent_agent.caps) {
                return Err(AgentError::CapabilityEscalation);
            }
            let depth = parent_agent
                .depth
                .checked_add(1)
                .ok_or(AgentError::MaxDepthExceeded)?;
            if depth > MAX_AGENT_DEPTH {
                return Err(AgentError::MaxDepthExceeded);
            }
            (Some(parent_agent.id), parent_agent.task, depth)
        } else {
            (None, self.ledger.root(), 0)
        };

        let agent_slot = self.free_agent_slot().ok_or(AgentError::TooManyAgents)?;
        let token_slot = self.free_token_slot().ok_or(AgentError::TooManyTokens)?;
        let agent_id = self.next_agent_id;
        let next_agent_id = agent_id.checked_add(1).ok_or(AgentError::TooManyAgents)?;
        let token_id = self.next_token_id;
        let next_token_id = token_id.checked_add(1).ok_or(AgentError::TooManyTokens)?;

        let task = self
            .ledger
            .create_task(parent_task, limits, Priority::Normal)?;
        let generation = 1u32;
        self.next_agent_id = next_agent_id;
        self.next_token_id = next_token_id;
        self.tokens[token_slot] = Token {
            used: true,
            id: token_id,
            agent: agent_id,
            generation,
            epoch: self.epoch,
        };
        self.agents[agent_slot] = Agent {
            used: true,
            id: agent_id,
            group: group_id,
            parent: parent_agent_id,
            depth,
            task,
            generation,
            state: AgentState::Running,
            active_token: Some(token_id),
            rights,
            caps: requested_caps,
            inbox: Inbox::empty(group.queue_capacity),
            checkpoint: None,
        };
        Ok(Lease {
            agent: agent_id,
            generation,
            token: token_id,
            epoch: self.epoch,
        })
    }

    fn allocate_token(
        &mut self,
        agent_index: usize,
        generation: u32,
    ) -> Result<TokenId, AgentError> {
        let slot = self.free_token_slot().ok_or(AgentError::TooManyTokens)?;
        let id = self.next_token_id;
        let next = id.checked_add(1).ok_or(AgentError::TooManyTokens)?;
        self.next_token_id = next;
        self.tokens[slot] = Token {
            used: true,
            id,
            agent: self.agents[agent_index].id,
            generation,
            epoch: self.epoch,
        };
        self.agents[agent_index].active_token = Some(id);
        Ok(id)
    }

    fn free_token_for_agent(&mut self, token_id: TokenId) -> bool {
        if let Some(slot) = self
            .tokens
            .iter()
            .position(|token| token.used && token.id == token_id)
        {
            self.tokens[slot] = Token::empty();
            true
        } else {
            false
        }
    }

    fn interrupt_for_restart(&mut self) -> (u32, u32) {
        let revoked = self.tokens.iter().filter(|token| token.used).count() as u32;
        self.tokens = [Token::empty(); MAX_TOKENS];
        let mut interrupted = 0u32;
        let mut index = 0usize;
        while index < MAX_AGENTS {
            if self.agents[index].used {
                self.agents[index].state = AgentState::Interrupted;
                self.agents[index].active_token = None;
                self.agents[index].rights = Rights::NONE;
                self.agents[index].caps = CapSet::empty();
                interrupted += 1;
            }
            index += 1;
        }
        self.stats.tokens_revoked = self.stats.tokens_revoked.saturating_add(u64::from(revoked));
        (interrupted, revoked)
    }

    fn finish_stop(&mut self, stopped: &[AgentId]) -> (u32, u32) {
        let mut revoked = 0u32;
        let mut dropped = 0u32;
        let mut index = 0usize;
        while index < MAX_AGENTS {
            if self.agents[index].used {
                let agent = self.agents[index];
                if contains_id(stopped, agent.id) {
                    dropped = dropped.saturating_add(u32::from(agent.inbox.len));
                    if let Some(token_id) = agent.active_token {
                        revoked = revoked.saturating_add(1);
                        let _ = self.free_token_for_agent(token_id);
                    }
                    self.agents[index] = Agent::empty();
                } else {
                    dropped = dropped.saturating_add(self.agents[index].inbox.purge_from(stopped));
                }
            }
            index += 1;
        }
        self.stats.tokens_revoked = self.stats.tokens_revoked.saturating_add(u64::from(revoked));
        self.stats.dropped_handoffs = self
            .stats
            .dropped_handoffs
            .saturating_add(u64::from(dropped));
        self.stats.stops = self.stats.stops.saturating_add(1);
        (revoked, dropped)
    }

    fn stop_subtree_core(&mut self, target: AgentId) -> Result<StopReport, AgentError> {
        let target_index = self.agent_index(target).ok_or(AgentError::UnknownAgent)?;
        let target_task = self.agents[target_index].task;
        let mut stopped = [0u32; MAX_AGENTS];
        let mut stopped_count = 0usize;
        let mut index = 0usize;
        while index < MAX_AGENTS {
            if self.agents[index].used && self.is_descendant_or_self(self.agents[index].id, target)
            {
                stopped[stopped_count] = self.agents[index].id;
                stopped_count += 1;
            }
            index += 1;
        }
        let accounting = self.ledger.fail_task(target_task)?;
        let (revoked, dropped) = self.finish_stop(&stopped[..stopped_count]);
        Ok(StopReport {
            stopped_agents: stopped_count as u32,
            revoked_tokens: revoked,
            dropped_handoffs: dropped,
            accounting,
        })
    }

    fn stop_group_core(&mut self, group_id: GroupId) -> Result<StopReport, AgentError> {
        let group_index = self
            .group_index(group_id)
            .ok_or(AgentError::GroupNotFound)?;
        if self.groups[group_index].closed {
            return Err(AgentError::GroupClosed);
        }
        let mut stopped = [0u32; MAX_AGENTS];
        let mut stopped_count = 0usize;
        let mut top_tasks = [0u16; MAX_AGENTS];
        let mut top_count = 0usize;
        let mut index = 0usize;
        while index < MAX_AGENTS {
            if self.agents[index].used && self.agents[index].group == group_id {
                let agent = self.agents[index];
                stopped[stopped_count] = agent.id;
                stopped_count += 1;
                if agent.parent.is_none() {
                    top_tasks[top_count] = agent.task;
                    top_count += 1;
                }
            }
            index += 1;
        }
        let mut accounting = empty_failure_report();
        let mut top_index = 0usize;
        while top_index < top_count {
            let report = self.ledger.fail_task(top_tasks[top_index])?;
            merge_failure(&mut accounting, &report);
            top_index += 1;
        }
        self.groups[group_index].closed = true;
        let (revoked, dropped) = self.finish_stop(&stopped[..stopped_count]);
        Ok(StopReport {
            stopped_agents: stopped_count as u32,
            revoked_tokens: revoked,
            dropped_handoffs: dropped,
            accounting,
        })
    }
}

impl AgentService {
    /// Create an empty agent service over a fresh accounting ledger.
    pub fn new(limits: Amounts, recovery: Amounts) -> Result<Self, AgentError> {
        Ok(Self {
            core: CoreState::new(limits, recovery)?,
            checkpoints: core::array::from_fn(|_| None),
            next_checkpoint_id: 1,
        })
    }

    pub const fn epoch(&self) -> u64 {
        self.core.epoch
    }

    pub const fn stats(&self) -> ServiceStats {
        self.core.stats
    }

    pub fn active_agent_count(&self) -> usize {
        self.core.live_agent_count()
    }

    pub fn committed_output_count(&self) -> usize {
        self.core.committed_output_count()
    }

    pub fn pending_handoff_count(&self) -> usize {
        self.core.pending_handoffs()
    }

    /// Create a bounded agent group with an immutable authority ceiling.
    pub fn create_group(
        &mut self,
        config: GroupConfig,
        cap_ceiling: &[CapGrant],
    ) -> Result<GroupId, AgentError> {
        if config.max_agents == 0
            || config.max_agents > MAX_GROUP_AGENTS
            || config.queue_capacity == 0
            || usize::from(config.queue_capacity) > MAX_INBOX
            || config.rights_ceiling.bits() == 0
        {
            return Err(AgentError::InvalidConfiguration);
        }
        let caps = parse_caps(cap_ceiling)?;
        let mut index = 0usize;
        while index < usize::from(caps.len) {
            if !caps.entries[index]
                .rights
                .is_subset_of(config.rights_ceiling)
            {
                return Err(AgentError::RightsEscalation);
            }
            index += 1;
        }
        let slot = self
            .core
            .free_group_slot()
            .ok_or(AgentError::TooManyGroups)?;
        let id = self.core.next_group_id;
        let next = id.checked_add(1).ok_or(AgentError::TooManyGroups)?;
        self.core.next_group_id = next;
        self.core.groups[slot] = Group {
            used: true,
            closed: false,
            id,
            max_agents: config.max_agents,
            queue_capacity: config.queue_capacity,
            rights_ceiling: config.rights_ceiling,
            caps,
        };
        Ok(id)
    }

    pub fn group_view(&self, id: GroupId) -> Option<GroupView> {
        let index = self.core.group_index(id)?;
        let group = self.core.groups[index];
        let members = self.core.member_count(id);
        Some(GroupView {
            id: group.id,
            closed: group.closed,
            max_agents: group.max_agents,
            queue_capacity: group.queue_capacity,
            rights_ceiling: group.rights_ceiling,
            cap_count: group.caps.len,
            member_count: members as u8,
        })
    }

    /// Spawn a top-level agent directly under the group ceiling.
    pub fn spawn_root_agent(
        &mut self,
        group: GroupId,
        limits: Amounts,
        rights: Rights,
        caps: &[CapGrant],
    ) -> Result<Lease, AgentError> {
        self.core.spawn_agent(group, None, limits, rights, caps)
    }

    /// Spawn an attenuated child agent; requires parent `DERIVE` and a live lease.
    pub fn spawn_child_agent(
        &mut self,
        parent: Lease,
        limits: Amounts,
        rights: Rights,
        caps: &[CapGrant],
    ) -> Result<Lease, AgentError> {
        let parent_index = self.core.authorized_agent(parent, Some(Rights::DERIVE))?;
        let group = self.core.agents[parent_index].group;
        self.core
            .spawn_agent(group, Some(parent_index), limits, rights, caps)
    }

    pub fn agent_view(&self, id: AgentId) -> Option<AgentView> {
        let index = self.core.agent_index(id)?;
        let agent = self.core.agents[index];
        Some(AgentView {
            id: agent.id,
            group: agent.group,
            parent: agent.parent,
            depth: agent.depth,
            task: agent.task,
            generation: agent.generation,
            state: agent.state,
            rights: agent.rights,
            caps: agent.caps.entries,
            cap_count: agent.caps.len,
            inbox_len: agent.inbox.len,
            inbox_capacity: agent.inbox.capacity,
            has_authority: agent.active_token.is_some(),
            checkpoint: agent.checkpoint,
        })
    }

    /// Record an explicit checkpoint watermark for one running agent.
    pub fn checkpoint_agent(&mut self, lease: Lease) -> Result<AgentCheckpoint, AgentError> {
        let index = self.core.authorized_agent(lease, None)?;
        let agent = self.core.agents[index];
        let task = self
            .core
            .ledger
            .task_view(agent.task)
            .ok_or(AgentError::Accounting(BudgetError::InvalidTask))?;
        let checkpoint = AgentCheckpoint {
            agent: agent.id,
            generation: agent.generation,
            epoch: self.core.epoch,
            committed_outputs: self.core.committed_output_count() as u32,
            last_handoff_id: self.core.next_handoff_id.saturating_sub(1),
            inbox_len: agent.inbox.len,
            task,
        };
        self.core.agents[index].checkpoint = Some(checkpoint);
        self.core.stats.agent_checkpoints = self.core.stats.agent_checkpoints.saturating_add(1);
        Ok(checkpoint)
    }

    /// Capture a whole-service checkpoint after verifying ledger reconciliation.
    pub fn capture_checkpoint(&mut self) -> Result<CheckpointSummary, AgentError> {
        let reconciliation = self.core.ledger.reconcile()?;
        let slot = self
            .checkpoints
            .iter()
            .position(|entry| entry.is_none())
            .ok_or(AgentError::TooManyCheckpoints)?;
        let id = self.next_checkpoint_id;
        let next = id.checked_add(1).ok_or(AgentError::EpochExhausted)?;
        let live_agents = self.core.live_agent_count() as u32;
        let running_agents = self
            .core
            .agents
            .iter()
            .filter(|agent| agent.used && agent.state == AgentState::Running)
            .count() as u32;
        let interrupted_agents = self
            .core
            .agents
            .iter()
            .filter(|agent| agent.used && agent.state == AgentState::Interrupted)
            .count() as u32;
        let summary = CheckpointSummary {
            id,
            epoch: self.core.epoch,
            live_agents,
            running_agents,
            interrupted_agents,
            checkpointed_agents: self.core.checkpointed_agent_count() as u32,
            committed_outputs: self.core.committed_output_count() as u32,
            pending_handoffs: self.core.pending_handoffs() as u32,
            active_tasks: reconciliation.active_tasks as u32,
            total_cpu_charged: self.core.stats.cpu_ticks_charged,
        };
        self.next_checkpoint_id = next;
        self.checkpoints[slot] = Some(SavedCheckpoint {
            summary,
            snapshot: self.core.clone(),
        });
        Ok(summary)
    }

    fn invalidate_checkpoints(&mut self) {
        self.checkpoints = core::array::from_fn(|_| None);
    }

    /// Restart from a captured checkpoint. The service epoch advances, every token is
    /// revoked, every live agent becomes interrupted with no authority, and all older
    /// checkpoints are invalidated so consumed snapshots cannot be replayed.
    pub fn restart_from_checkpoint(
        &mut self,
        checkpoint: CheckpointId,
    ) -> Result<RestartReport, AgentError> {
        let slot = self
            .checkpoints
            .iter()
            .position(|entry| match entry {
                Some(saved) => saved.summary.id == checkpoint,
                None => false,
            })
            .ok_or(AgentError::CheckpointNotFound)?;
        let previous_epoch = self.core.epoch;
        let Some(saved_ref) = self.checkpoints[slot].as_ref() else {
            return Err(AgentError::CheckpointNotFound);
        };
        let base_epoch = if saved_ref.snapshot.epoch > previous_epoch {
            saved_ref.snapshot.epoch
        } else {
            previous_epoch
        };
        let reconciled = saved_ref.snapshot.ledger.reconcile().is_ok();
        if !reconciled {
            return Err(AgentError::Accounting(BudgetError::ReconciliationMismatch));
        }
        let new_epoch = base_epoch
            .checked_add(1)
            .ok_or(AgentError::EpochExhausted)?;
        let Some(saved) = self.checkpoints[slot].take() else {
            return Err(AgentError::CheckpointNotFound);
        };
        let mut restored = saved.snapshot;
        restored.epoch = new_epoch;
        // ID generators are live-service state, not rollback state: keeping them above
        // both sides prevents restored agents/tokens/handoffs/outputs from colliding
        // with IDs issued after the snapshot was captured.
        restored.next_group_id = restored.next_group_id.max(self.core.next_group_id);
        restored.next_agent_id = restored.next_agent_id.max(self.core.next_agent_id);
        restored.next_token_id = restored.next_token_id.max(self.core.next_token_id);
        restored.next_handoff_id = restored.next_handoff_id.max(self.core.next_handoff_id);
        restored.next_output_id = restored.next_output_id.max(self.core.next_output_id);
        let (interrupted, revoked) = restored.interrupt_for_restart();
        restored.stats.restarts = restored.stats.restarts.saturating_add(1);
        let checkpointed_agents = restored.checkpointed_agent_count() as u32;
        let preserved_outputs = restored.committed_output_count() as u32;
        let pending_handoffs = restored.pending_handoffs() as u32;
        let restart_count = restored.stats.restarts as u32;
        self.invalidate_checkpoints();
        self.core = restored;
        Ok(RestartReport {
            checkpoint,
            previous_epoch,
            epoch: new_epoch,
            interrupted_agents: interrupted,
            revoked_tokens: revoked,
            preserved_outputs,
            pending_handoffs,
            checkpointed_agents,
            ledger_reconciled: true,
            restart_count,
        })
    }

    /// Explicitly reauthorize an interrupted top-level agent from the service root.
    pub fn reauthorize_root(
        &mut self,
        agent_id: AgentId,
        rights: Rights,
        caps: &[CapGrant],
    ) -> Result<Lease, AgentError> {
        let index = self
            .core
            .agent_index(agent_id)
            .ok_or(AgentError::UnknownAgent)?;
        let agent = self.core.agents[index];
        if agent.parent.is_some() {
            return Err(AgentError::NotAncestor);
        }
        if agent.state != AgentState::Interrupted {
            return Err(AgentError::AgentNotInterrupted);
        }
        let group_index = self
            .core
            .group_index(agent.group)
            .ok_or(AgentError::GroupNotFound)?;
        let group = self.core.groups[group_index];
        if group.closed {
            return Err(AgentError::GroupClosed);
        }
        let requested_caps = parse_caps(caps)?;
        if !rights.is_subset_of(group.rights_ceiling) {
            return Err(AgentError::RightsEscalation);
        }
        if !caps_subset(&requested_caps, &group.caps) {
            return Err(AgentError::CapabilityEscalation);
        }
        let generation = agent
            .generation
            .checked_add(1)
            .ok_or(AgentError::StaleGeneration)?;
        let token = self.core.allocate_token(index, generation)?;
        let updated = &mut self.core.agents[index];
        updated.generation = generation;
        updated.state = AgentState::Running;
        updated.rights = rights;
        updated.caps = requested_caps;
        self.core.stats.reauthorizations = self.core.stats.reauthorizations.saturating_add(1);
        Ok(Lease {
            agent: agent_id,
            generation,
            token,
            epoch: self.core.epoch,
        })
    }

    /// Explicitly reauthorize an interrupted child from a live parent lease.
    pub fn reauthorize_child(
        &mut self,
        parent: Lease,
        child_id: AgentId,
        rights: Rights,
        caps: &[CapGrant],
    ) -> Result<Lease, AgentError> {
        let parent_index = self.core.authorized_agent(parent, Some(Rights::DERIVE))?;
        let parent_agent = self.core.agents[parent_index];
        let index = self
            .core
            .agent_index(child_id)
            .ok_or(AgentError::UnknownAgent)?;
        let child = self.core.agents[index];
        if child.parent != Some(parent_agent.id) {
            return Err(AgentError::NotAncestor);
        }
        if child.state != AgentState::Interrupted {
            return Err(AgentError::AgentNotInterrupted);
        }
        let group_index = self
            .core
            .group_index(child.group)
            .ok_or(AgentError::GroupNotFound)?;
        let group = self.core.groups[group_index];
        if group.closed {
            return Err(AgentError::GroupClosed);
        }
        let requested_caps = parse_caps(caps)?;
        if !rights.is_subset_of(parent_agent.rights) || !rights.is_subset_of(group.rights_ceiling) {
            return Err(AgentError::RightsEscalation);
        }
        if !caps_subset(&requested_caps, &parent_agent.caps)
            || !caps_subset(&requested_caps, &group.caps)
        {
            return Err(AgentError::CapabilityEscalation);
        }
        let generation = child
            .generation
            .checked_add(1)
            .ok_or(AgentError::StaleGeneration)?;
        let token = self.core.allocate_token(index, generation)?;
        let updated = &mut self.core.agents[index];
        updated.generation = generation;
        updated.state = AgentState::Running;
        updated.rights = rights;
        updated.caps = requested_caps;
        self.core.stats.reauthorizations = self.core.stats.reauthorizations.saturating_add(1);
        Ok(Lease {
            agent: child_id,
            generation,
            token,
            epoch: self.core.epoch,
        })
    }

    /// Enqueue a typed handoff; returns `QueueFull` when receiver capacity is exhausted.
    pub fn send_handoff(
        &mut self,
        sender: Lease,
        target: AgentId,
        body: HandoffBody,
    ) -> Result<HandoffId, AgentError> {
        let sender_index = self.core.authorized_agent(sender, Some(Rights::WRITE))?;
        if target == sender.agent {
            return Err(AgentError::InvalidTarget);
        }
        let target_index = self
            .core
            .agent_index(target)
            .ok_or(AgentError::UnknownAgent)?;
        let target_agent = self.core.agents[target_index];
        if target_agent.state != AgentState::Running {
            return Err(AgentError::AgentNotRunning);
        }
        if target_agent.group != self.core.agents[sender_index].group {
            return Err(AgentError::InvalidTarget);
        }
        let capacity = target_agent.inbox.capacity;
        if target_agent.inbox.len >= capacity {
            self.core.stats.backpressure_events =
                self.core.stats.backpressure_events.saturating_add(1);
            return Err(AgentError::QueueFull);
        }
        let id = self.core.next_handoff_id;
        let next = id.checked_add(1).ok_or(AgentError::TooManyTokens)?;
        let generation = self.core.agents[sender_index].generation;
        let handoff = Handoff {
            id,
            from: sender.agent,
            to: target,
            from_generation: generation,
            body,
        };
        self.core.agents[target_index].inbox.push(handoff)?;
        self.core.next_handoff_id = next;
        self.core.stats.handoffs_sent = self.core.stats.handoffs_sent.saturating_add(1);
        Ok(id)
    }

    /// Dequeue the oldest typed handoff for the lease holder.
    pub fn receive_handoff(&mut self, lease: Lease) -> Result<Handoff, AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::READ))?;
        let handoff = self.core.agents[index].inbox.pop()?;
        self.core.stats.handoffs_received = self.core.stats.handoffs_received.saturating_add(1);
        Ok(handoff)
    }

    /// Commit an output exactly once per logical key.
    pub fn commit_output(
        &mut self,
        lease: Lease,
        key: u64,
        digest: u32,
    ) -> Result<OutputRecord, AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::WRITE))?;
        let duplicate = self
            .core
            .outputs
            .iter()
            .any(|entry| entry.used && entry.record.key == key);
        if duplicate {
            return Err(AgentError::DuplicateOutput);
        }
        let slot = self
            .core
            .free_output_slot()
            .ok_or(AgentError::TooManyOutputs)?;
        let id = self.core.next_output_id;
        let next = id.checked_add(1).ok_or(AgentError::EpochExhausted)?;
        let agent = self.core.agents[index];
        let record = OutputRecord {
            id,
            key,
            digest,
            agent: agent.id,
            agent_generation: agent.generation,
            epoch: self.core.epoch,
        };
        self.core.outputs[slot] = OutputEntry { used: true, record };
        self.core.next_output_id = next;
        self.core.stats.outputs_committed = self.core.stats.outputs_committed.saturating_add(1);
        Ok(record)
    }

    pub fn output_view(&self, key: u64) -> Option<OutputRecord> {
        self.core
            .outputs
            .iter()
            .find(|entry| entry.used && entry.record.key == key)
            .map(|entry| entry.record)
    }

    pub fn allocate_memory(&mut self, lease: Lease, bytes: u64) -> Result<(), AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::WRITE))?;
        let task = self.core.agents[index].task;
        self.core.ledger.allocate_private(task, bytes)?;
        Ok(())
    }

    pub fn free_memory(&mut self, lease: Lease, bytes: u64) -> Result<(), AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::WRITE))?;
        let task = self.core.agents[index].task;
        self.core.ledger.free_private(task, bytes)?;
        Ok(())
    }

    pub fn allocate_pinned(&mut self, lease: Lease, bytes: u64) -> Result<(), AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::WRITE))?;
        let task = self.core.agents[index].task;
        self.core.ledger.allocate_pinned(task, bytes)?;
        Ok(())
    }

    pub fn free_pinned(&mut self, lease: Lease, bytes: u64) -> Result<(), AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::WRITE))?;
        let task = self.core.agents[index].task;
        self.core.ledger.free_pinned(task, bytes)?;
        Ok(())
    }

    pub fn charge_cpu(&mut self, lease: Lease, ticks: u64) -> Result<CpuCharge, AgentError> {
        let index = self.core.authorized_agent(lease, Some(Rights::EXECUTE))?;
        let task = self.core.agents[index].task;
        let next_total = self
            .core
            .stats
            .cpu_ticks_charged
            .checked_add(ticks)
            .ok_or(AgentError::Accounting(BudgetError::ArithmeticOverflow))?;
        let charge = self.core.ledger.charge_cpu(task, ticks)?;
        self.core.stats.cpu_ticks_charged = next_total;
        Ok(charge)
    }

    /// Stop the caller or one of its descendants, cascading through descendants and
    /// reclaiming all accounting allocations.
    pub fn stop_agent(
        &mut self,
        caller: Lease,
        target: AgentId,
        _reason: StopReason,
    ) -> Result<StopReport, AgentError> {
        let caller_index = self.core.authorized_agent(caller, None)?;
        let caller_agent = self.core.agents[caller_index];
        if caller_agent.id != target {
            if !caller_agent.rights.contains(Rights::SIGNAL) {
                return Err(AgentError::MissingRight);
            }
            if self.core.agent_index(target).is_none() {
                return Err(AgentError::UnknownAgent);
            }
            if !self.core.is_descendant_or_self(target, caller_agent.id) {
                return Err(AgentError::NotAncestor);
            }
        }
        let report = self.core.stop_subtree_core(target)?;
        self.invalidate_checkpoints();
        Ok(report)
    }

    /// Service-root stop control, also usable on interrupted or top-level subtrees.
    pub fn stop_agent_as_root(
        &mut self,
        target: AgentId,
        _reason: StopReason,
    ) -> Result<StopReport, AgentError> {
        let report = self.core.stop_subtree_core(target)?;
        self.invalidate_checkpoints();
        Ok(report)
    }

    /// Close a group and stop every agent in it, cascading descendants and reclaiming tasks.
    pub fn stop_group(
        &mut self,
        group: GroupId,
        _reason: StopReason,
    ) -> Result<StopReport, AgentError> {
        let report = self.core.stop_group_core(group)?;
        self.invalidate_checkpoints();
        Ok(report)
    }

    /// Reconcile the accounting ledger against recorded charges and live task count.
    pub fn accounting_audit(&self) -> Result<AccountingAudit, AgentError> {
        let reconciliation = self.core.ledger.reconcile()?;
        let live_agents = self.core.live_agent_count() as u32;
        let expected_tasks = live_agents.saturating_add(1);
        let actual_tasks = reconciliation.active_tasks as u32;
        let orphan_tasks = actual_tasks.abs_diff(expected_tasks);
        let expected_cpu_ticks = self.core.stats.cpu_ticks_charged;
        let accounted_cpu = reconciliation.root_charged.cpu;
        let unexplained_cpu_ticks = accounted_cpu.abs_diff(expected_cpu_ticks);
        let remaining_allocation_bytes = reconciliation
            .private_memory_bytes
            .saturating_add(reconciliation.shared_unique_bytes)
            .saturating_add(reconciliation.pinned_bytes)
            .saturating_add(reconciliation.cache_bytes);
        let outstanding_reserved = reconciliation.root_reserved;
        let balanced = unexplained_cpu_ticks == 0 && orphan_tasks == 0;
        let reserved_clean = outstanding_reserved.cpu == 0
            && outstanding_reserved.memory == 0
            && outstanding_reserved.pinned == 0
            && outstanding_reserved.cache == 0;
        let quiescent_clean = balanced
            && live_agents == 0
            && reconciliation.active_tasks == 1
            && remaining_allocation_bytes == 0
            && reserved_clean;
        Ok(AccountingAudit {
            reconciliation,
            expected_cpu_ticks,
            unexplained_cpu_ticks,
            orphan_tasks,
            remaining_allocation_bytes,
            outstanding_reserved,
            live_agents,
            balanced,
            quiescent_clean,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => unreachable!(),
        }
    }

    fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
        match result {
            Ok(_) => unreachable!(),
            Err(error) => error,
        }
    }

    #[test]
    fn epoch_exhaustion_leaves_checkpoint_unconsumed() {
        let limits = Amounts::new(1_000_000, 1_000_000, 1_000_000, 100_000);
        let recovery = Amounts::new(1_000, 4_096, 4_096, 0);
        let mut service = must_ok(AgentService::new(limits, recovery));
        let caps = [CapGrant::new(1, Rights::ALL)];
        let config = GroupConfig {
            rights_ceiling: Rights::ALL,
            max_agents: 2,
            queue_capacity: 1,
        };
        let group = must_ok(service.create_group(config, &caps));
        let agent_limits = Amounts::new(100_000, 100_000, 100_000, 10_000);
        let lease = must_ok(service.spawn_root_agent(group, agent_limits, Rights::ALL, &caps));
        let checkpoint = must_ok(service.capture_checkpoint());
        service.core.epoch = u64::MAX;
        assert_eq!(
            must_err(service.restart_from_checkpoint(checkpoint.id)),
            AgentError::EpochExhausted
        );
        assert_eq!(
            must_err(service.restart_from_checkpoint(checkpoint.id)),
            AgentError::EpochExhausted
        );
        service.core.epoch = lease.epoch;
        let report = must_ok(service.restart_from_checkpoint(checkpoint.id));
        assert_eq!(report.epoch, 2);
        assert_eq!(report.interrupted_agents, 1);
    }
}
