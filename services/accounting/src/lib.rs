//! AuxOS task-tree accounting and resource budget service (`BUDGET`, Release 2).
//!
//! Fixed-capacity, allocation-free accounting for private memory, pinned memory, cache
//! memory and CPU ticks. Reservations are checked atomically along the whole ancestor chain
//! (with a protected recovery reserve excluded from normal work), direct charges and
//! reservations roll up to ancestors, CPU donations carry priority and charge the initiating
//! donor, shared memory is charged once with explicit holders, cache entries are reclaimable
//! under pressure while pinned/recovery resources are preserved, and process failure releases
//! reservations, reclaims disposable resources, keeps surviving shared pages charged once,
//! and preserves non-recoverable CPU spend with full ledger reconciliation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

pub type TaskId = u16;
pub type SharedId = u64;
pub type CacheId = u64;
pub type DonationId = u64;

pub const MAX_TASKS: usize = 16;
pub const MAX_SHARED_OBJECTS: usize = 16;
pub const MAX_SHARED_HOLDERS: usize = 8;
pub const MAX_CACHE_ENTRIES: usize = 16;
pub const MAX_DONATIONS: usize = 16;
pub const MAX_DONATION_DEPTH: u8 = 2;

/// Resource classes accounted separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Cpu,
    Memory,
    Pinned,
    Cache,
}

impl Resource {
    pub const ALL: [Resource; 4] = [
        Resource::Cpu,
        Resource::Memory,
        Resource::Pinned,
        Resource::Cache,
    ];
}

/// Four-resource vector of non-negative amounts/limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Amounts {
    pub cpu: u64,
    pub memory: u64,
    pub pinned: u64,
    pub cache: u64,
}

impl Amounts {
    pub const fn new(cpu: u64, memory: u64, pinned: u64, cache: u64) -> Self {
        Self {
            cpu,
            memory,
            pinned,
            cache,
        }
    }

    pub const fn zero() -> Self {
        Self::new(0, 0, 0, 0)
    }

    pub const fn get(self, resource: Resource) -> u64 {
        match resource {
            Resource::Cpu => self.cpu,
            Resource::Memory => self.memory,
            Resource::Pinned => self.pinned,
            Resource::Cache => self.cache,
        }
    }

    fn get_mut(&mut self, resource: Resource) -> &mut u64 {
        match resource {
            Resource::Cpu => &mut self.cpu,
            Resource::Memory => &mut self.memory,
            Resource::Pinned => &mut self.pinned,
            Resource::Cache => &mut self.cache,
        }
    }

    fn set(&mut self, resource: Resource, value: u64) {
        *self.get_mut(resource) = value;
    }

    fn add_checked(&mut self, resource: Resource, amount: u64) -> Result<(), BudgetError> {
        let next = self
            .get(resource)
            .checked_add(amount)
            .ok_or(BudgetError::ArithmeticOverflow)?;
        self.set(resource, next);
        Ok(())
    }

    fn sub_checked(&mut self, resource: Resource, amount: u64) -> Result<(), BudgetError> {
        let next = self
            .get(resource)
            .checked_sub(amount)
            .ok_or(BudgetError::AccountingUnderflow)?;
        self.set(resource, next);
        Ok(())
    }
}

/// Scheduling priority; higher levels run first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Background = 0,
    Normal = 1,
    Foreground = 2,
    Recovery = 3,
}

impl Priority {
    pub const fn level(self) -> u8 {
        self as u8
    }

    pub const fn from_level(level: u8) -> Option<Self> {
        match level {
            0 => Some(Self::Background),
            1 => Some(Self::Normal),
            2 => Some(Self::Foreground),
            3 => Some(Self::Recovery),
            _ => None,
        }
    }
}

/// Structured accounting errors; failed transitions leave ledger state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    InvalidAmount,
    InvalidLimits,
    InvalidTask,
    TaskNotRoot,
    TaskNotAlive,
    TaskCapacityExceeded,
    LimitExceedsParent,
    InsufficientBudget,
    InsufficientReserved,
    InsufficientCharged,
    SharedIdExists,
    SharedCapacityExceeded,
    SharedNotFound,
    SharedHolderLimit,
    SharedAlreadyHeld,
    SharedNotHeld,
    SharedHasHolders,
    CacheIdExists,
    CacheCapacityExceeded,
    CacheNotFound,
    CacheWrongOwner,
    DonationCapacityExceeded,
    DonationDepthExceeded,
    DonationNotFound,
    InvalidDonationParticipant,
    CannotFailRoot,
    RecoveryViolation,
    ReconciliationMismatch,
    ArithmeticOverflow,
    AccountingUnderflow,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidAmount => "invalid_amount",
            Self::InvalidLimits => "invalid_limits",
            Self::InvalidTask => "invalid_task",
            Self::TaskNotRoot => "task_not_root",
            Self::TaskNotAlive => "task_not_alive",
            Self::TaskCapacityExceeded => "task_capacity_exceeded",
            Self::LimitExceedsParent => "limit_exceeds_parent",
            Self::InsufficientBudget => "insufficient_budget",
            Self::InsufficientReserved => "insufficient_reserved",
            Self::InsufficientCharged => "insufficient_charged",
            Self::SharedIdExists => "shared_id_exists",
            Self::SharedCapacityExceeded => "shared_capacity_exceeded",
            Self::SharedNotFound => "shared_not_found",
            Self::SharedHolderLimit => "shared_holder_limit",
            Self::SharedAlreadyHeld => "shared_already_held",
            Self::SharedNotHeld => "shared_not_held",
            Self::SharedHasHolders => "shared_has_holders",
            Self::CacheIdExists => "cache_id_exists",
            Self::CacheCapacityExceeded => "cache_capacity_exceeded",
            Self::CacheNotFound => "cache_not_found",
            Self::CacheWrongOwner => "cache_wrong_owner",
            Self::DonationCapacityExceeded => "donation_capacity_exceeded",
            Self::DonationDepthExceeded => "donation_depth_exceeded",
            Self::DonationNotFound => "donation_not_found",
            Self::InvalidDonationParticipant => "invalid_donation_participant",
            Self::CannotFailRoot => "cannot_fail_root",
            Self::RecoveryViolation => "recovery_violation",
            Self::ReconciliationMismatch => "reconciliation_mismatch",
            Self::ArithmeticOverflow => "arithmetic_overflow",
            Self::AccountingUnderflow => "accounting_underflow",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Task {
    used: bool,
    id: TaskId,
    parent: Option<TaskId>,
    limits: Amounts,
    reserved_self: Amounts,
    charged_self: Amounts,
    reserved_subtree: Amounts,
    charged_subtree: Amounts,
    priority: Priority,
    runnable: bool,
    paused: bool,
    owned_shared: u64,
    borrowed_shared: u64,
}

const fn empty_task() -> Task {
    Task {
        used: false,
        id: 0,
        parent: None,
        limits: Amounts::zero(),
        reserved_self: Amounts::zero(),
        charged_self: Amounts::zero(),
        reserved_subtree: Amounts::zero(),
        charged_subtree: Amounts::zero(),
        priority: Priority::Normal,
        runnable: false,
        paused: false,
        owned_shared: 0,
        borrowed_shared: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SharedObject {
    used: bool,
    id: SharedId,
    bytes: u64,
    charge_owner: TaskId,
    holders: [TaskId; MAX_SHARED_HOLDERS],
    holder_count: usize,
}

const fn empty_shared() -> SharedObject {
    SharedObject {
        used: false,
        id: 0,
        bytes: 0,
        charge_owner: 0,
        holders: [0; MAX_SHARED_HOLDERS],
        holder_count: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheEntry {
    used: bool,
    id: CacheId,
    task: TaskId,
    bytes: u64,
    last_used: u64,
}

const fn empty_cache() -> CacheEntry {
    CacheEntry {
        used: false,
        id: 0,
        task: 0,
        bytes: 0,
        last_used: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Donation {
    used: bool,
    id: DonationId,
    donor: TaskId,
    recipient: TaskId,
    remaining: u64,
    priority: Priority,
    depth: u8,
}

const fn empty_donation() -> Donation {
    Donation {
        used: false,
        id: 0,
        donor: 0,
        recipient: 0,
        remaining: 0,
        priority: Priority::Normal,
        depth: 0,
    }
}

/// Public snapshot of a task's budget position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskView {
    pub id: TaskId,
    pub parent: Option<TaskId>,
    pub limits: Amounts,
    pub reserved_self: Amounts,
    pub charged_self: Amounts,
    pub reserved_subtree: Amounts,
    pub charged_subtree: Amounts,
    pub priority: Priority,
    pub runnable: bool,
    pub paused: bool,
    pub owned_shared_bytes: u64,
    pub borrowed_shared_bytes: u64,
}

/// Public snapshot of a shared memory object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedView {
    pub id: SharedId,
    pub bytes: u64,
    pub charge_owner: TaskId,
    pub holder_count: usize,
}

/// Result of unmapping a shared object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRelease {
    pub freed_bytes: u64,
    pub remaining_holders: usize,
}

/// Reclaim report under pressure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimReport {
    pub evicted_cache_entries: u32,
    pub freed_cache_bytes: u64,
    pub paused_background_tasks: u32,
    pub pinned_evicted_bytes: u64,
    pub pressure_active: bool,
    pub recovery_preserved: bool,
    pub work_available: Amounts,
}

/// Scheduler decision for the next runnable task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleView {
    pub task: TaskId,
    pub base_priority: Priority,
    pub effective_priority: Priority,
    pub boosted_by_donation: bool,
}

/// Result of charging CPU ticks to a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuCharge {
    pub requested: u64,
    pub donated_ticks: u64,
    pub direct_ticks: u64,
    pub donor_tasks: u16,
}

/// Result of failing/reclaiming a process subtree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureReport {
    pub failed_tasks: u32,
    pub released_reservations: Amounts,
    pub canceled_donations: u32,
    pub returned_donation_ticks: u64,
    pub reclaimed_private_bytes: u64,
    pub reclaimed_pinned_bytes: u64,
    pub reclaimed_cache_bytes: u64,
    pub reclaimed_shared_bytes: u64,
    pub transferred_shared_bytes: u64,
    pub preserved_cpu_ticks: u64,
}

/// Full reconciled ledger view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconciliation {
    pub root_charged: Amounts,
    pub root_reserved: Amounts,
    pub private_memory_bytes: u64,
    pub shared_unique_bytes: u64,
    pub pinned_bytes: u64,
    pub cache_bytes: u64,
    pub active_tasks: usize,
    pub active_shared_objects: usize,
    pub active_cache_entries: usize,
    pub active_donations: usize,
    pub recovery: Amounts,
    pub recovery_preserved: bool,
    pub failed_tasks_total: u64,
}

/// Fixed-capacity task-tree accounting ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    root: TaskId,
    tasks: [Task; MAX_TASKS],
    shared: [SharedObject; MAX_SHARED_OBJECTS],
    cache: [CacheEntry; MAX_CACHE_ENTRIES],
    donations: [Donation; MAX_DONATIONS],
    next_task_id: u32,
    next_shared_id: u64,
    next_cache_id: u64,
    next_donation_id: u64,
    recovery: Amounts,
    scheduler_cursor: usize,
    pressure_active: bool,
    failed_tasks_reclaimed: u64,
    transferred_shared_bytes_total: u64,
    preserved_cpu_ticks_total: u64,
}

impl Ledger {
    /// Construct a ledger with root limits and a protected recovery reserve.
    pub fn new(total_limits: Amounts, recovery: Amounts) -> Result<Self, BudgetError> {
        for resource in Resource::ALL {
            if recovery.get(resource) > total_limits.get(resource) {
                return Err(BudgetError::InvalidLimits);
            }
        }
        let mut tasks = [empty_task(); MAX_TASKS];
        tasks[0] = Task {
            used: true,
            id: 0,
            parent: None,
            limits: total_limits,
            priority: Priority::Normal,
            runnable: true,
            ..empty_task()
        };
        Ok(Self {
            root: 0,
            tasks,
            shared: [empty_shared(); MAX_SHARED_OBJECTS],
            cache: [empty_cache(); MAX_CACHE_ENTRIES],
            donations: [empty_donation(); MAX_DONATIONS],
            next_task_id: 1,
            next_shared_id: 1,
            next_cache_id: 1,
            next_donation_id: 1,
            recovery,
            scheduler_cursor: MAX_TASKS - 1,
            pressure_active: false,
            failed_tasks_reclaimed: 0,
            transferred_shared_bytes_total: 0,
            preserved_cpu_ticks_total: 0,
        })
    }

    pub const fn root(&self) -> TaskId {
        self.root
    }

    pub const fn recovery(&self) -> Amounts {
        self.recovery
    }

    fn index_of(&self, id: TaskId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_TASKS {
            if self.tasks[index].used && self.tasks[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn require_index(&self, id: TaskId) -> Result<usize, BudgetError> {
        self.index_of(id).ok_or(BudgetError::TaskNotAlive)
    }

    fn task(&self, id: TaskId) -> Result<&Task, BudgetError> {
        Ok(&self.tasks[self.require_index(id)?])
    }

    fn require_amount(amount: u64) -> Result<(), BudgetError> {
        if amount == 0 {
            Err(BudgetError::InvalidAmount)
        } else {
            Ok(())
        }
    }

    fn check_available(
        &self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let mut cursor = Some(id);
        let mut steps = 0usize;
        while let Some(task_id) = cursor {
            let index = self.index_of(task_id).ok_or(BudgetError::TaskNotAlive)?;
            let task = &self.tasks[index];
            let used = task
                .reserved_self
                .get(resource)
                .checked_add(task.charged_self.get(resource))
                .and_then(|v| v.checked_add(task.reserved_subtree.get(resource)))
                .and_then(|v| v.checked_add(task.charged_subtree.get(resource)))
                .ok_or(BudgetError::ArithmeticOverflow)?;
            let protected = if task_id == self.root {
                self.recovery.get(resource)
            } else {
                0
            };
            let available = task
                .limits
                .get(resource)
                .checked_sub(used)
                .and_then(|v| v.checked_sub(protected))
                .ok_or(BudgetError::InsufficientBudget)?;
            if amount > available {
                return Err(BudgetError::InsufficientBudget);
            }
            cursor = task.parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn add_self_reserved(
        &mut self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let index = self.require_index(id)?;
        self.tasks[index]
            .reserved_self
            .add_checked(resource, amount)?;
        let mut cursor = self.tasks[index].parent;
        let mut steps = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            self.tasks[parent_index]
                .reserved_subtree
                .add_checked(resource, amount)?;
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn sub_self_reserved(
        &mut self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let index = self.require_index(id)?;
        if self.tasks[index].reserved_self.get(resource) < amount {
            return Err(BudgetError::InsufficientReserved);
        }
        self.tasks[index]
            .reserved_self
            .sub_checked(resource, amount)?;
        let mut cursor = self.tasks[index].parent;
        let mut steps = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            self.tasks[parent_index]
                .reserved_subtree
                .sub_checked(resource, amount)?;
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn add_self_charged(
        &mut self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let index = self.require_index(id)?;
        self.tasks[index]
            .charged_self
            .add_checked(resource, amount)?;
        let mut cursor = self.tasks[index].parent;
        let mut steps = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            self.tasks[parent_index]
                .charged_subtree
                .add_checked(resource, amount)?;
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn sub_self_charged(
        &mut self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let index = self.require_index(id)?;
        if self.tasks[index].charged_self.get(resource) < amount {
            return Err(BudgetError::InsufficientCharged);
        }
        self.tasks[index]
            .charged_self
            .sub_checked(resource, amount)?;
        let mut cursor = self.tasks[index].parent;
        let mut steps = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            self.tasks[parent_index]
                .charged_subtree
                .sub_checked(resource, amount)?;
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn consume_reserved(
        &mut self,
        id: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        let index = self.require_index(id)?;
        if self.tasks[index].reserved_self.get(resource) < amount {
            return Err(BudgetError::InsufficientReserved);
        }
        self.tasks[index]
            .reserved_self
            .sub_checked(resource, amount)?;
        self.tasks[index]
            .charged_self
            .add_checked(resource, amount)?;
        let mut cursor = self.tasks[index].parent;
        let mut steps = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            self.tasks[parent_index]
                .reserved_subtree
                .sub_checked(resource, amount)?;
            self.tasks[parent_index]
                .charged_subtree
                .add_checked(resource, amount)?;
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(())
    }

    fn transfer_charged_to_ancestor(
        &mut self,
        from: TaskId,
        ancestor: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        if from == ancestor {
            return Err(BudgetError::InvalidTask);
        }
        let from_index = self.require_index(from)?;
        let ancestor_index = self.require_index(ancestor)?;
        if self.tasks[from_index].charged_self.get(resource) < amount {
            return Err(BudgetError::InsufficientCharged);
        }
        let mut cursor = self.tasks[from_index].parent;
        let mut reached = false;
        let mut steps = 0usize;
        let mut path = [0usize; MAX_TASKS];
        let mut path_len = 0usize;
        while let Some(parent_id) = cursor {
            let parent_index = self.require_index(parent_id)?;
            if path_len >= MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
            path[path_len] = parent_index;
            path_len += 1;
            if parent_id == ancestor {
                reached = true;
                break;
            }
            cursor = self.tasks[parent_index].parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        if !reached {
            return Err(BudgetError::InvalidTask);
        }
        self.tasks[from_index]
            .charged_self
            .sub_checked(resource, amount)?;
        let mut index = 0usize;
        while index < path_len {
            let parent_index = path[index];
            self.tasks[parent_index]
                .charged_subtree
                .sub_checked(resource, amount)?;
            index += 1;
        }
        self.tasks[ancestor_index]
            .charged_self
            .add_checked(resource, amount)?;
        Ok(())
    }

    /// Working availability for `id` (excludes ancestor limits and the root recovery reserve).
    pub fn available(&self, id: TaskId, resource: Resource) -> Result<u64, BudgetError> {
        let _ = self.require_index(id)?;
        let mut minimum = u64::MAX;
        let mut cursor = Some(id);
        let mut steps = 0usize;
        while let Some(task_id) = cursor {
            let index = self.index_of(task_id).ok_or(BudgetError::TaskNotAlive)?;
            let task = &self.tasks[index];
            let used = task
                .reserved_self
                .get(resource)
                .checked_add(task.charged_self.get(resource))
                .and_then(|v| v.checked_add(task.reserved_subtree.get(resource)))
                .and_then(|v| v.checked_add(task.charged_subtree.get(resource)))
                .ok_or(BudgetError::ArithmeticOverflow)?;
            let protected = if task_id == self.root {
                self.recovery.get(resource)
            } else {
                0
            };
            let available = task
                .limits
                .get(resource)
                .saturating_sub(used)
                .saturating_sub(protected);
            if available < minimum {
                minimum = available;
            }
            cursor = task.parent;
            steps += 1;
            if steps > MAX_TASKS {
                return Err(BudgetError::ReconciliationMismatch);
            }
        }
        Ok(minimum)
    }

    /// Create a child task whose per-resource limits do not exceed its parent's limits.
    pub fn create_task(
        &mut self,
        parent: TaskId,
        limits: Amounts,
        priority: Priority,
    ) -> Result<TaskId, BudgetError> {
        let parent_task = *self.task(parent)?;
        for resource in Resource::ALL {
            if limits.get(resource) > parent_task.limits.get(resource) {
                return Err(BudgetError::LimitExceedsParent);
            }
        }
        let Some(slot) = self.tasks.iter().position(|task| !task.used) else {
            return Err(BudgetError::TaskCapacityExceeded);
        };
        let id_u32 = self.next_task_id;
        let Ok(id) = u16::try_from(id_u32) else {
            return Err(BudgetError::TaskCapacityExceeded);
        };
        self.next_task_id = id_u32.saturating_add(1);
        self.tasks[slot] = Task {
            used: true,
            id,
            parent: Some(parent),
            limits,
            priority,
            runnable: true,
            ..empty_task()
        };
        Ok(id)
    }

    pub fn task_view(&self, id: TaskId) -> Option<TaskView> {
        let index = self.index_of(id)?;
        let task = self.tasks[index];
        Some(TaskView {
            id: task.id,
            parent: task.parent,
            limits: task.limits,
            reserved_self: task.reserved_self,
            charged_self: task.charged_self,
            reserved_subtree: task.reserved_subtree,
            charged_subtree: task.charged_subtree,
            priority: task.priority,
            runnable: task.runnable,
            paused: task.paused,
            owned_shared_bytes: task.owned_shared,
            borrowed_shared_bytes: task.borrowed_shared,
        })
    }

    pub fn shared_view(&self, id: SharedId) -> Option<SharedView> {
        let object = self
            .shared
            .iter()
            .find(|object| object.used && object.id == id)?;
        Some(SharedView {
            id: object.id,
            bytes: object.bytes,
            charge_owner: object.charge_owner,
            holder_count: object.holder_count,
        })
    }

    /// Reserve `amount` atomically along the task's full ancestor chain.
    pub fn reserve(
        &mut self,
        task: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        Self::require_amount(amount)?;
        self.check_available(task, resource, amount)?;
        self.add_self_reserved(task, resource, amount)
    }

    /// Convert part of a task's own reservation into direct spend.
    pub fn consume_reservation(
        &mut self,
        task: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        Self::require_amount(amount)?;
        self.consume_reserved(task, resource, amount)
    }

    /// Release unused reservation back to the task and ancestors.
    pub fn release_reservation(
        &mut self,
        task: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        Self::require_amount(amount)?;
        self.sub_self_reserved(task, resource, amount)
    }

    /// Charge `amount` directly after checking the full ancestor chain.
    pub fn charge(
        &mut self,
        task: TaskId,
        resource: Resource,
        amount: u64,
    ) -> Result<(), BudgetError> {
        Self::require_amount(amount)?;
        self.check_available(task, resource, amount)?;
        self.add_self_charged(task, resource, amount)
    }

    pub fn allocate_private(&mut self, task: TaskId, bytes: u64) -> Result<(), BudgetError> {
        self.charge(task, Resource::Memory, bytes)
    }

    pub fn free_private(&mut self, task: TaskId, bytes: u64) -> Result<(), BudgetError> {
        Self::require_amount(bytes)?;
        let index = self.require_index(task)?;
        let private = self.tasks[index]
            .charged_self
            .memory
            .checked_sub(self.tasks[index].owned_shared)
            .ok_or(BudgetError::InsufficientCharged)?;
        if bytes > private {
            return Err(BudgetError::InsufficientCharged);
        }
        self.sub_self_charged(task, Resource::Memory, bytes)
    }

    pub fn allocate_pinned(&mut self, task: TaskId, bytes: u64) -> Result<(), BudgetError> {
        self.charge(task, Resource::Pinned, bytes)
    }

    pub fn free_pinned(&mut self, task: TaskId, bytes: u64) -> Result<(), BudgetError> {
        Self::require_amount(bytes)?;
        self.sub_self_charged(task, Resource::Pinned, bytes)
    }

    /// Allocate a shared memory object charged once to `owner`.
    pub fn allocate_shared(&mut self, owner: TaskId, bytes: u64) -> Result<SharedId, BudgetError> {
        Self::require_amount(bytes)?;
        let _ = self.require_index(owner)?;
        if self
            .shared
            .iter()
            .any(|object| object.used && object.id >= self.next_shared_id)
        {
            return Err(BudgetError::ReconciliationMismatch);
        }
        let Some(slot) = self.shared.iter().position(|object| !object.used) else {
            return Err(BudgetError::SharedCapacityExceeded);
        };
        self.check_available(owner, Resource::Memory, bytes)?;
        let id = self.next_shared_id;
        self.next_shared_id = id.checked_add(1).ok_or(BudgetError::ArithmeticOverflow)?;
        self.add_self_charged(owner, Resource::Memory, bytes)?;
        let owner_index = self.require_index(owner)?;
        self.tasks[owner_index].owned_shared = self.tasks[owner_index]
            .owned_shared
            .checked_add(bytes)
            .ok_or(BudgetError::ArithmeticOverflow)?;
        self.tasks[owner_index].borrowed_shared = self.tasks[owner_index]
            .borrowed_shared
            .checked_add(bytes)
            .ok_or(BudgetError::ArithmeticOverflow)?;
        let mut holders = [0u16; MAX_SHARED_HOLDERS];
        holders[0] = owner;
        self.shared[slot] = SharedObject {
            used: true,
            id,
            bytes,
            charge_owner: owner,
            holders,
            holder_count: 1,
        };
        Ok(id)
    }

    fn shared_index(&self, id: SharedId) -> Option<usize> {
        self.shared
            .iter()
            .position(|object| object.used && object.id == id)
    }

    /// Map an existing shared object into another live task without double charging.
    pub fn map_shared(&mut self, task: TaskId, id: SharedId) -> Result<(), BudgetError> {
        let task_index = self.require_index(task)?;
        let shared_index = self.shared_index(id).ok_or(BudgetError::SharedNotFound)?;
        if self.shared[shared_index].holder_count >= MAX_SHARED_HOLDERS {
            return Err(BudgetError::SharedHolderLimit);
        }
        let mut index = 0usize;
        while index < self.shared[shared_index].holder_count {
            if self.shared[shared_index].holders[index] == task {
                return Err(BudgetError::SharedAlreadyHeld);
            }
            index += 1;
        }
        let bytes = self.shared[shared_index].bytes;
        let count = self.shared[shared_index].holder_count;
        self.shared[shared_index].holders[count] = task;
        self.shared[shared_index].holder_count += 1;
        self.tasks[task_index].borrowed_shared = self.tasks[task_index]
            .borrowed_shared
            .checked_add(bytes)
            .ok_or(BudgetError::ArithmeticOverflow)?;
        Ok(())
    }

    fn remove_holder(&mut self, shared_index: usize, task: TaskId) -> Result<(), BudgetError> {
        let object = self.shared[shared_index];
        let mut found = None;
        let mut index = 0usize;
        while index < object.holder_count {
            if object.holders[index] == task {
                found = Some(index);
                break;
            }
            index += 1;
        }
        let Some(position) = found else {
            return Err(BudgetError::SharedNotHeld);
        };
        let count = self.shared[shared_index].holder_count;
        let mut shift = position + 1;
        while shift < count {
            self.shared[shared_index].holders[shift - 1] = self.shared[shared_index].holders[shift];
            shift += 1;
        }
        self.shared[shared_index].holder_count = count - 1;
        if let Some(task_index) = self.index_of(task) {
            let updated = self.tasks[task_index]
                .borrowed_shared
                .checked_sub(object.bytes)
                .ok_or(BudgetError::AccountingUnderflow)?;
            self.tasks[task_index].borrowed_shared = updated;
        }
        Ok(())
    }

    /// Remove a holder; when the last holder leaves, refund the single charge.
    pub fn unmap_shared(
        &mut self,
        task: TaskId,
        id: SharedId,
    ) -> Result<SharedRelease, BudgetError> {
        let shared_index = self.shared_index(id).ok_or(BudgetError::SharedNotFound)?;
        if self.index_of(task).is_none() {
            return Err(BudgetError::TaskNotAlive);
        }
        self.remove_holder(shared_index, task)?;
        let remaining = self.shared[shared_index].holder_count;
        if remaining > 0 {
            return Ok(SharedRelease {
                freed_bytes: 0,
                remaining_holders: remaining,
            });
        }
        let object = self.shared[shared_index];
        let owner = object.charge_owner;
        let owner_index = self.require_index(owner)?;
        if self.tasks[owner_index].owned_shared < object.bytes {
            return Err(BudgetError::AccountingUnderflow);
        }
        self.tasks[owner_index].owned_shared -= object.bytes;
        self.sub_self_charged(owner, Resource::Memory, object.bytes)?;
        self.shared[shared_index] = empty_shared();
        Ok(SharedRelease {
            freed_bytes: object.bytes,
            remaining_holders: 0,
        })
    }

    /// Add a rebuildable cache entry charged to the Cache resource.
    pub fn add_cache(
        &mut self,
        task: TaskId,
        bytes: u64,
        last_used: u64,
    ) -> Result<CacheId, BudgetError> {
        Self::require_amount(bytes)?;
        let _ = self.require_index(task)?;
        if self
            .cache
            .iter()
            .any(|entry| entry.used && entry.id >= self.next_cache_id)
        {
            return Err(BudgetError::ReconciliationMismatch);
        }
        let Some(slot) = self.cache.iter().position(|entry| !entry.used) else {
            return Err(BudgetError::CacheCapacityExceeded);
        };
        self.check_available(task, Resource::Cache, bytes)?;
        let id = self.next_cache_id;
        self.next_cache_id = id.checked_add(1).ok_or(BudgetError::ArithmeticOverflow)?;
        self.add_self_charged(task, Resource::Cache, bytes)?;
        self.cache[slot] = CacheEntry {
            used: true,
            id,
            task,
            bytes,
            last_used,
        };
        Ok(id)
    }

    pub fn touch_cache(
        &mut self,
        task: TaskId,
        id: CacheId,
        last_used: u64,
    ) -> Result<(), BudgetError> {
        let Some(entry) = self
            .cache
            .iter_mut()
            .find(|entry| entry.used && entry.id == id)
        else {
            return Err(BudgetError::CacheNotFound);
        };
        if entry.task != task {
            return Err(BudgetError::CacheWrongOwner);
        }
        entry.last_used = last_used;
        Ok(())
    }

    fn remove_cache_slot(&mut self, slot: usize) -> Result<u64, BudgetError> {
        let entry = self.cache[slot];
        self.sub_self_charged(entry.task, Resource::Cache, entry.bytes)?;
        self.cache[slot] = empty_cache();
        Ok(entry.bytes)
    }

    pub fn free_cache(&mut self, task: TaskId, id: CacheId) -> Result<u64, BudgetError> {
        let Some(slot) = self
            .cache
            .iter()
            .position(|entry| entry.used && entry.id == id)
        else {
            return Err(BudgetError::CacheNotFound);
        };
        if self.cache[slot].task != task {
            return Err(BudgetError::CacheWrongOwner);
        }
        self.remove_cache_slot(slot)
    }

    pub fn set_priority(&mut self, task: TaskId, priority: Priority) -> Result<(), BudgetError> {
        let index = self.require_index(task)?;
        self.tasks[index].priority = priority;
        Ok(())
    }

    pub fn set_runnable(&mut self, task: TaskId, runnable: bool) -> Result<(), BudgetError> {
        let index = self.require_index(task)?;
        self.tasks[index].runnable = runnable;
        Ok(())
    }

    fn effective_priority(&self, task: TaskId) -> Result<Priority, BudgetError> {
        let index = self.require_index(task)?;
        let mut best = self.tasks[index].priority;
        let mut offset = 0usize;
        while offset < MAX_DONATIONS {
            let donation = self.donations[offset];
            if donation.used
                && donation.recipient == task
                && donation.remaining > 0
                && donation.priority > best
            {
                best = donation.priority;
            }
            offset += 1;
        }
        Ok(best)
    }

    pub fn effective_priority_of(&self, task: TaskId) -> Result<Priority, BudgetError> {
        self.effective_priority(task)
    }

    /// Deterministic priority scheduler with round-robin tie breaking.
    pub fn pick_next_runnable(&mut self) -> Option<ScheduleView> {
        let mut best: Option<(usize, Priority, Priority, bool)> = None;
        let mut offset = 1usize;
        while offset <= MAX_TASKS {
            let slot = (self.scheduler_cursor + offset) % MAX_TASKS;
            let task = self.tasks[slot];
            if task.used && task.runnable && !task.paused {
                let Ok(effective) = self.effective_priority(task.id) else {
                    offset += 1;
                    continue;
                };
                let boosted = effective > task.priority;
                let replace = match best {
                    None => true,
                    Some((_, _, best_effective, _)) => effective > best_effective,
                };
                if replace {
                    best = Some((slot, task.priority, effective, boosted));
                }
            }
            offset += 1;
        }
        if let Some((slot, base_priority, effective_priority, boosted)) = best {
            self.scheduler_cursor = slot;
            Some(ScheduleView {
                task: self.tasks[slot].id,
                base_priority,
                effective_priority,
                boosted_by_donation: boosted,
            })
        } else {
            None
        }
    }

    fn incoming_donation_depth(&self, task: TaskId) -> u8 {
        let mut depth = 0u8;
        let mut index = 0usize;
        while index < MAX_DONATIONS {
            let donation = self.donations[index];
            if donation.used
                && donation.recipient == task
                && donation.remaining > 0
                && donation.depth > depth
            {
                depth = donation.depth;
            }
            index += 1;
        }
        depth
    }

    /// Donate donor CPU ticks to a synchronous recipient call, carrying donor priority.
    pub fn donate_cpu(
        &mut self,
        donor: TaskId,
        recipient: TaskId,
        ticks: u64,
    ) -> Result<DonationId, BudgetError> {
        Self::require_amount(ticks)?;
        if donor == recipient {
            return Err(BudgetError::InvalidDonationParticipant);
        }
        let _ = self.require_index(donor)?;
        let _ = self.require_index(recipient)?;
        let depth = self
            .incoming_donation_depth(donor)
            .checked_add(1)
            .ok_or(BudgetError::ArithmeticOverflow)?;
        if depth > MAX_DONATION_DEPTH {
            return Err(BudgetError::DonationDepthExceeded);
        }
        let Some(slot) = self.donations.iter().position(|donation| !donation.used) else {
            return Err(BudgetError::DonationCapacityExceeded);
        };
        let donor_priority = self.effective_priority(donor)?;
        self.check_available(donor, Resource::Cpu, ticks)?;
        let id = self.next_donation_id;
        self.next_donation_id = id.checked_add(1).ok_or(BudgetError::ArithmeticOverflow)?;
        self.add_self_reserved(donor, Resource::Cpu, ticks)?;
        self.donations[slot] = Donation {
            used: true,
            id,
            donor,
            recipient,
            remaining: ticks,
            priority: donor_priority,
            depth,
        };
        Ok(id)
    }

    pub fn cancel_donation(&mut self, id: DonationId) -> Result<u64, BudgetError> {
        let Some(slot) = self
            .donations
            .iter()
            .position(|donation| donation.used && donation.id == id)
        else {
            return Err(BudgetError::DonationNotFound);
        };
        let donation = self.donations[slot];
        self.donations[slot] = empty_donation();
        self.sub_self_reserved(donation.donor, Resource::Cpu, donation.remaining)?;
        Ok(donation.remaining)
    }

    /// Return every unused donation from `donor` to `recipient`.
    pub fn finish_call(&mut self, donor: TaskId, recipient: TaskId) -> Result<u64, BudgetError> {
        let mut returned = 0u64;
        let mut index = 0usize;
        while index < MAX_DONATIONS {
            let donation = self.donations[index];
            if donation.used && donation.donor == donor && donation.recipient == recipient {
                self.donations[index] = empty_donation();
                self.sub_self_reserved(donor, Resource::Cpu, donation.remaining)?;
                returned = returned
                    .checked_add(donation.remaining)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
            }
            index += 1;
        }
        Ok(returned)
    }

    /// Charge CPU ticks to `task`, consuming active donations first so donors are charged.
    pub fn charge_cpu(&mut self, task: TaskId, ticks: u64) -> Result<CpuCharge, BudgetError> {
        Self::require_amount(ticks)?;
        let _ = self.require_index(task)?;
        let mut covered = 0u64;
        let mut donor_tasks = 0u16;
        let mut index = 0usize;
        while index < MAX_DONATIONS && covered < ticks {
            let donation = self.donations[index];
            if donation.used && donation.recipient == task && donation.remaining > 0 {
                let donor_index = self.require_index(donation.donor)?;
                if self.tasks[donor_index].reserved_self.cpu < donation.remaining {
                    return Err(BudgetError::InsufficientReserved);
                }
                let available_donation = donation.remaining.min(ticks - covered);
                covered += available_donation;
                donor_tasks = donor_tasks.saturating_add(1);
            }
            index += 1;
        }
        let direct = ticks - covered;
        if direct > 0 {
            self.check_available(task, Resource::Cpu, direct)?;
        }
        let mut remaining_to_apply = ticks;
        let mut applied_donated = 0u64;
        let mut applied_donors = 0u16;
        let mut slot = 0usize;
        while slot < MAX_DONATIONS && remaining_to_apply > 0 {
            let donation = self.donations[slot];
            if donation.used && donation.recipient == task && donation.remaining > 0 {
                let use_ticks = donation.remaining.min(remaining_to_apply);
                self.consume_reserved(donation.donor, Resource::Cpu, use_ticks)?;
                self.donations[slot].remaining -= use_ticks;
                if self.donations[slot].remaining == 0 {
                    self.donations[slot] = empty_donation();
                }
                applied_donated += use_ticks;
                applied_donors = applied_donors.saturating_add(1);
                remaining_to_apply -= use_ticks;
            }
            slot += 1;
        }
        if remaining_to_apply > 0 {
            self.add_self_charged(task, Resource::Cpu, remaining_to_apply)?;
        }
        Ok(CpuCharge {
            requested: ticks,
            donated_ticks: applied_donated,
            direct_ticks: remaining_to_apply,
            donor_tasks: applied_donors,
        })
    }

    /// Reclaim rebuildable cache entries and pause background work under pressure.
    pub fn reclaim_under_pressure(
        &mut self,
        target_available: Amounts,
        _now: u64,
    ) -> Result<ReclaimReport, BudgetError> {
        let mut freed_bytes = 0u64;
        let mut evicted = 0u32;
        loop {
            let cache_available = self.available(self.root, Resource::Cache)?;
            if cache_available >= target_available.cache {
                break;
            }
            let Some(slot) = self.select_cache_victim() else {
                break;
            };
            freed_bytes = freed_bytes
                .checked_add(self.remove_cache_slot(slot)?)
                .ok_or(BudgetError::ArithmeticOverflow)?;
            evicted += 1;
        }
        let mut work_available = Amounts::zero();
        let mut pressure_active = false;
        for resource in Resource::ALL {
            let available = self.available(self.root, resource)?;
            work_available.set(resource, available);
            if available < target_available.get(resource) {
                pressure_active = true;
            }
        }
        let mut paused_background = 0u32;
        if pressure_active {
            let mut index = 0usize;
            while index < MAX_TASKS {
                if self.tasks[index].used
                    && self.tasks[index].priority == Priority::Background
                    && !self.tasks[index].paused
                {
                    self.tasks[index].paused = true;
                    paused_background += 1;
                }
                index += 1;
            }
        }
        self.pressure_active = pressure_active;
        let recovery_preserved = self.recovery_preserved()?;
        Ok(ReclaimReport {
            evicted_cache_entries: evicted,
            freed_cache_bytes: freed_bytes,
            paused_background_tasks: paused_background,
            pinned_evicted_bytes: 0,
            pressure_active,
            recovery_preserved,
            work_available,
        })
    }

    fn select_cache_victim(&self) -> Option<usize> {
        let mut best: Option<(usize, u8, u64, CacheId)> = None;
        let mut index = 0usize;
        while index < MAX_CACHE_ENTRIES {
            let entry = self.cache[index];
            if entry.used {
                let Some(task_index) = self.index_of(entry.task) else {
                    index += 1;
                    continue;
                };
                let priority = self.tasks[task_index].priority;
                if priority == Priority::Recovery {
                    index += 1;
                    continue;
                }
                let candidate = (index, priority.level(), entry.last_used, entry.id);
                let replace = match best {
                    None => true,
                    Some((_, best_priority, best_used, best_id)) => {
                        candidate.1 < best_priority
                            || (candidate.1 == best_priority
                                && (candidate.2 < best_used
                                    || (candidate.2 == best_used && candidate.3 < best_id)))
                    }
                };
                if replace {
                    best = Some(candidate);
                }
            }
            index += 1;
        }
        best.map(|(slot, _, _, _)| slot)
    }

    /// Unpause background tasks after pressure is relieved.
    pub fn resume_paused_tasks(&mut self) -> Result<u32, BudgetError> {
        let mut resumed = 0u32;
        let mut index = 0usize;
        while index < MAX_TASKS {
            if self.tasks[index].used && self.tasks[index].paused {
                self.tasks[index].paused = false;
                resumed += 1;
            }
            index += 1;
        }
        self.pressure_active = false;
        Ok(resumed)
    }

    fn recovery_preserved(&self) -> Result<bool, BudgetError> {
        let root_index = self.require_index(self.root)?;
        let root = &self.tasks[root_index];
        for resource in Resource::ALL {
            let used = root
                .reserved_self
                .get(resource)
                .checked_add(root.charged_self.get(resource))
                .and_then(|v| v.checked_add(root.reserved_subtree.get(resource)))
                .and_then(|v| v.checked_add(root.charged_subtree.get(resource)))
                .ok_or(BudgetError::ArithmeticOverflow)?;
            let limit = root
                .limits
                .get(resource)
                .checked_sub(self.recovery.get(resource))
                .ok_or(BudgetError::RecoveryViolation)?;
            if used > limit {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn collect_subtree(
        &self,
        root_failed: TaskId,
    ) -> Result<([TaskId; MAX_TASKS], usize), BudgetError> {
        let _ = self.require_index(root_failed)?;
        let mut ids = [0u16; MAX_TASKS];
        let mut count = 1usize;
        ids[0] = root_failed;
        let mut changed = true;
        while changed {
            changed = false;
            let mut slot = 0usize;
            while slot < MAX_TASKS {
                let task = self.tasks[slot];
                if task.used {
                    let mut in_set = false;
                    let mut index = 0usize;
                    while index < count {
                        if ids[index] == task.id {
                            in_set = true;
                            break;
                        }
                        index += 1;
                    }
                    if !in_set && let Some(parent) = task.parent {
                        let mut parent_in_set = false;
                        let mut index = 0usize;
                        while index < count {
                            if ids[index] == parent {
                                parent_in_set = true;
                                break;
                            }
                            index += 1;
                        }
                        if parent_in_set {
                            if count >= MAX_TASKS {
                                return Err(BudgetError::ReconciliationMismatch);
                            }
                            ids[count] = task.id;
                            count += 1;
                            changed = true;
                        }
                    }
                }
                slot += 1;
            }
        }
        Ok((ids, count))
    }

    fn contains_id(ids: &[TaskId], count: usize, id: TaskId) -> bool {
        let mut index = 0usize;
        while index < count {
            if ids[index] == id {
                return true;
            }
            index += 1;
        }
        false
    }

    /// Fail a task subtree: cancel donations, release reservations, reclaim disposable
    /// resources, keep surviving shared charges once (transferring ownership to the live
    /// parent), preserve non-recoverable CPU spend on the parent, and free task slots.
    pub fn fail_task(&mut self, task: TaskId) -> Result<FailureReport, BudgetError> {
        if task == self.root {
            return Err(BudgetError::CannotFailRoot);
        }
        let (ids, count) = self.collect_subtree(task)?;
        let failed_task = *self.task(task)?;
        let adopt_parent = failed_task.parent.ok_or(BudgetError::InvalidTask)?;
        let adopt_index = self.require_index(adopt_parent)?;

        let mut report = FailureReport {
            failed_tasks: count as u32,
            released_reservations: Amounts::zero(),
            canceled_donations: 0,
            returned_donation_ticks: 0,
            reclaimed_private_bytes: 0,
            reclaimed_pinned_bytes: 0,
            reclaimed_cache_bytes: 0,
            reclaimed_shared_bytes: 0,
            transferred_shared_bytes: 0,
            preserved_cpu_ticks: 0,
        };

        // Cancel donations touching any failed task and return unused donor reservation.
        let mut slot = 0usize;
        while slot < MAX_DONATIONS {
            let donation = self.donations[slot];
            if donation.used
                && (Self::contains_id(&ids, count, donation.donor)
                    || Self::contains_id(&ids, count, donation.recipient))
            {
                self.donations[slot] = empty_donation();
                self.sub_self_reserved(donation.donor, Resource::Cpu, donation.remaining)?;
                report.canceled_donations += 1;
                report.returned_donation_ticks += donation.remaining;
            }
            slot += 1;
        }

        // Release all remaining self reservations across failed tasks.
        let mut task_index = 0usize;
        while task_index < count {
            let id = ids[task_index];
            let task = *self.task(id)?;
            for resource in Resource::ALL {
                let amount = task.reserved_self.get(resource);
                if amount > 0 {
                    self.sub_self_reserved(id, resource, amount)?;
                    let current = report.released_reservations.get(resource);
                    report.released_reservations.set(resource, current + amount);
                }
            }
            task_index += 1;
        }

        // Reclaim cache entries owned by failed tasks.
        let mut cache_slot = 0usize;
        while cache_slot < MAX_CACHE_ENTRIES {
            let entry = self.cache[cache_slot];
            if entry.used && Self::contains_id(&ids, count, entry.task) {
                let bytes = self.remove_cache_slot(cache_slot)?;
                report.reclaimed_cache_bytes += bytes;
            }
            cache_slot += 1;
        }

        // Release failed holders and settle shared-object charges.
        let mut shared_slot = 0usize;
        while shared_slot < MAX_SHARED_OBJECTS {
            let object = self.shared[shared_slot];
            if object.used {
                let mut holder_index = 0usize;
                while holder_index < self.shared[shared_slot].holder_count {
                    let holder = self.shared[shared_slot].holders[holder_index];
                    if Self::contains_id(&ids, count, holder) {
                        self.remove_holder(shared_slot, holder)?;
                    } else {
                        holder_index += 1;
                    }
                }
                let remaining = self.shared[shared_slot].holder_count;
                let charge_owner = self.shared[shared_slot].charge_owner;
                if remaining == 0 {
                    let bytes = self.shared[shared_slot].bytes;
                    let owner_index = self.require_index(charge_owner)?;
                    if self.tasks[owner_index].owned_shared < bytes {
                        return Err(BudgetError::AccountingUnderflow);
                    }
                    self.tasks[owner_index].owned_shared -= bytes;
                    self.sub_self_charged(charge_owner, Resource::Memory, bytes)?;
                    self.shared[shared_slot] = empty_shared();
                    report.reclaimed_shared_bytes += bytes;
                } else if Self::contains_id(&ids, count, charge_owner) {
                    let bytes = self.shared[shared_slot].bytes;
                    self.transfer_charged_to_ancestor(
                        charge_owner,
                        adopt_parent,
                        Resource::Memory,
                        bytes,
                    )?;
                    let owner_index = self.require_index(charge_owner)?;
                    self.tasks[owner_index].owned_shared -= bytes;
                    self.tasks[adopt_index].owned_shared = self.tasks[adopt_index]
                        .owned_shared
                        .checked_add(bytes)
                        .ok_or(BudgetError::ArithmeticOverflow)?;
                    self.shared[shared_slot].charge_owner = adopt_parent;
                    self.transferred_shared_bytes_total += bytes;
                    report.transferred_shared_bytes += bytes;
                }
            }
            shared_slot += 1;
        }

        // Reclaim private memory and pinned memory; transfer CPU spend to live parent.
        let mut crash_index = 0usize;
        while crash_index < count {
            let id = ids[crash_index];
            let task = *self.task(id)?;
            let private_bytes = task
                .charged_self
                .memory
                .checked_sub(task.owned_shared)
                .ok_or(BudgetError::AccountingUnderflow)?;
            if private_bytes > 0 {
                self.sub_self_charged(id, Resource::Memory, private_bytes)?;
                report.reclaimed_private_bytes += private_bytes;
            }
            let pinned_bytes = task.charged_self.pinned;
            if pinned_bytes > 0 {
                self.sub_self_charged(id, Resource::Pinned, pinned_bytes)?;
                report.reclaimed_pinned_bytes += pinned_bytes;
            }
            let cpu_ticks = task.charged_self.cpu;
            if cpu_ticks > 0 {
                self.transfer_charged_to_ancestor(id, adopt_parent, Resource::Cpu, cpu_ticks)?;
                self.preserved_cpu_ticks_total += cpu_ticks;
                report.preserved_cpu_ticks += cpu_ticks;
            }
            crash_index += 1;
        }

        // Zero and free failed task slots.
        let mut clear_index = 0usize;
        while clear_index < count {
            let id = ids[clear_index];
            let index = self.require_index(id)?;
            self.tasks[index] = empty_task();
            clear_index += 1;
        }
        self.failed_tasks_reclaimed += count as u64;
        let _ = self.reconcile()?;
        Ok(report)
    }

    /// Reconcile tree totals, shared uniqueness, cache entries, donations, and recovery.
    pub fn reconcile(&self) -> Result<Reconciliation, BudgetError> {
        let root_index = self.require_index(self.root)?;
        if self.tasks[root_index].parent.is_some() {
            return Err(BudgetError::ReconciliationMismatch);
        }
        let mut active_tasks = 0usize;
        let mut sum_self_charged = Amounts::zero();
        let mut sum_self_reserved = Amounts::zero();
        let mut task_index = 0usize;
        while task_index < MAX_TASKS {
            let task = self.tasks[task_index];
            if task.used {
                active_tasks += 1;
                let mut steps = 0usize;
                let mut cursor = task.parent;
                let mut reached_root = task.id == self.root;
                while let Some(parent_id) = cursor {
                    let parent_index = self
                        .index_of(parent_id)
                        .ok_or(BudgetError::ReconciliationMismatch)?;
                    cursor = self.tasks[parent_index].parent;
                    steps += 1;
                    if steps > MAX_TASKS {
                        return Err(BudgetError::ReconciliationMismatch);
                    }
                    if parent_id == self.root {
                        reached_root = true;
                        break;
                    }
                }
                if !reached_root {
                    return Err(BudgetError::ReconciliationMismatch);
                }
                for resource in Resource::ALL {
                    let next_charged = sum_self_charged
                        .get(resource)
                        .checked_add(task.charged_self.get(resource))
                        .ok_or(BudgetError::ArithmeticOverflow)?;
                    sum_self_charged.set(resource, next_charged);
                    let next_reserved = sum_self_reserved
                        .get(resource)
                        .checked_add(task.reserved_self.get(resource))
                        .ok_or(BudgetError::ArithmeticOverflow)?;
                    sum_self_reserved.set(resource, next_reserved);
                }
                // Verify subtree rollup equals the sum of direct children's totals.
                let mut expected_charged = Amounts::zero();
                let mut expected_reserved = Amounts::zero();
                let mut child_index = 0usize;
                while child_index < MAX_TASKS {
                    let child = self.tasks[child_index];
                    if child.used && child.parent == Some(task.id) {
                        for resource in Resource::ALL {
                            let child_total_charged = child
                                .charged_self
                                .get(resource)
                                .checked_add(child.charged_subtree.get(resource))
                                .ok_or(BudgetError::ArithmeticOverflow)?;
                            let child_total_reserved = child
                                .reserved_self
                                .get(resource)
                                .checked_add(child.reserved_subtree.get(resource))
                                .ok_or(BudgetError::ArithmeticOverflow)?;
                            expected_charged.add_checked(resource, child_total_charged)?;
                            expected_reserved.add_checked(resource, child_total_reserved)?;
                        }
                    }
                    child_index += 1;
                }
                if expected_charged != task.charged_subtree
                    || expected_reserved != task.reserved_subtree
                {
                    return Err(BudgetError::ReconciliationMismatch);
                }
            }
            task_index += 1;
        }
        let root = self.tasks[root_index];
        let mut root_charged = Amounts::zero();
        let mut root_reserved = Amounts::zero();
        for resource in Resource::ALL {
            let charged_total = root
                .charged_self
                .get(resource)
                .checked_add(root.charged_subtree.get(resource))
                .ok_or(BudgetError::ArithmeticOverflow)?;
            let reserved_total = root
                .reserved_self
                .get(resource)
                .checked_add(root.reserved_subtree.get(resource))
                .ok_or(BudgetError::ArithmeticOverflow)?;
            if charged_total != sum_self_charged.get(resource)
                || reserved_total != sum_self_reserved.get(resource)
            {
                return Err(BudgetError::ReconciliationMismatch);
            }
            root_charged.set(resource, charged_total);
            root_reserved.set(resource, reserved_total);
        }

        // Shared objects are unique charges with live holders and a live charge owner.
        let mut shared_unique = 0u64;
        let mut active_shared = 0usize;
        let mut owned_sum = 0u64;
        let mut borrowed_sum = 0u64;
        let mut shared_index = 0usize;
        while shared_index < MAX_SHARED_OBJECTS {
            let object = self.shared[shared_index];
            if object.used {
                active_shared += 1;
                if object.holder_count == 0 || object.holder_count > MAX_SHARED_HOLDERS {
                    return Err(BudgetError::ReconciliationMismatch);
                }
                let _ = self
                    .require_index(object.charge_owner)
                    .map_err(|_| BudgetError::ReconciliationMismatch)?;
                shared_unique = shared_unique
                    .checked_add(object.bytes)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
                owned_sum = owned_sum
                    .checked_add(object.bytes)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
                let mut holder_index = 0usize;
                while holder_index < object.holder_count {
                    let holder = object.holders[holder_index];
                    let _ = self
                        .require_index(holder)
                        .map_err(|_| BudgetError::ReconciliationMismatch)?;
                    let mut duplicate = 0usize;
                    while duplicate < holder_index {
                        if object.holders[duplicate] == holder {
                            return Err(BudgetError::ReconciliationMismatch);
                        }
                        duplicate += 1;
                    }
                    borrowed_sum = borrowed_sum
                        .checked_add(object.bytes)
                        .ok_or(BudgetError::ArithmeticOverflow)?;
                    holder_index += 1;
                }
            }
            shared_index += 1;
        }
        let mut owned_by_task = 0u64;
        let mut borrowed_by_task = 0u64;
        task_index = 0;
        while task_index < MAX_TASKS {
            let task = self.tasks[task_index];
            if task.used {
                if task.charged_self.memory < task.owned_shared {
                    return Err(BudgetError::ReconciliationMismatch);
                }
                owned_by_task = owned_by_task
                    .checked_add(task.owned_shared)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
                borrowed_by_task = borrowed_by_task
                    .checked_add(task.borrowed_shared)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
            }
            task_index += 1;
        }
        if owned_by_task != owned_sum || borrowed_by_task != borrowed_sum {
            return Err(BudgetError::ReconciliationMismatch);
        }

        // Cache charges exactly equal live cache entries per task.
        let mut active_cache = 0usize;
        let mut cache_bytes = 0u64;
        let mut cache_slot = 0usize;
        while cache_slot < MAX_CACHE_ENTRIES {
            let entry = self.cache[cache_slot];
            if entry.used {
                active_cache += 1;
                let _ = self
                    .require_index(entry.task)
                    .map_err(|_| BudgetError::ReconciliationMismatch)?;
                cache_bytes = cache_bytes
                    .checked_add(entry.bytes)
                    .ok_or(BudgetError::ArithmeticOverflow)?;
            }
            cache_slot += 1;
        }
        if cache_bytes != root_charged.cache {
            return Err(BudgetError::ReconciliationMismatch);
        }
        task_index = 0;
        while task_index < MAX_TASKS {
            let task = self.tasks[task_index];
            if task.used {
                let mut owned_cache = 0u64;
                let mut slot = 0usize;
                while slot < MAX_CACHE_ENTRIES {
                    let entry = self.cache[slot];
                    if entry.used && entry.task == task.id {
                        owned_cache += entry.bytes;
                    }
                    slot += 1;
                }
                if owned_cache != task.charged_self.cache {
                    return Err(BudgetError::ReconciliationMismatch);
                }
            }
            task_index += 1;
        }

        // Donations reference live tasks, bounded depth, and are backed by donor reservations.
        let mut active_donations = 0usize;
        let mut donation_index = 0usize;
        while donation_index < MAX_DONATIONS {
            let donation = self.donations[donation_index];
            if donation.used {
                active_donations += 1;
                if donation.depth == 0
                    || donation.depth > MAX_DONATION_DEPTH
                    || donation.remaining == 0
                {
                    return Err(BudgetError::ReconciliationMismatch);
                }
                let donor = self
                    .task(donation.donor)
                    .map_err(|_| BudgetError::ReconciliationMismatch)?;
                let _ = self
                    .task(donation.recipient)
                    .map_err(|_| BudgetError::ReconciliationMismatch)?;
                let mut backed = 0u64;
                let mut offset = 0usize;
                while offset < MAX_DONATIONS {
                    let candidate = self.donations[offset];
                    if candidate.used && candidate.donor == donation.donor {
                        backed = backed
                            .checked_add(candidate.remaining)
                            .ok_or(BudgetError::ArithmeticOverflow)?;
                    }
                    offset += 1;
                }
                if backed > donor.reserved_self.cpu {
                    return Err(BudgetError::ReconciliationMismatch);
                }
            }
            donation_index += 1;
        }

        let recovery_preserved = self.recovery_preserved()?;
        if !recovery_preserved {
            return Err(BudgetError::RecoveryViolation);
        }
        let private_memory_bytes = root_charged
            .memory
            .checked_sub(shared_unique)
            .ok_or(BudgetError::ReconciliationMismatch)?;
        Ok(Reconciliation {
            root_charged,
            root_reserved,
            private_memory_bytes,
            shared_unique_bytes: shared_unique,
            pinned_bytes: root_charged.pinned,
            cache_bytes,
            active_tasks,
            active_shared_objects: active_shared,
            active_cache_entries: active_cache,
            active_donations,
            recovery: self.recovery,
            recovery_preserved,
            failed_tasks_total: self.failed_tasks_reclaimed,
        })
    }
}
