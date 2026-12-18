//! Fixed-width authority and IPC wire types shared with the `SPEC` reference model.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotIndex(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevocationId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Handle {
    pub slot: SlotIndex,
    pub generation: Generation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Memory,
    Endpoint,
    Notification,
    Task,
    Device,
    Budget,
}

impl ObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "Memory",
            Self::Endpoint => "Endpoint",
            Self::Notification => "Notification",
            Self::Task => "Task",
            Self::Device => "Device",
            Self::Budget => "Budget",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXECUTE: Self = Self(1 << 2);
    pub const DERIVE: Self = Self(1 << 3);
    pub const TRANSFER: Self = Self(1 << 4);
    pub const REVOKE: Self = Self(1 << 5);
    pub const SIGNAL: Self = Self(1 << 6);
    pub const MANAGE: Self = Self(1 << 7);
    pub const ALL: Self = Self(0xFF);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0 & !superset.0) == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub max_tasks: u16,
    pub max_slots_per_task: u16,
    pub max_objects: u16,
    pub max_grants: u32,
    pub max_delegation_depth: u8,
    pub max_endpoint_queue: u16,
    pub max_generation: u16,
}

impl Bounds {
    pub const fn validate(&self) -> Result<(), ModelError> {
        if self.max_tasks == 0
            || self.max_slots_per_task == 0
            || self.max_objects == 0
            || self.max_grants == 0
            || self.max_endpoint_queue == 0
            || self.max_generation == 0
        {
            return Err(ModelError::InvalidBounds);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferMode {
    Copy,
    Move,
}

impl TransferMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "Copy",
            Self::Move => "Move",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapGrant {
    pub source: Handle,
    pub rights: Rights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    CreateTask {
        parent: TaskId,
        budget_limit: u64,
        bootstrap: Option<BootstrapGrant>,
    },
    KillTask {
        task: TaskId,
    },
    ReclaimTask {
        task: TaskId,
    },
    IssueRoot {
        target_task: TaskId,
        kind: ObjectKind,
        rights: Rights,
    },
    Derive {
        task: TaskId,
        source: Handle,
        new_rights: Rights,
    },
    Copy {
        task: TaskId,
        source: Handle,
    },
    Move {
        task: TaskId,
        source: Handle,
    },
    CloseHandle {
        task: TaskId,
        handle: Handle,
    },
    Send {
        sender: TaskId,
        endpoint: Handle,
        payload: Handle,
        mode: TransferMode,
    },
    Receive {
        receiver: TaskId,
        endpoint: Handle,
    },
    CancelSend {
        sender: TaskId,
        message_id: MessageId,
    },
    Admit {
        task: TaskId,
        handle: Handle,
        required: Rights,
        cost: u64,
    },
    Revoke {
        task: TaskId,
        handle: Handle,
    },
    ReclaimRevoked,
    ReserveBudget {
        task: TaskId,
        amount: u64,
    },
    SpendBudget {
        task: TaskId,
        amount: u64,
    },
    ReleaseBudget {
        task: TaskId,
        amount: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    TaskCreated {
        task: TaskId,
        bootstrap_handle: Option<Handle>,
        bootstrap_grant: Option<GrantId>,
    },
    TaskKilled {
        task: TaskId,
        rolled_back_messages: u32,
    },
    TaskReclaimed {
        task: TaskId,
        reclaimed_slots: u32,
        released_budget: u64,
    },
    RootIssued {
        object: ObjectId,
        grant: GrantId,
        handle: Handle,
    },
    Derived {
        grant: GrantId,
        handle: Handle,
    },
    Copied {
        grant: GrantId,
        handle: Handle,
    },
    Moved {
        grant: GrantId,
        new_handle: Handle,
    },
    HandleClosed {
        retired: bool,
    },
    TransferQueued {
        message_id: MessageId,
        reserved_slot: SlotIndex,
    },
    TransferReceived {
        message_id: MessageId,
        grant: GrantId,
        handle: Handle,
    },
    TransferRejectedRevoked {
        message_id: MessageId,
        grant: GrantId,
    },
    TransferCancelled {
        message_id: MessageId,
    },
    Admitted {
        object: ObjectId,
        grant: GrantId,
        spent: u64,
    },
    Revoked {
        receipt_id: RevocationId,
        root_grant: GrantId,
        epoch: Epoch,
    },
    RevocationsReclaimed {
        completed_receipts: u32,
        reclaimed_slots: u32,
        purged_messages: u32,
    },
    BudgetReserved {
        task: TaskId,
        reserved_self: u64,
    },
    BudgetSpent {
        task: TaskId,
        spent_self: u64,
    },
    BudgetReleased {
        task: TaskId,
        reserved_self: u64,
    },
}

/// Read-only view of a revocation receipt and its deferred reclamation progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationProgress {
    pub id: RevocationId,
    pub root_grant: GrantId,
    pub revoked_at: Epoch,
    pub reclaimed_at: Option<Epoch>,
    pub reclaimed_slots: u32,
    pub purged_messages: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelError {
    InvalidBounds,
    TaskNotFound,
    TaskNotAlive,
    TaskNotDying,
    TaskLimitReached,
    ObjectLimitReached,
    GrantLimitReached,
    SlotOutOfRange,
    SlotEmpty,
    SlotRetired,
    SlotsFull,
    ReceiverSlotsFull,
    HandleInFlight,
    StaleGeneration,
    GrantRevoked,
    MissingRights,
    RightsEscalation,
    EmptyRightsRequested,
    DelegationDepthExceeded,
    WrongObjectKind,
    NotEndpointOwner,
    ReceiverDead,
    EndpointQueueFull,
    EndpointQueueEmpty,
    MessageNotFound,
    NotMessageSender,
    BudgetLimitExceedsParent,
    InsufficientBudget,
    InsufficientReservedBudget,
    ZeroBudgetAmount,
    BudgetOverflow,
}

impl ModelError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidBounds => "InvalidBounds",
            Self::TaskNotFound => "TaskNotFound",
            Self::TaskNotAlive => "TaskNotAlive",
            Self::TaskNotDying => "TaskNotDying",
            Self::TaskLimitReached => "TaskLimitReached",
            Self::ObjectLimitReached => "ObjectLimitReached",
            Self::GrantLimitReached => "GrantLimitReached",
            Self::SlotOutOfRange => "SlotOutOfRange",
            Self::SlotEmpty => "SlotEmpty",
            Self::SlotRetired => "SlotRetired",
            Self::SlotsFull => "SlotsFull",
            Self::ReceiverSlotsFull => "ReceiverSlotsFull",
            Self::HandleInFlight => "HandleInFlight",
            Self::StaleGeneration => "StaleGeneration",
            Self::GrantRevoked => "GrantRevoked",
            Self::MissingRights => "MissingRights",
            Self::RightsEscalation => "RightsEscalation",
            Self::EmptyRightsRequested => "EmptyRightsRequested",
            Self::DelegationDepthExceeded => "DelegationDepthExceeded",
            Self::WrongObjectKind => "WrongObjectKind",
            Self::NotEndpointOwner => "NotEndpointOwner",
            Self::ReceiverDead => "ReceiverDead",
            Self::EndpointQueueFull => "EndpointQueueFull",
            Self::EndpointQueueEmpty => "EndpointQueueEmpty",
            Self::MessageNotFound => "MessageNotFound",
            Self::NotMessageSender => "NotMessageSender",
            Self::BudgetLimitExceedsParent => "BudgetLimitExceedsParent",
            Self::InsufficientBudget => "InsufficientBudget",
            Self::InsufficientReservedBudget => "InsufficientReservedBudget",
            Self::ZeroBudgetAmount => "ZeroBudgetAmount",
            Self::BudgetOverflow => "BudgetOverflow",
        }
    }
}
