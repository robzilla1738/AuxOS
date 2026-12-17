use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectKind {
    Memory,
    Endpoint,
    Notification,
    Task,
    Device,
    Budget,
}

impl ObjectKind {
    pub const ALL: [ObjectKind; 6] = [
        ObjectKind::Memory,
        ObjectKind::Endpoint,
        ObjectKind::Notification,
        ObjectKind::Task,
        ObjectKind::Device,
        ObjectKind::Budget,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ObjectKind::Memory => "Memory",
            ObjectKind::Endpoint => "Endpoint",
            ObjectKind::Notification => "Notification",
            ObjectKind::Task => "Task",
            ObjectKind::Device => "Device",
            ObjectKind::Budget => "Budget",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Memory" => Some(ObjectKind::Memory),
            "Endpoint" => Some(ObjectKind::Endpoint),
            "Notification" => Some(ObjectKind::Notification),
            "Task" => Some(ObjectKind::Task),
            "Device" => Some(ObjectKind::Device),
            "Budget" => Some(ObjectKind::Budget),
            _ => None,
        }
    }

    pub const fn tag(self) -> u8 {
        match self {
            ObjectKind::Memory => 0,
            ObjectKind::Endpoint => 1,
            ObjectKind::Notification => 2,
            ObjectKind::Task => 3,
            ObjectKind::Device => 4,
            ObjectKind::Budget => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    pub fn names(self) -> Vec<&'static str> {
        const TABLE: [(Rights, &str); 8] = [
            (Rights::READ, "READ"),
            (Rights::WRITE, "WRITE"),
            (Rights::EXECUTE, "EXECUTE"),
            (Rights::DERIVE, "DERIVE"),
            (Rights::TRANSFER, "TRANSFER"),
            (Rights::REVOKE, "REVOKE"),
            (Rights::SIGNAL, "SIGNAL"),
            (Rights::MANAGE, "MANAGE"),
        ];
        let mut out = Vec::new();
        for (bit, name) in TABLE {
            if self.contains(bit) {
                out.push(name);
            }
        }
        out
    }
}

impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.names();
        if names.is_empty() {
            return f.write_str("NONE");
        }
        for (i, name) in names.iter().enumerate() {
            if i > 0 {
                f.write_str("|")?;
            }
            f.write_str(name)?;
        }
        Ok(())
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
    pub fn validate(&self) -> Result<(), ModelError> {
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
            TransferMode::Copy => "Copy",
            TransferMode::Move => "Move",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Copy" => Some(TransferMode::Copy),
            "Move" => Some(TransferMode::Move),
            _ => None,
        }
    }

    pub const fn tag(self) -> u8 {
        match self {
            TransferMode::Copy => 0,
            TransferMode::Move => 1,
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
            ModelError::InvalidBounds => "InvalidBounds",
            ModelError::TaskNotFound => "TaskNotFound",
            ModelError::TaskNotAlive => "TaskNotAlive",
            ModelError::TaskNotDying => "TaskNotDying",
            ModelError::TaskLimitReached => "TaskLimitReached",
            ModelError::ObjectLimitReached => "ObjectLimitReached",
            ModelError::GrantLimitReached => "GrantLimitReached",
            ModelError::SlotOutOfRange => "SlotOutOfRange",
            ModelError::SlotEmpty => "SlotEmpty",
            ModelError::SlotRetired => "SlotRetired",
            ModelError::SlotsFull => "SlotsFull",
            ModelError::ReceiverSlotsFull => "ReceiverSlotsFull",
            ModelError::HandleInFlight => "HandleInFlight",
            ModelError::StaleGeneration => "StaleGeneration",
            ModelError::GrantRevoked => "GrantRevoked",
            ModelError::MissingRights => "MissingRights",
            ModelError::RightsEscalation => "RightsEscalation",
            ModelError::EmptyRightsRequested => "EmptyRightsRequested",
            ModelError::DelegationDepthExceeded => "DelegationDepthExceeded",
            ModelError::WrongObjectKind => "WrongObjectKind",
            ModelError::NotEndpointOwner => "NotEndpointOwner",
            ModelError::ReceiverDead => "ReceiverDead",
            ModelError::EndpointQueueFull => "EndpointQueueFull",
            ModelError::EndpointQueueEmpty => "EndpointQueueEmpty",
            ModelError::MessageNotFound => "MessageNotFound",
            ModelError::NotMessageSender => "NotMessageSender",
            ModelError::BudgetLimitExceedsParent => "BudgetLimitExceedsParent",
            ModelError::InsufficientBudget => "InsufficientBudget",
            ModelError::InsufficientReservedBudget => "InsufficientReservedBudget",
            ModelError::ZeroBudgetAmount => "ZeroBudgetAmount",
            ModelError::BudgetOverflow => "BudgetOverflow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "InvalidBounds" => Some(ModelError::InvalidBounds),
            "TaskNotFound" => Some(ModelError::TaskNotFound),
            "TaskNotAlive" => Some(ModelError::TaskNotAlive),
            "TaskNotDying" => Some(ModelError::TaskNotDying),
            "TaskLimitReached" => Some(ModelError::TaskLimitReached),
            "ObjectLimitReached" => Some(ModelError::ObjectLimitReached),
            "GrantLimitReached" => Some(ModelError::GrantLimitReached),
            "SlotOutOfRange" => Some(ModelError::SlotOutOfRange),
            "SlotEmpty" => Some(ModelError::SlotEmpty),
            "SlotRetired" => Some(ModelError::SlotRetired),
            "SlotsFull" => Some(ModelError::SlotsFull),
            "ReceiverSlotsFull" => Some(ModelError::ReceiverSlotsFull),
            "HandleInFlight" => Some(ModelError::HandleInFlight),
            "StaleGeneration" => Some(ModelError::StaleGeneration),
            "GrantRevoked" => Some(ModelError::GrantRevoked),
            "MissingRights" => Some(ModelError::MissingRights),
            "RightsEscalation" => Some(ModelError::RightsEscalation),
            "EmptyRightsRequested" => Some(ModelError::EmptyRightsRequested),
            "DelegationDepthExceeded" => Some(ModelError::DelegationDepthExceeded),
            "WrongObjectKind" => Some(ModelError::WrongObjectKind),
            "NotEndpointOwner" => Some(ModelError::NotEndpointOwner),
            "ReceiverDead" => Some(ModelError::ReceiverDead),
            "EndpointQueueFull" => Some(ModelError::EndpointQueueFull),
            "EndpointQueueEmpty" => Some(ModelError::EndpointQueueEmpty),
            "MessageNotFound" => Some(ModelError::MessageNotFound),
            "NotMessageSender" => Some(ModelError::NotMessageSender),
            "BudgetLimitExceedsParent" => Some(ModelError::BudgetLimitExceedsParent),
            "InsufficientBudget" => Some(ModelError::InsufficientBudget),
            "InsufficientReservedBudget" => Some(ModelError::InsufficientReservedBudget),
            "ZeroBudgetAmount" => Some(ModelError::ZeroBudgetAmount),
            "BudgetOverflow" => Some(ModelError::BudgetOverflow),
            _ => None,
        }
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InvariantId {
    I1MonotonicAttenuation,
    I2PostRevokeNonAdmission,
    I3SiblingIndependence,
    I4SlotGenerationSafety,
    I5AtomicTransferConservation,
    I6BudgetConservation,
    I7DepthAndCapacityBounds,
    I8ProcessDeathCleanup,
}

impl InvariantId {
    pub const fn code(self) -> &'static str {
        match self {
            InvariantId::I1MonotonicAttenuation => "I1",
            InvariantId::I2PostRevokeNonAdmission => "I2",
            InvariantId::I3SiblingIndependence => "I3",
            InvariantId::I4SlotGenerationSafety => "I4",
            InvariantId::I5AtomicTransferConservation => "I5",
            InvariantId::I6BudgetConservation => "I6",
            InvariantId::I7DepthAndCapacityBounds => "I7",
            InvariantId::I8ProcessDeathCleanup => "I8",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            InvariantId::I1MonotonicAttenuation => "Monotonic Attenuation",
            InvariantId::I2PostRevokeNonAdmission => "Post-Revoke Non-Admission",
            InvariantId::I3SiblingIndependence => "Sibling Independence",
            InvariantId::I4SlotGenerationSafety => "Slot Generation Safety",
            InvariantId::I5AtomicTransferConservation => "Atomic Transfer Conservation",
            InvariantId::I6BudgetConservation => "Budget Conservation",
            InvariantId::I7DepthAndCapacityBounds => "Depth & Capacity Bounds",
            InvariantId::I8ProcessDeathCleanup => "Process Death Cleanup",
        }
    }

    pub fn parse_code(s: &str) -> Option<Self> {
        match s {
            "I1" => Some(InvariantId::I1MonotonicAttenuation),
            "I2" => Some(InvariantId::I2PostRevokeNonAdmission),
            "I3" => Some(InvariantId::I3SiblingIndependence),
            "I4" => Some(InvariantId::I4SlotGenerationSafety),
            "I5" => Some(InvariantId::I5AtomicTransferConservation),
            "I6" => Some(InvariantId::I6BudgetConservation),
            "I7" => Some(InvariantId::I7DepthAndCapacityBounds),
            "I8" => Some(InvariantId::I8ProcessDeathCleanup),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub invariant: InvariantId,
    pub detail: String,
}
