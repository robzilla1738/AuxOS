//! AuxOS bootstrap service supervisor (`SERV`, Release 0).
//!
//! Distributes attenuated boot capabilities to bounded supervised services, drops
//! surplus supervisor root authority, enforces monotonic clock ordering, bounds service
//! queues, isolates restarts with generation-tagged handles, prevents restart storms,
//! and fails pending operations explicitly instead of silently reusing them.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_kernel_caps::Rights;

/// Maximum supervised services.
pub const MAX_SERVICES: usize = 8;
/// Maximum boot capabilities in the bootstrap manifest.
pub const MAX_BOOT_CAPABILITIES: usize = 16;
/// Maximum capability handles per service.
pub const MAX_CAPS_PER_SERVICE: usize = 4;
/// Maximum per-service request queue capacity.
pub const MAX_QUEUE_PER_SERVICE: usize = 4;
/// Maximum retained operation records (terminal records remain until reaped).
pub const MAX_OPERATIONS: usize = 32;

pub type ServiceId = u8;
pub type CapId = u16;
pub type OpId = u64;

/// Structured supervisor failures; all failed transitions leave state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorError {
    InvalidService,
    TooManyServices,
    TooManyBootCapabilities,
    InvalidConfiguration,
    MissingBootCapability,
    RightsEscalation,
    DuplicateCapability,
    ServiceNotRunning,
    QueueFull,
    OperationLimit,
    UnknownOperation,
    OperationMismatch,
    StaleOperation,
    OperationNotTerminal,
    MonotonicRegression,
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidService => "invalid_service",
            Self::TooManyServices => "too_many_services",
            Self::TooManyBootCapabilities => "too_many_boot_capabilities",
            Self::InvalidConfiguration => "invalid_configuration",
            Self::MissingBootCapability => "missing_boot_capability",
            Self::RightsEscalation => "rights_escalation",
            Self::DuplicateCapability => "duplicate_capability",
            Self::ServiceNotRunning => "service_not_running",
            Self::QueueFull => "queue_full",
            Self::OperationLimit => "operation_limit",
            Self::StaleOperation => "stale_operation",
            Self::UnknownOperation => "unknown_operation",
            Self::OperationMismatch => "operation_mismatch",
            Self::OperationNotTerminal => "operation_not_terminal",
            Self::MonotonicRegression => "monotonic_regression",
        };
        f.write_str(name)
    }
}

/// Restart budget policy for a supervised service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPolicy {
    pub max_restarts: u8,
    pub window_ticks: u64,
    pub backoff_ticks: u64,
}

/// Attenuated capability request in a service spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityRequest {
    pub cap: CapId,
    pub rights: Rights,
}

impl CapabilityRequest {
    pub const fn new(cap: CapId, rights: Rights) -> Self {
        Self { cap, rights }
    }
}

/// Service boot definition with bounded queue capacity and capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    pub id: ServiceId,
    pub policy: RestartPolicy,
    pub queue_capacity: u8,
    capabilities: [CapabilityRequest; MAX_CAPS_PER_SERVICE],
    capability_count: usize,
}

impl ServiceSpec {
    pub fn new(
        id: ServiceId,
        policy: RestartPolicy,
        queue_capacity: u8,
        capabilities: &[CapabilityRequest],
    ) -> Result<Self, SupervisorError> {
        if capabilities.len() > MAX_CAPS_PER_SERVICE {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if queue_capacity == 0 || usize::from(queue_capacity) > MAX_QUEUE_PER_SERVICE {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if policy.max_restarts > 0 && policy.window_ticks == 0 {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let mut entries = [CapabilityRequest::new(0, Rights::NONE); MAX_CAPS_PER_SERVICE];
        let mut index = 0usize;
        while index < capabilities.len() {
            entries[index] = capabilities[index];
            index += 1;
        }
        Ok(Self {
            id,
            policy,
            queue_capacity,
            capabilities: entries,
            capability_count: capabilities.len(),
        })
    }

    pub const fn capability_count(&self) -> usize {
        self.capability_count
    }
}

/// Boot capability grant template available to bootstrap distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCapability {
    pub cap: CapId,
    pub rights: Rights,
}

/// Process-local service capability handle (slot + instance generation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceHandle {
    pub slot: u8,
    pub generation: u32,
}

/// Reason a service permanently stopped or was quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartFailure {
    RestartStorm,
}

/// Bounded supervised service lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Running {
        generation: u32,
    },
    PendingRestart {
        generation: u32,
        not_before: u64,
    },
    Failed {
        generation: u32,
        reason: RestartFailure,
    },
}

/// Reason a pending operation did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationFailure {
    ServiceDied,
}

/// Supervisor-visible status for an operation, including explicit failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationStatus {
    Queued,
    InFlight,
    Completed { result: i64 },
    Failed { reason: OperationFailure },
}

impl OperationStatus {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed { .. } | Self::Failed { .. })
    }
}

/// Public view of one operation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationRecord {
    pub op_id: OpId,
    pub service: ServiceId,
    pub generation: u32,
    pub privileged: bool,
    pub status: OperationStatus,
}

/// Public snapshot of a service's supervision state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceStatusView {
    pub id: ServiceId,
    pub state: ServiceState,
    pub generation: u32,
    pub queue_len: usize,
    pub queue_capacity: u8,
    pub live_handles: u8,
    pub total_restarts: u32,
}

/// Report returned when a running service is killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeathReport {
    pub service: ServiceId,
    pub generation: u32,
    pub handles_released: u8,
    pub pending_operations_failed: u16,
    pub privileged_operations_failed: u8,
    pub restart_scheduled: bool,
    pub next_restart_ticks: Option<u64>,
}

/// Report returned by `run_due_restarts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartReport {
    pub now_ticks: u64,
    pub restarted: u8,
}

#[derive(Debug, Clone, Copy)]
struct HandleSlot {
    live: bool,
    generation: u32,
    cap: CapId,
    rights: Rights,
}

impl HandleSlot {
    const fn empty() -> Self {
        Self {
            live: false,
            generation: 0,
            cap: 0,
            rights: Rights::NONE,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Service {
    used: bool,
    id: ServiceId,
    policy: RestartPolicy,
    queue_capacity: u8,
    state: ServiceState,
    generation: u32,
    request_caps: [CapabilityRequest; MAX_CAPS_PER_SERVICE],
    request_count: usize,
    handles: [HandleSlot; MAX_CAPS_PER_SERVICE],
    queue: [OpId; MAX_QUEUE_PER_SERVICE],
    queue_len: usize,
    window_start: u64,
    window_count: u8,
    total_restarts: u32,
}

impl Service {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            policy: RestartPolicy {
                max_restarts: 0,
                window_ticks: 1,
                backoff_ticks: 0,
            },
            queue_capacity: 1,
            state: ServiceState::Failed {
                generation: 0,
                reason: RestartFailure::RestartStorm,
            },
            generation: 0,
            request_caps: [CapabilityRequest::new(0, Rights::NONE); MAX_CAPS_PER_SERVICE],
            request_count: 0,
            handles: [HandleSlot::empty(); MAX_CAPS_PER_SERVICE],
            queue: [0; MAX_QUEUE_PER_SERVICE],
            queue_len: 0,
            window_start: 0,
            window_count: 0,
            total_restarts: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Operation {
    used: bool,
    op_id: OpId,
    service: ServiceId,
    generation: u32,
    privileged: bool,
    status: OperationStatus,
}

impl Operation {
    const fn empty() -> Self {
        Self {
            used: false,
            op_id: 0,
            service: 0,
            generation: 0,
            privileged: false,
            status: OperationStatus::Queued,
        }
    }

    const fn view(self) -> OperationRecord {
        OperationRecord {
            op_id: self.op_id,
            service: self.service,
            generation: self.generation,
            privileged: self.privileged,
            status: self.status,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BootCapEntry {
    used: bool,
    cap: CapId,
    rights: Rights,
    claimed: bool,
}

impl BootCapEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            cap: 0,
            rights: Rights::NONE,
            claimed: false,
        }
    }
}

/// Bounded bootstrap supervisor state machine.
pub struct Supervisor {
    now_ticks: u64,
    boot_caps: [BootCapEntry; MAX_BOOT_CAPABILITIES],
    boot_cap_count: usize,
    dropped_boot_caps: u16,
    supervisor_retained_rights: Rights,
    services: [Service; MAX_SERVICES],
    service_count: usize,
    operations: [Operation; MAX_OPERATIONS],
    operation_count: usize,
    next_op_id: OpId,
    total_restarts: u64,
    storm_stops: u64,
}

impl fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Supervisor")
            .field("now_ticks", &self.now_ticks)
            .field("service_count", &self.service_count)
            .field("operation_count", &self.operation_count)
            .field("total_restarts", &self.total_restarts)
            .field("storm_stops", &self.storm_stops)
            .finish()
    }
}

impl Supervisor {
    /// Distribute attenuated boot capabilities and start all configured services.
    pub fn bootstrap(
        boot_caps: &[BootCapability],
        specs: &[ServiceSpec],
        start_time: u64,
    ) -> Result<Self, SupervisorError> {
        if specs.len() > MAX_SERVICES {
            return Err(SupervisorError::TooManyServices);
        }
        if boot_caps.len() > MAX_BOOT_CAPABILITIES {
            return Err(SupervisorError::TooManyBootCapabilities);
        }
        let mut supervisor = Self {
            now_ticks: start_time,
            boot_caps: [BootCapEntry::empty(); MAX_BOOT_CAPABILITIES],
            boot_cap_count: 0,
            dropped_boot_caps: 0,
            supervisor_retained_rights: Rights::NONE,
            services: [Service::empty(); MAX_SERVICES],
            service_count: 0,
            operations: [Operation::empty(); MAX_OPERATIONS],
            operation_count: 0,
            next_op_id: 1,
            total_restarts: 0,
            storm_stops: 0,
        };
        let mut index = 0usize;
        while index < boot_caps.len() {
            let candidate = boot_caps[index];
            if candidate.rights.is_empty() {
                return Err(SupervisorError::InvalidConfiguration);
            }
            let mut duplicate = false;
            let mut previous = 0usize;
            while previous < supervisor.boot_cap_count {
                if supervisor.boot_caps[previous].cap == candidate.cap {
                    duplicate = true;
                    break;
                }
                previous += 1;
            }
            if duplicate {
                return Err(SupervisorError::InvalidConfiguration);
            }
            supervisor.boot_caps[supervisor.boot_cap_count] = BootCapEntry {
                used: true,
                cap: candidate.cap,
                rights: candidate.rights,
                claimed: false,
            };
            supervisor.boot_cap_count += 1;
            index += 1;
        }

        let mut spec_index = 0usize;
        while spec_index < specs.len() {
            let spec = specs[spec_index];
            if !(1..=MAX_SERVICES as u8).contains(&spec.id) {
                return Err(SupervisorError::InvalidConfiguration);
            }
            if spec.policy.max_restarts > 0 && spec.policy.window_ticks == 0 {
                return Err(SupervisorError::InvalidConfiguration);
            }
            let mut duplicate_service = false;
            let mut service_index = 0usize;
            while service_index < supervisor.service_count {
                if supervisor.services[service_index].id == spec.id {
                    duplicate_service = true;
                    break;
                }
                service_index += 1;
            }
            if duplicate_service {
                return Err(SupervisorError::InvalidConfiguration);
            }
            if spec.capability_count > MAX_CAPS_PER_SERVICE {
                return Err(SupervisorError::InvalidConfiguration);
            }
            let mut service = Service::empty();
            service.used = true;
            service.id = spec.id;
            service.policy = spec.policy;
            service.queue_capacity = spec.queue_capacity;
            service.state = ServiceState::Running { generation: 1 };
            service.generation = 1;
            service.request_count = spec.capability_count;
            let mut req_index = 0usize;
            while req_index < spec.capability_count {
                let request = spec.capabilities[req_index];
                if request.rights.is_empty() {
                    return Err(SupervisorError::InvalidConfiguration);
                }
                let mut duplicate_cap = false;
                let mut previous_request = 0usize;
                while previous_request < req_index {
                    if service.request_caps[previous_request].cap == request.cap {
                        duplicate_cap = true;
                        break;
                    }
                    previous_request += 1;
                }
                if duplicate_cap {
                    return Err(SupervisorError::DuplicateCapability);
                }
                let mut found_cap = None;
                let mut boot_index = 0usize;
                while boot_index < supervisor.boot_cap_count {
                    if supervisor.boot_caps[boot_index].cap == request.cap {
                        found_cap = Some(boot_index);
                        break;
                    }
                    boot_index += 1;
                }
                let Some(boot_index) = found_cap else {
                    return Err(SupervisorError::MissingBootCapability);
                };
                let boot_entry = supervisor.boot_caps[boot_index];
                if !request.rights.is_subset_of(boot_entry.rights) {
                    return Err(SupervisorError::RightsEscalation);
                }
                supervisor.boot_caps[boot_index].claimed = true;
                service.request_caps[req_index] = request;
                service.handles[req_index] = HandleSlot {
                    live: true,
                    generation: 1,
                    cap: request.cap,
                    rights: request.rights,
                };
                req_index += 1;
            }
            supervisor.services[supervisor.service_count] = service;
            supervisor.service_count += 1;
            spec_index += 1;
        }
        // Reduce supervisor authority: all boot root templates are dropped; no
        // supervisor-held handles remain after distributing service child handles.
        let mut dropped = 0u16;
        let mut boot_index = 0usize;
        while boot_index < supervisor.boot_cap_count {
            if !supervisor.boot_caps[boot_index].claimed {
                dropped += 1;
            }
            supervisor.boot_caps[boot_index].used = false;
            boot_index += 1;
        }
        supervisor.dropped_boot_caps = dropped;
        supervisor.supervisor_retained_rights = Rights::NONE;
        Ok(supervisor)
    }

    pub const fn now_ticks(&self) -> u64 {
        self.now_ticks
    }

    pub const fn supervisor_retained_rights(&self) -> Rights {
        self.supervisor_retained_rights
    }

    pub const fn dropped_boot_capabilities(&self) -> u16 {
        self.dropped_boot_caps
    }

    pub const fn total_restarts(&self) -> u64 {
        self.total_restarts
    }

    pub const fn storm_stops(&self) -> u64 {
        self.storm_stops
    }

    pub fn service_count(&self) -> usize {
        self.service_count
    }

    pub fn live_handle_count(&self) -> usize {
        let mut count = 0usize;
        let mut service_index = 0usize;
        while service_index < self.service_count {
            let service = self.services[service_index];
            let mut slot = 0usize;
            while slot < service.request_count {
                if service.handles[slot].live {
                    count += 1;
                }
                slot += 1;
            }
            service_index += 1;
        }
        count
    }

    fn service_index(&self, id: ServiceId) -> Option<usize> {
        let mut index = 0usize;
        while index < self.service_count {
            if self.services[index].used && self.services[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn service_status(&self, id: ServiceId) -> Result<ServiceStatusView, SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        let service = self.services[index];
        let mut live_handles = 0u8;
        let mut slot = 0usize;
        while slot < service.request_count {
            if service.handles[slot].live {
                live_handles += 1;
            }
            slot += 1;
        }
        Ok(ServiceStatusView {
            id: service.id,
            state: service.state,
            generation: service.generation,
            queue_len: service.queue_len,
            queue_capacity: service.queue_capacity,
            live_handles,
            total_restarts: service.total_restarts,
        })
    }

    pub fn service_queue_len(&self, id: ServiceId) -> Result<usize, SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        Ok(self.services[index].queue_len)
    }

    pub fn handle_for(&self, id: ServiceId, slot: u8) -> Result<ServiceHandle, SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        let service = self.services[index];
        let slot_index = usize::from(slot);
        if slot_index >= service.request_count || !service.handles[slot_index].live {
            return Err(SupervisorError::StaleOperation);
        }
        Ok(ServiceHandle {
            slot,
            generation: service.handles[slot_index].generation,
        })
    }

    /// Validate a process-local handle and return its attenuated rights.
    pub fn validate_handle(
        &self,
        id: ServiceId,
        handle: ServiceHandle,
    ) -> Result<Rights, SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        let service = self.services[index];
        let slot_index = usize::from(handle.slot);
        if slot_index >= service.request_count {
            return Err(SupervisorError::StaleOperation);
        }
        let slot = service.handles[slot_index];
        if !slot.live || slot.generation != handle.generation {
            return Err(SupervisorError::StaleOperation);
        }
        match service.state {
            ServiceState::Running { generation } if generation == handle.generation => {
                Ok(slot.rights)
            }
            _ => Err(SupervisorError::StaleOperation),
        }
    }

    /// Return the capability identifier and attenuated rights behind a live handle slot.
    pub fn capability_for(
        &self,
        id: ServiceId,
        slot: u8,
    ) -> Result<(CapId, Rights), SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        let service = self.services[index];
        let slot_index = usize::from(slot);
        if slot_index >= service.request_count || !service.handles[slot_index].live {
            return Err(SupervisorError::StaleOperation);
        }
        let handle_slot = service.handles[slot_index];
        Ok((handle_slot.cap, handle_slot.rights))
    }

    /// Advance the monotonic clock; regression is rejected without state change.
    pub fn advance_clock(&mut self, now: u64) -> Result<(), SupervisorError> {
        if now < self.now_ticks {
            return Err(SupervisorError::MonotonicRegression);
        }
        self.now_ticks = now;
        Ok(())
    }

    /// Kill a running service, release its handles, fail its pending operations, and
    /// schedule an isolated restart if within the bounded restart window.
    pub fn kill_service(&mut self, id: ServiceId) -> Result<DeathReport, SupervisorError> {
        let Some(index) = self.service_index(id) else {
            return Err(SupervisorError::InvalidService);
        };
        let mut service = self.services[index];
        let generation = match service.state {
            ServiceState::Running { generation } => generation,
            _ => return Err(SupervisorError::ServiceNotRunning),
        };
        let mut handles_released = 0u8;
        let mut slot = 0usize;
        while slot < service.request_count {
            if service.handles[slot].live {
                service.handles[slot].live = false;
                handles_released += 1;
            }
            slot += 1;
        }
        service.queue_len = 0;
        service.queue = [0; MAX_QUEUE_PER_SERVICE];

        let mut failed = 0u16;
        let mut privileged_failed = 0u8;
        let mut op_index = 0usize;
        while op_index < MAX_OPERATIONS {
            let mut operation = self.operations[op_index];
            if operation.used
                && operation.service == id
                && operation.generation == generation
                && matches!(
                    operation.status,
                    OperationStatus::Queued | OperationStatus::InFlight
                )
            {
                operation.status = OperationStatus::Failed {
                    reason: OperationFailure::ServiceDied,
                };
                if operation.privileged {
                    privileged_failed = privileged_failed.saturating_add(1);
                }
                failed += 1;
                self.operations[op_index] = operation;
            }
            op_index += 1;
        }

        let now = self.now_ticks;
        let mut restart_scheduled = false;
        let mut next_restart_ticks = None;
        if service.policy.max_restarts == 0 {
            service.state = ServiceState::Failed {
                generation,
                reason: RestartFailure::RestartStorm,
            };
            self.storm_stops += 1;
        } else {
            if now
                >= service
                    .window_start
                    .saturating_add(service.policy.window_ticks)
            {
                service.window_start = now;
                service.window_count = 0;
            }
            if service.window_count >= service.policy.max_restarts {
                service.state = ServiceState::Failed {
                    generation,
                    reason: RestartFailure::RestartStorm,
                };
                self.storm_stops += 1;
            } else {
                service.window_count += 1;
                let Some(next_generation) = generation.checked_add(1) else {
                    service.state = ServiceState::Failed {
                        generation,
                        reason: RestartFailure::RestartStorm,
                    };
                    self.storm_stops += 1;
                    self.services[index] = service;
                    return Err(SupervisorError::InvalidConfiguration);
                };
                let not_before = now.saturating_add(service.policy.backoff_ticks);
                service.state = ServiceState::PendingRestart {
                    generation: next_generation,
                    not_before,
                };
                restart_scheduled = true;
                next_restart_ticks = Some(not_before);
            }
        }
        self.services[index] = service;
        Ok(DeathReport {
            service: id,
            generation,
            handles_released,
            pending_operations_failed: failed,
            privileged_operations_failed: privileged_failed,
            restart_scheduled,
            next_restart_ticks,
        })
    }

    /// Advance monotonic time and restart every due pending service with fresh handles.
    pub fn run_due_restarts(&mut self, now: u64) -> Result<RestartReport, SupervisorError> {
        if now < self.now_ticks {
            return Err(SupervisorError::MonotonicRegression);
        }
        self.now_ticks = now;
        let mut restarted = 0u8;
        let mut index = 0usize;
        while index < self.service_count {
            let mut service = self.services[index];
            if let ServiceState::PendingRestart {
                generation,
                not_before,
            } = service.state
                && not_before <= now
            {
                let mut slot = 0usize;
                while slot < service.request_count {
                    let request = service.request_caps[slot];
                    service.handles[slot] = HandleSlot {
                        live: true,
                        generation,
                        cap: request.cap,
                        rights: request.rights,
                    };
                    slot += 1;
                }
                service.generation = generation;
                service.state = ServiceState::Running { generation };
                service.total_restarts += 1;
                self.total_restarts += 1;
                restarted += 1;
                self.services[index] = service;
            }
            index += 1;
        }
        Ok(RestartReport {
            now_ticks: now,
            restarted,
        })
    }

    fn find_operation(&self, op_id: OpId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_OPERATIONS {
            if self.operations[index].used && self.operations[index].op_id == op_id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Submit a new operation to a running service; returns a globally unique stable ID.
    pub fn submit_operation(
        &mut self,
        service_id: ServiceId,
        privileged: bool,
    ) -> Result<OpId, SupervisorError> {
        let Some(index) = self.service_index(service_id) else {
            return Err(SupervisorError::InvalidService);
        };
        let mut service = self.services[index];
        let generation = match service.state {
            ServiceState::Running { generation } => generation,
            _ => return Err(SupervisorError::ServiceNotRunning),
        };
        if service.queue_len >= usize::from(service.queue_capacity) {
            return Err(SupervisorError::QueueFull);
        }
        let mut free_slot = None;
        let mut op_index = 0usize;
        while op_index < MAX_OPERATIONS {
            if !self.operations[op_index].used {
                free_slot = Some(op_index);
                break;
            }
            op_index += 1;
        }
        let Some(op_index) = free_slot else {
            return Err(SupervisorError::OperationLimit);
        };
        if self.next_op_id == OpId::MAX {
            return Err(SupervisorError::OperationLimit);
        }
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        self.operations[op_index] = Operation {
            used: true,
            op_id,
            service: service_id,
            generation,
            privileged,
            status: OperationStatus::Queued,
        };
        service.queue[service.queue_len] = op_id;
        service.queue_len += 1;
        self.services[index] = service;
        self.operation_count += 1;
        Ok(op_id)
    }

    /// Mark a queued operation in-flight for the current running service generation.
    pub fn begin_operation(
        &mut self,
        service_id: ServiceId,
        op_id: OpId,
    ) -> Result<OperationRecord, SupervisorError> {
        let Some(index) = self.service_index(service_id) else {
            return Err(SupervisorError::InvalidService);
        };
        let mut service = self.services[index];
        let generation = match service.state {
            ServiceState::Running { generation } => generation,
            _ => return Err(SupervisorError::ServiceNotRunning),
        };
        let Some(op_index) = self.find_operation(op_id) else {
            return Err(SupervisorError::UnknownOperation);
        };
        let mut operation = self.operations[op_index];
        if operation.service != service_id {
            return Err(SupervisorError::OperationMismatch);
        }
        if operation.generation != generation || operation.status != OperationStatus::Queued {
            return Err(SupervisorError::StaleOperation);
        }
        let mut located = None;
        let mut queue_index = 0usize;
        while queue_index < service.queue_len {
            if service.queue[queue_index] == op_id {
                located = Some(queue_index);
                break;
            }
            queue_index += 1;
        }
        let Some(located) = located else {
            return Err(SupervisorError::StaleOperation);
        };
        let mut move_index = located;
        while move_index + 1 < service.queue_len {
            service.queue[move_index] = service.queue[move_index + 1];
            move_index += 1;
        }
        service.queue_len -= 1;
        operation.status = OperationStatus::InFlight;
        self.operations[op_index] = operation;
        self.services[index] = service;
        Ok(operation.view())
    }

    /// Complete an in-flight operation of the current running service generation.
    pub fn complete_operation(
        &mut self,
        service_id: ServiceId,
        op_id: OpId,
        result: i64,
    ) -> Result<OperationRecord, SupervisorError> {
        let Some(index) = self.service_index(service_id) else {
            return Err(SupervisorError::InvalidService);
        };
        let service = self.services[index];
        let generation = match service.state {
            ServiceState::Running { generation } => generation,
            _ => return Err(SupervisorError::ServiceNotRunning),
        };
        let Some(op_index) = self.find_operation(op_id) else {
            return Err(SupervisorError::UnknownOperation);
        };
        let mut operation = self.operations[op_index];
        if operation.service != service_id {
            return Err(SupervisorError::OperationMismatch);
        }
        if operation.generation != generation || operation.status != OperationStatus::InFlight {
            return Err(SupervisorError::StaleOperation);
        }
        operation.status = OperationStatus::Completed { result };
        self.operations[op_index] = operation;
        Ok(operation.view())
    }

    pub fn operation(&self, op_id: OpId) -> Result<OperationRecord, SupervisorError> {
        let Some(index) = self.find_operation(op_id) else {
            return Err(SupervisorError::UnknownOperation);
        };
        Ok(self.operations[index].view())
    }

    /// Remove a terminal operation record so its bounded table slot can be reused.
    pub fn reap_operation(&mut self, op_id: OpId) -> Result<OperationRecord, SupervisorError> {
        let Some(index) = self.find_operation(op_id) else {
            return Err(SupervisorError::UnknownOperation);
        };
        let operation = self.operations[index];
        if !operation.status.is_terminal() {
            return Err(SupervisorError::OperationNotTerminal);
        }
        self.operations[index].used = false;
        self.operation_count -= 1;
        Ok(operation.view())
    }

    pub fn active_operations(&self) -> usize {
        let mut count = 0usize;
        let mut index = 0usize;
        while index < MAX_OPERATIONS {
            let operation = self.operations[index];
            if operation.used && !operation.status.is_terminal() {
                count += 1;
            }
            index += 1;
        }
        count
    }
}
