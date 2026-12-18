//! Fixed-capacity device manager state machine: binding, isolation policy, IOMMU domains,
//! DMA buffer lifetimes, interrupt isolation, assignment exclusivity, reset quarantine, and
//! cleanup auditing.
//!
//! This is a deterministic software model of kernel device-isolation bookkeeping. It performs
//! no hardware access and proves nothing about physical IOMMU/PCI/IRQ behavior.

use crate::pci::{DiscoveredFunction, PciBdf, PciDiscovery};
use crate::types::*;

#[derive(Debug, Clone, Copy)]
struct DeviceIsolation {
    dma_remapping: bool,
    interrupt_remapping: bool,
    peer_isolated: bool,
    reset_supported: bool,
    interrupt_sources: u8,
}

#[derive(Debug, Clone, Copy)]
struct DeviceSlot {
    id: DeviceId,
    function: DiscoveredFunction,
    group: GroupId,
    isolation: DeviceIsolation,
    status: DeviceStatus,
    assignment: Option<AssignmentId>,
    domain: Option<DomainId>,
    generation: u64,
}

#[derive(Debug, Clone, Copy)]
struct GroupSlot {
    id: GroupId,
    active_reset: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct ClientSlot {
    id: ClientId,
    trust: ClientTrust,
}

#[derive(Debug, Clone, Copy)]
struct DomainSlot {
    active: bool,
    generation: u32,
    assignment_id: AssignmentId,
    owner: ClientId,
    group: GroupId,
    enforcement: bool,
}

#[derive(Debug, Clone, Copy)]
struct BufferSlot {
    active: bool,
    generation: u32,
    owner_assignment: AssignmentId,
    owner_client: ClientId,
    domain: DomainId,
    phys_start: u16,
    pages: u16,
    mapped: bool,
    mapping: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct MappingSlot {
    active: bool,
    generation: u32,
    owner_assignment: AssignmentId,
    owner_client: ClientId,
    domain: DomainId,
    buffer_index: usize,
    buffer_generation: u32,
    iova: u64,
    pages: u16,
    perms: DmaPerms,
}

#[derive(Debug, Clone, Copy)]
struct RouteSlot {
    active: bool,
    generation: u32,
    device: DeviceId,
    source: u8,
    vector: VectorId,
    owner_assignment: AssignmentId,
    owner_client: ClientId,
}

#[derive(Debug, Clone, Copy)]
struct PendingSlot {
    active: bool,
    generation: u32,
    route_index: usize,
    route_generation: u32,
    owner_assignment: AssignmentId,
    owner_client: ClientId,
    device: DeviceId,
    source: u8,
    vector: VectorId,
}

trait TableSlot: Copy {
    fn slot_active(&self) -> bool;
    fn slot_generation(&self) -> u32;
}

impl TableSlot for DomainSlot {
    fn slot_active(&self) -> bool {
        self.active
    }
    fn slot_generation(&self) -> u32 {
        self.generation
    }
}

impl TableSlot for BufferSlot {
    fn slot_active(&self) -> bool {
        self.active
    }
    fn slot_generation(&self) -> u32 {
        self.generation
    }
}

impl TableSlot for MappingSlot {
    fn slot_active(&self) -> bool {
        self.active
    }
    fn slot_generation(&self) -> u32 {
        self.generation
    }
}

impl TableSlot for RouteSlot {
    fn slot_active(&self) -> bool {
        self.active
    }
    fn slot_generation(&self) -> u32 {
        self.generation
    }
}

impl TableSlot for PendingSlot {
    fn slot_active(&self) -> bool {
        self.active
    }
    fn slot_generation(&self) -> u32 {
        self.generation
    }
}

fn free_table_slot<T: TableSlot>(slots: &[Option<T>]) -> Option<usize> {
    slots.iter().position(|slot| match slot {
        None => true,
        Some(value) => !value.slot_active() && value.slot_generation() < u32::MAX,
    })
}

fn fresh_generation<T: TableSlot>(slots: &[Option<T>], index: usize) -> Result<u32, DeviceError> {
    match slots.get(index).and_then(|slot| *slot) {
        Some(value) => value
            .slot_generation()
            .checked_add(1)
            .ok_or(DeviceError::IdSpaceExhausted),
        None => Ok(1),
    }
}

fn invalidate_generation(current: u32) -> u32 {
    current.saturating_add(1)
}

fn mapping_end(mapping: &MappingSlot) -> Option<u64> {
    u64::from(mapping.pages)
        .checked_mul(PAGE_SIZE)
        .and_then(|length| mapping.iova.checked_add(length))
}

fn find_free_frame_run(frames: &[bool; MAX_PHYS_FRAMES], pages: usize) -> Option<u16> {
    if pages == 0 || pages > MAX_PHYS_FRAMES {
        return None;
    }
    for start in 0..=(MAX_PHYS_FRAMES - pages) {
        if frames.iter().skip(start).take(pages).all(|used| !used) {
            return u16::try_from(start).ok();
        }
    }
    None
}

fn mark_frame_range(frames: &mut [bool; MAX_PHYS_FRAMES], start: u16, pages: u16) {
    let start_index = usize::from(start);
    for offset in 0..usize::from(pages) {
        if let Some(frame) = start_index
            .checked_add(offset)
            .and_then(|index| frames.get_mut(index))
        {
            *frame = true;
        }
    }
}

fn clear_frame_range(frames: &mut [bool; MAX_PHYS_FRAMES], start: u16, pages: u16) {
    let start_index = usize::from(start);
    for offset in 0..usize::from(pages) {
        if let Some(frame) = start_index
            .checked_add(offset)
            .and_then(|index| frames.get_mut(index))
        {
            *frame = false;
        }
    }
}

/// Fixed-capacity kernel device isolation and DMA state machine.
///
/// All state and handles are scoped to one manager instance. Methods mutate only after every
/// validation succeeds; failures leave tables unchanged.
pub struct DeviceManager {
    devices: [Option<DeviceSlot>; MAX_DEVICES],
    groups: [Option<GroupSlot>; MAX_GROUPS],
    clients: [Option<ClientSlot>; MAX_CLIENTS],
    domains: [Option<DomainSlot>; MAX_DOMAINS],
    buffers: [Option<BufferSlot>; MAX_BUFFERS],
    mappings: [Option<MappingSlot>; MAX_MAPPINGS],
    routes: [Option<RouteSlot>; MAX_ROUTES],
    pending: [Option<PendingSlot>; MAX_PENDING_INTERRUPTS],
    frames: [bool; MAX_PHYS_FRAMES],
    next_assignment_id: u32,
    next_reset_id: u32,
    stats: ManagerStats,
}

impl core::fmt::Debug for DeviceManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceManager")
            .field("devices", &self.device_count())
            .field("groups", &self.groups.iter().flatten().count())
            .field("clients", &self.clients.iter().flatten().count())
            .field(
                "active_domains",
                &self.domains.iter().flatten().filter(|d| d.active).count(),
            )
            .finish()
    }
}

impl DeviceManager {
    /// Bind discovered non-bridge endpoints using the simulated firmware isolation table.
    ///
    /// Every discovered endpoint must have exactly one profile and every profile must name a
    /// discovered endpoint. Bridges are skipped and counted in stats.
    pub fn bind(
        discovery: &PciDiscovery,
        profiles: &[DeviceFirmwareProfile],
    ) -> Result<Self, DeviceError> {
        for (index, profile) in profiles.iter().enumerate() {
            if !profile.bdf.is_valid() || profile.interrupt_sources > MAX_IRQ_SOURCES_PER_DEVICE {
                return Err(DeviceError::InvalidFirmwareProfile);
            }
            for other in profiles.iter().skip(index + 1) {
                if other.bdf == profile.bdf {
                    return Err(DeviceError::DuplicateFirmwareProfile);
                }
            }
        }
        for profile in profiles {
            if !discovery
                .endpoints()
                .any(|function| function.bdf == profile.bdf)
            {
                return Err(DeviceError::UnknownFirmwareProfile);
            }
        }

        let mut manager = Self {
            devices: core::array::from_fn(|_| None),
            groups: core::array::from_fn(|_| None),
            clients: core::array::from_fn(|_| None),
            domains: core::array::from_fn(|_| None),
            buffers: core::array::from_fn(|_| None),
            mappings: core::array::from_fn(|_| None),
            routes: core::array::from_fn(|_| None),
            pending: core::array::from_fn(|_| None),
            frames: [false; MAX_PHYS_FRAMES],
            next_assignment_id: 0,
            next_reset_id: 0,
            stats: ManagerStats {
                bridges_skipped: discovery.bridge_count() as u64,
                ..ManagerStats::default()
            },
        };

        for (index, function) in discovery.endpoints().enumerate() {
            let profile = *profiles
                .iter()
                .find(|profile| profile.bdf == function.bdf)
                .ok_or(DeviceError::MissingFirmwareProfile)?;
            if index >= MAX_DEVICES {
                return Err(DeviceError::DeviceTableFull);
            }
            let group_exists = manager
                .groups
                .iter()
                .flatten()
                .any(|group| group.id == profile.iommu_group);
            if !group_exists {
                let Some(group_slot) = manager.groups.iter_mut().find(|slot| slot.is_none()) else {
                    return Err(DeviceError::GroupTableFull);
                };
                *group_slot = Some(GroupSlot {
                    id: profile.iommu_group,
                    active_reset: None,
                });
            }
            let Some(device_slot) = manager.devices.get_mut(index) else {
                return Err(DeviceError::DeviceTableFull);
            };
            *device_slot = Some(DeviceSlot {
                id: DeviceId(index as u16),
                function: *function,
                group: profile.iommu_group,
                isolation: DeviceIsolation {
                    dma_remapping: profile.dma_remapping,
                    interrupt_remapping: profile.interrupt_remapping,
                    peer_isolated: profile.peer_isolated,
                    reset_supported: profile.reset_supported,
                    interrupt_sources: profile.interrupt_sources,
                },
                status: DeviceStatus::Available,
                assignment: None,
                domain: None,
                generation: 1,
            });
        }
        Ok(manager)
    }

    fn device_slot(&self, id: DeviceId) -> Result<&DeviceSlot, DeviceError> {
        self.devices
            .get(usize::from(id.0))
            .and_then(Option::as_ref)
            .ok_or(DeviceError::UnknownDevice)
    }

    fn group_slot(&self, id: GroupId) -> Result<&GroupSlot, DeviceError> {
        self.groups
            .iter()
            .flatten()
            .find(|group| group.id == id)
            .ok_or(DeviceError::UnknownGroup)
    }

    fn group_slot_mut(&mut self, id: GroupId) -> Result<&mut GroupSlot, DeviceError> {
        self.groups
            .iter_mut()
            .flatten()
            .find(|group| group.id == id)
            .ok_or(DeviceError::UnknownGroup)
    }

    fn client_slot(&self, id: ClientId) -> Result<&ClientSlot, DeviceError> {
        self.clients
            .iter()
            .flatten()
            .find(|client| client.id == id)
            .ok_or(DeviceError::UnknownClient)
    }

    fn group_members(&self, group: GroupId) -> ([usize; MAX_DEVICES], usize) {
        let mut members = [0usize; MAX_DEVICES];
        let mut count = 0usize;
        for (index, slot) in self.devices.iter().enumerate() {
            if let Some(device) = slot
                && device.group == group
                && let Some(target) = members.get_mut(count)
            {
                *target = index;
                count += 1;
            }
        }
        (members, count)
    }

    /// Returns `(group_size, group_fully_isolated, group_reset_supported)`.
    fn group_isolation(&self, group: GroupId) -> Result<(u8, bool, bool), DeviceError> {
        let _ = self.group_slot(group)?;
        let mut size = 0u8;
        let mut fully_isolated = true;
        let mut reset_supported = true;
        for device in self.devices.iter().flatten() {
            if device.group == group {
                size = size.saturating_add(1);
                fully_isolated &= device.isolation.dma_remapping
                    && device.isolation.interrupt_remapping
                    && device.isolation.peer_isolated;
                reset_supported &= device.isolation.reset_supported;
            }
        }
        Ok((size, fully_isolated, reset_supported))
    }

    fn check_group_available(
        &self,
        members: &[usize; MAX_DEVICES],
        count: usize,
    ) -> Result<(), DeviceError> {
        for &index in members.iter().take(count) {
            let device = self
                .devices
                .get(index)
                .and_then(Option::as_ref)
                .ok_or(DeviceError::UnknownDevice)?;
            match device.status {
                DeviceStatus::Available => {}
                DeviceStatus::Assigned => return Err(DeviceError::AlreadyAssigned),
                DeviceStatus::Resetting => return Err(DeviceError::ResetInProgress),
                DeviceStatus::Quarantined => return Err(DeviceError::DeviceQuarantined),
            }
        }
        Ok(())
    }

    fn create_assignment(
        &mut self,
        group: GroupId,
        client: ClientId,
        enforcement: bool,
    ) -> Result<Assignment, DeviceError> {
        let (members, count) = self.group_members(group);
        if count == 0 {
            return Err(DeviceError::UnknownGroup);
        }
        let domain_index = free_table_slot(&self.domains).ok_or(DeviceError::DomainTableFull)?;
        let domain_generation = fresh_generation(&self.domains, domain_index)?;
        let next_id = self
            .next_assignment_id
            .checked_add(1)
            .ok_or(DeviceError::IdSpaceExhausted)?;
        let assignment_id = AssignmentId(next_id);
        let domain_id = DomainId(domain_index as u16);
        let domain_slot = DomainSlot {
            active: true,
            generation: domain_generation,
            assignment_id,
            owner: client,
            group,
            enforcement,
        };
        let Some(domain_entry) = self.domains.get_mut(domain_index) else {
            return Err(DeviceError::DomainTableFull);
        };
        *domain_entry = Some(domain_slot);
        self.next_assignment_id = next_id;
        for &index in members.iter().take(count) {
            if let Some(device) = self.devices.get_mut(index).and_then(Option::as_mut) {
                device.status = DeviceStatus::Assigned;
                device.assignment = Some(assignment_id);
                device.domain = Some(domain_id);
                device.generation = device.generation.saturating_add(1);
            }
        }
        self.stats.domains_created += 1;
        self.stats.assignments_created += 1;
        Ok(Assignment {
            id: assignment_id,
            client,
            domain: domain_id,
            group,
            enforcement,
        })
    }

    fn validate_assignment_live(&self, assignment: &Assignment) -> Result<usize, DeviceError> {
        let domain_index = usize::from(assignment.domain.0);
        let Some(domain) = self.domains.get(domain_index).and_then(Option::as_ref) else {
            return Err(DeviceError::StaleAssignment);
        };
        if !domain.active
            || domain.assignment_id != assignment.id
            || domain.owner != assignment.client
            || domain.group != assignment.group
            || domain.enforcement != assignment.enforcement
        {
            return Err(DeviceError::StaleAssignment);
        }
        let _ = self
            .group_slot(assignment.group)
            .map_err(|_| DeviceError::StaleAssignment)?;
        let (members, count) = self.group_members(assignment.group);
        if count == 0 {
            return Err(DeviceError::StaleAssignment);
        }
        for &index in members.iter().take(count) {
            let Some(device) = self.devices.get(index).and_then(Option::as_ref) else {
                return Err(DeviceError::StaleAssignment);
            };
            if device.status != DeviceStatus::Assigned
                || device.assignment != Some(assignment.id)
                || device.domain != Some(assignment.domain)
            {
                return Err(DeviceError::StaleAssignment);
            }
        }
        Ok(domain_index)
    }

    fn validate_assignment_for_device(
        &self,
        device: DeviceId,
        assignment: &Assignment,
    ) -> Result<DeviceSlot, DeviceError> {
        let slot = *self.device_slot(device)?;
        match slot.status {
            DeviceStatus::Available => return Err(DeviceError::StaleAssignment),
            DeviceStatus::Resetting => return Err(DeviceError::ResetInProgress),
            DeviceStatus::Quarantined => return Err(DeviceError::DeviceQuarantined),
            DeviceStatus::Assigned => {}
        }
        let domain_index = usize::from(assignment.domain.0);
        let Some(domain) = self.domains.get(domain_index).and_then(Option::as_ref) else {
            return Err(DeviceError::StaleAssignment);
        };
        if !domain.active
            || domain.assignment_id != assignment.id
            || domain.owner != assignment.client
            || domain.group != assignment.group
            || domain.enforcement != assignment.enforcement
            || slot.group != assignment.group
            || slot.assignment != Some(assignment.id)
            || slot.domain != Some(assignment.domain)
        {
            return Err(DeviceError::StaleAssignment);
        }
        Ok(slot)
    }

    /// Tear down one active assignment domain and all resources attached to it.
    fn teardown_domain(&mut self, domain_index: usize) -> CleanupReport {
        let Some(domain) = self
            .domains
            .get(domain_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return CleanupReport::default();
        };
        if !domain.active {
            return CleanupReport::default();
        }
        let assignment_id = domain.assignment_id;
        let domain_id = DomainId(domain_index as u16);
        let group = domain.group;
        let mut report = CleanupReport {
            assignments_released: 1,
            domains_released: 1,
            ..CleanupReport::default()
        };

        for index in 0..MAX_ROUTES {
            let matches = self
                .routes
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|route| route.active && route.owner_assignment == assignment_id);
            if matches {
                if let Some(route) = self.routes.get_mut(index).and_then(Option::as_mut) {
                    route.active = false;
                    route.generation = invalidate_generation(route.generation);
                }
                report.routes_disabled += 1;
            }
        }
        for index in 0..MAX_PENDING_INTERRUPTS {
            let matches = self
                .pending
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|pending| pending.active && pending.owner_assignment == assignment_id);
            if matches {
                if let Some(pending) = self.pending.get_mut(index).and_then(Option::as_mut) {
                    pending.active = false;
                    pending.generation = invalidate_generation(pending.generation);
                }
                report.interrupts_invalidated += 1;
            }
        }
        for index in 0..MAX_MAPPINGS {
            let matches = self
                .mappings
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|mapping| {
                    mapping.active
                        && (mapping.owner_assignment == assignment_id
                            || mapping.domain == domain_id)
                });
            if matches {
                if let Some(mapping) = self.mappings.get_mut(index).and_then(Option::as_mut) {
                    mapping.active = false;
                    mapping.generation = invalidate_generation(mapping.generation);
                }
                report.mappings_removed += 1;
            }
        }
        for index in 0..MAX_BUFFERS {
            let buffer = self.buffers.get(index).and_then(Option::as_ref).copied();
            if let Some(buffer) = buffer
                && buffer.active
                && (buffer.owner_assignment == assignment_id || buffer.domain == domain_id)
            {
                clear_frame_range(&mut self.frames, buffer.phys_start, buffer.pages);
                if let Some(entry) = self.buffers.get_mut(index).and_then(Option::as_mut) {
                    entry.active = false;
                    entry.mapped = false;
                    entry.mapping = None;
                    entry.generation = invalidate_generation(entry.generation);
                }
                report.buffers_freed += 1;
                report.pages_freed += u32::from(buffer.pages);
            }
        }
        if let Some(entry) = self.domains.get_mut(domain_index).and_then(Option::as_mut) {
            entry.active = false;
            entry.generation = invalidate_generation(entry.generation);
        }
        for index in 0..MAX_DEVICES {
            let matches = self
                .devices
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|device| {
                    device.group == group
                        && device.assignment == Some(assignment_id)
                        && device.domain == Some(domain_id)
                });
            if matches {
                if let Some(device) = self.devices.get_mut(index).and_then(Option::as_mut) {
                    device.status = DeviceStatus::Available;
                    device.assignment = None;
                    device.domain = None;
                    device.generation = device.generation.saturating_add(1);
                }
                report.devices_released += 1;
            }
        }
        self.stats.assignments_released += 1;
        self.stats.domains_released += 1;
        self.stats.routes_disabled += u64::from(report.routes_disabled);
        self.stats.interrupts_invalidated += u64::from(report.interrupts_invalidated);
        self.stats.mappings_removed += u64::from(report.mappings_removed);
        self.stats.buffers_freed += u64::from(report.buffers_freed);
        self.stats.pages_freed += u64::from(report.pages_freed);
        report
    }

    /// Number of bound PCI endpoints.
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.iter().flatten().count()
    }

    /// Iterate bound device identifiers in binding order.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices.iter().flatten().map(|device| device.id)
    }

    /// Resolve a discovered endpoint address to its bound device identifier.
    #[must_use]
    pub fn device_by_bdf(&self, bdf: PciBdf) -> Option<DeviceId> {
        self.devices
            .iter()
            .flatten()
            .find(|device| device.function.bdf == bdf)
            .map(|device| device.id)
    }

    /// Group identifier for a bound device.
    pub fn group_of(&self, device: DeviceId) -> Result<GroupId, DeviceError> {
        Ok(self.device_slot(device)?.group)
    }

    /// Number of devices in an IOMMU group.
    pub fn group_size(&self, group: GroupId) -> Result<u8, DeviceError> {
        let (size, _, _) = self.group_isolation(group)?;
        Ok(size)
    }

    /// Per-device and group-wide isolation summary.
    pub fn isolation_report(&self, device: DeviceId) -> Result<IsolationReport, DeviceError> {
        let slot = self.device_slot(device)?;
        let (group_size, fully_isolated, _) = self.group_isolation(slot.group)?;
        Ok(IsolationReport {
            device,
            group: slot.group,
            group_size,
            dma_remapping: slot.isolation.dma_remapping,
            interrupt_remapping: slot.isolation.interrupt_remapping,
            peer_isolated: slot.isolation.peer_isolated,
            untrusted_assignable: group_size > 0 && fully_isolated,
            group_assignment_required: group_size > 1,
            reset_supported: slot.isolation.reset_supported,
            interrupt_sources: slot.isolation.interrupt_sources,
        })
    }

    /// Full snapshot of one bound device.
    pub fn device_info(&self, device: DeviceId) -> Result<DeviceInfo, DeviceError> {
        let slot = self.device_slot(device)?;
        let isolation = self.isolation_report(device)?;
        Ok(DeviceInfo {
            id: device,
            function: slot.function,
            group: slot.group,
            status: slot.status,
            generation: slot.generation,
            isolation,
        })
    }

    /// Register a client with an immutable trust class.
    pub fn register_client(&mut self, id: ClientId, trust: ClientTrust) -> Result<(), DeviceError> {
        if self.clients.iter().flatten().any(|client| client.id == id) {
            return Err(DeviceError::ClientAlreadyRegistered);
        }
        let Some(slot) = self.clients.iter_mut().find(|slot| slot.is_none()) else {
            return Err(DeviceError::ClientTableFull);
        };
        *slot = Some(ClientSlot { id, trust });
        self.stats.clients_registered += 1;
        Ok(())
    }

    /// Look up a registered client.
    #[must_use]
    pub fn client_info(&self, id: ClientId) -> Option<ClientInfo> {
        self.clients
            .iter()
            .flatten()
            .find(|client| client.id == id)
            .map(|client| ClientInfo {
                id: client.id,
                trust: client.trust,
            })
    }

    /// Exclusively assign a single-device IOMMU group to a client.
    ///
    /// Untrusted clients are refused with [`DeviceError::InsufficientIsolation`] unless every
    /// member of the group has DMA remapping, interrupt remapping, and peer isolation. Multi-
    /// device groups require [`Self::assign_group`] (or fail with
    /// [`DeviceError::GroupAssignmentRequired`] after isolation is verified).
    pub fn assign_device(
        &mut self,
        device: DeviceId,
        client: ClientId,
    ) -> Result<Assignment, DeviceError> {
        let device_slot = *self.device_slot(device)?;
        let client_slot = *self.client_slot(client)?;
        let _ = self.group_slot(device_slot.group)?;
        let (members, count) = self.group_members(device_slot.group);
        self.check_group_available(&members, count)?;
        let (size, fully_isolated, _) = self.group_isolation(device_slot.group)?;
        if client_slot.trust == ClientTrust::Untrusted && !(size > 0 && fully_isolated) {
            self.stats.insufficient_isolation_denials += 1;
            return Err(DeviceError::InsufficientIsolation);
        }
        if size > 1 {
            return Err(DeviceError::GroupAssignmentRequired);
        }
        self.create_assignment(device_slot.group, client, size > 0 && fully_isolated)
    }

    /// Atomically assign every device in an IOMMU group to one client and domain.
    pub fn assign_group(
        &mut self,
        group: GroupId,
        client: ClientId,
    ) -> Result<Assignment, DeviceError> {
        let _ = self.group_slot(group)?;
        let client_slot = *self.client_slot(client)?;
        let (members, count) = self.group_members(group);
        self.check_group_available(&members, count)?;
        if count == 0 {
            return Err(DeviceError::UnknownGroup);
        }
        let (size, fully_isolated, _) = self.group_isolation(group)?;
        if client_slot.trust == ClientTrust::Untrusted && !(size > 0 && fully_isolated) {
            self.stats.insufficient_isolation_denials += 1;
            return Err(DeviceError::InsufficientIsolation);
        }
        self.create_assignment(group, client, size > 0 && fully_isolated)
    }

    /// Release an active assignment, reclaiming all buffers, mappings, routes, pending
    /// interrupts, and the IOMMU domain.
    pub fn release_assignment(
        &mut self,
        assignment: &Assignment,
    ) -> Result<CleanupReport, DeviceError> {
        let domain_index = self.validate_assignment_live(assignment)?;
        Ok(self.teardown_domain(domain_index))
    }

    /// Release every active assignment owned by a registered client.
    pub fn release_client(&mut self, client: ClientId) -> Result<CleanupReport, DeviceError> {
        let _ = self.client_slot(client)?;
        let mut total = CleanupReport::default();
        for index in 0..MAX_DOMAINS {
            let owned = self
                .domains
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|domain| domain.active && domain.owner == client);
            if owned {
                let report = self.teardown_domain(index);
                total.merge(report);
            }
        }
        Ok(total)
    }

    /// Allocate a contiguous simulated DMA buffer bound to an exclusive assignment.
    pub fn allocate_buffer(
        &mut self,
        assignment: &Assignment,
        device: DeviceId,
        pages: u16,
    ) -> Result<BufferHandle, DeviceError> {
        let _ = self.validate_assignment_for_device(device, assignment)?;
        if pages == 0 || pages > MAX_BUFFER_PAGES {
            return Err(DeviceError::InvalidBufferPages);
        }
        let slot_index = free_table_slot(&self.buffers).ok_or(DeviceError::BufferTableFull)?;
        let generation = fresh_generation(&self.buffers, slot_index)?;
        let pages_usize = usize::from(pages);
        let phys_start =
            find_free_frame_run(&self.frames, pages_usize).ok_or(DeviceError::OutOfFrames)?;
        mark_frame_range(&mut self.frames, phys_start, pages);
        let buffer = BufferSlot {
            active: true,
            generation,
            owner_assignment: assignment.id,
            owner_client: assignment.client,
            domain: assignment.domain,
            phys_start,
            pages,
            mapped: false,
            mapping: None,
        };
        let Some(entry) = self.buffers.get_mut(slot_index) else {
            clear_frame_range(&mut self.frames, phys_start, pages);
            return Err(DeviceError::BufferTableFull);
        };
        *entry = Some(buffer);
        self.stats.buffers_allocated += 1;
        self.stats.pages_allocated += u64::from(pages);
        Ok(BufferHandle {
            slot: slot_index as u16,
            generation,
        })
    }

    /// Map a whole DMA buffer into the assignment's IOMMU domain at `iova`.
    pub fn map_buffer(
        &mut self,
        assignment: &Assignment,
        device: DeviceId,
        buffer: BufferHandle,
        iova: u64,
        perms: DmaPerms,
    ) -> Result<MappingHandle, DeviceError> {
        let _ = self.validate_assignment_for_device(device, assignment)?;
        if !perms.read && !perms.write {
            return Err(DeviceError::InvalidPermissions);
        }
        let buffer_index = usize::from(buffer.slot);
        let Some(buffer_slot) = self
            .buffers
            .get(buffer_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::StaleBuffer);
        };
        if !buffer_slot.active || buffer_slot.generation != buffer.generation {
            return Err(DeviceError::StaleBuffer);
        }
        if buffer_slot.owner_assignment != assignment.id
            || buffer_slot.owner_client != assignment.client
        {
            return Err(DeviceError::BufferOwnerMismatch);
        }
        if buffer_slot.mapped {
            return Err(DeviceError::BufferAlreadyMapped);
        }
        if buffer_slot.domain != assignment.domain {
            return Err(DeviceError::AuditFailed(
                AuditViolation::DomainAssignmentMismatch,
            ));
        }
        if !iova.is_multiple_of(PAGE_SIZE) {
            return Err(DeviceError::UnalignedIova);
        }
        let length = u64::from(buffer_slot.pages)
            .checked_mul(PAGE_SIZE)
            .ok_or(DeviceError::IovaOutOfRange)?;
        if length == 0 {
            return Err(DeviceError::InvalidBufferPages);
        }
        let end = iova
            .checked_add(length)
            .ok_or(DeviceError::IovaOutOfRange)?;
        if end > IOMMU_IOVA_LIMIT {
            return Err(DeviceError::IovaOutOfRange);
        }
        let mapping_index = free_table_slot(&self.mappings).ok_or(DeviceError::MappingTableFull)?;
        let mapping_generation = fresh_generation(&self.mappings, mapping_index)?;
        for existing in self.mappings.iter().flatten() {
            if existing.active && existing.domain == assignment.domain {
                let existing_end = mapping_end(existing)
                    .ok_or(DeviceError::AuditFailed(AuditViolation::OrphanMapping))?;
                if iova < existing_end && existing.iova < end {
                    return Err(DeviceError::IovaOverlap);
                }
            }
        }
        let mapping = MappingSlot {
            active: true,
            generation: mapping_generation,
            owner_assignment: assignment.id,
            owner_client: assignment.client,
            domain: assignment.domain,
            buffer_index,
            buffer_generation: buffer_slot.generation,
            iova,
            pages: buffer_slot.pages,
            perms,
        };
        let Some(mapping_entry) = self.mappings.get_mut(mapping_index) else {
            return Err(DeviceError::MappingTableFull);
        };
        let Some(buffer_entry) = self.buffers.get_mut(buffer_index) else {
            return Err(DeviceError::StaleBuffer);
        };
        let Some(buffer_entry) = buffer_entry.as_mut() else {
            return Err(DeviceError::StaleBuffer);
        };
        *mapping_entry = Some(mapping);
        buffer_entry.mapped = true;
        buffer_entry.mapping = Some(mapping_index);
        self.stats.mappings_created += 1;
        Ok(MappingHandle {
            slot: mapping_index as u16,
            generation: mapping_generation,
        })
    }

    /// Remove one active mapping, returning its buffer to the unmapped state.
    pub fn unmap_buffer(
        &mut self,
        assignment: &Assignment,
        mapping: MappingHandle,
    ) -> Result<(), DeviceError> {
        let mapping_index = usize::from(mapping.slot);
        let Some(mapping_slot) = self
            .mappings
            .get(mapping_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::StaleMapping);
        };
        if !mapping_slot.active || mapping_slot.generation != mapping.generation {
            return Err(DeviceError::StaleMapping);
        }
        if mapping_slot.owner_assignment != assignment.id
            || mapping_slot.owner_client != assignment.client
        {
            return Err(DeviceError::MappingOwnerMismatch);
        }
        let _ = self.validate_assignment_live(assignment)?;
        let buffer_index = mapping_slot.buffer_index;
        let Some(buffer_slot) = self
            .buffers
            .get(buffer_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::AuditFailed(
                AuditViolation::MappingBufferMismatch,
            ));
        };
        if !buffer_slot.active
            || buffer_slot.generation != mapping_slot.buffer_generation
            || !buffer_slot.mapped
            || buffer_slot.mapping != Some(mapping_index)
        {
            return Err(DeviceError::AuditFailed(
                AuditViolation::MappingBufferMismatch,
            ));
        }
        let Some(mapping_entry) = self
            .mappings
            .get_mut(mapping_index)
            .and_then(Option::as_mut)
        else {
            return Err(DeviceError::StaleMapping);
        };
        let Some(buffer_entry) = self.buffers.get_mut(buffer_index).and_then(Option::as_mut) else {
            return Err(DeviceError::AuditFailed(
                AuditViolation::MappingBufferMismatch,
            ));
        };
        mapping_entry.active = false;
        mapping_entry.generation = invalidate_generation(mapping_entry.generation);
        buffer_entry.mapped = false;
        buffer_entry.mapping = None;
        self.stats.mappings_removed += 1;
        Ok(())
    }

    /// Free an unmapped DMA buffer, releasing its simulated frames.
    pub fn free_buffer(
        &mut self,
        assignment: &Assignment,
        buffer: BufferHandle,
    ) -> Result<(), DeviceError> {
        let buffer_index = usize::from(buffer.slot);
        let Some(buffer_slot) = self
            .buffers
            .get(buffer_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::StaleBuffer);
        };
        if !buffer_slot.active || buffer_slot.generation != buffer.generation {
            return Err(DeviceError::StaleBuffer);
        }
        if buffer_slot.owner_assignment != assignment.id
            || buffer_slot.owner_client != assignment.client
        {
            return Err(DeviceError::BufferOwnerMismatch);
        }
        let _ = self.validate_assignment_live(assignment)?;
        if buffer_slot.mapped {
            return Err(DeviceError::BufferStillMapped);
        }
        let Some(entry) = self.buffers.get_mut(buffer_index).and_then(Option::as_mut) else {
            return Err(DeviceError::StaleBuffer);
        };
        entry.active = false;
        entry.mapped = false;
        entry.mapping = None;
        entry.generation = invalidate_generation(entry.generation);
        clear_frame_range(&mut self.frames, buffer_slot.phys_start, buffer_slot.pages);
        self.stats.buffers_freed += 1;
        self.stats.pages_freed += u64::from(buffer_slot.pages);
        Ok(())
    }

    /// Translate a simulated DMA access through the device's IOMMU domain.
    ///
    /// Unmapped IOVAs, wrong permissions, and unassigned/quarantined devices fault fail-closed.
    pub fn translate(
        &self,
        device: DeviceId,
        iova: u64,
        len: u64,
        access: DmaAccess,
    ) -> Result<Translation, DeviceError> {
        let slot = *self.device_slot(device)?;
        match slot.status {
            DeviceStatus::Available => return Err(DeviceError::TranslationFault),
            DeviceStatus::Resetting => return Err(DeviceError::ResetInProgress),
            DeviceStatus::Quarantined => return Err(DeviceError::DeviceQuarantined),
            DeviceStatus::Assigned => {}
        }
        if len == 0 {
            return Err(DeviceError::InvalidLength);
        }
        let Some(domain_id) = slot.domain else {
            return Err(DeviceError::TranslationFault);
        };
        let Some(domain) = self
            .domains
            .get(usize::from(domain_id.0))
            .and_then(Option::as_ref)
        else {
            return Err(DeviceError::TranslationFault);
        };
        if !domain.active {
            return Err(DeviceError::TranslationFault);
        }
        let end = iova.checked_add(len).ok_or(DeviceError::TranslationFault)?;
        if end > IOMMU_IOVA_LIMIT {
            return Err(DeviceError::TranslationFault);
        }
        for (mapping_index, mapping_slot) in self.mappings.iter().enumerate() {
            let Some(mapping) = mapping_slot else {
                continue;
            };
            if !mapping.active || mapping.domain != domain_id {
                continue;
            }
            let Some(mapping_end_value) = mapping_end(mapping) else {
                continue;
            };
            if iova >= mapping.iova && end <= mapping_end_value {
                if !mapping.perms.allows(access) {
                    return Err(DeviceError::PermissionDenied);
                }
                let Some(buffer) = self
                    .buffers
                    .get(mapping.buffer_index)
                    .and_then(Option::as_ref)
                else {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::MappingBufferMismatch,
                    ));
                };
                if !buffer.active
                    || buffer.generation != mapping.buffer_generation
                    || !buffer.mapped
                    || buffer.mapping != Some(mapping_index)
                {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::MappingBufferMismatch,
                    ));
                }
                let page_offset = iova - mapping.iova;
                let frame_bytes = u64::from(buffer.phys_start)
                    .checked_mul(PAGE_SIZE)
                    .ok_or(DeviceError::TranslationFault)?;
                let phys = SIMULATED_PHYS_BASE
                    .checked_add(frame_bytes)
                    .and_then(|base| base.checked_add(page_offset))
                    .ok_or(DeviceError::TranslationFault)?;
                return Ok(Translation {
                    iova,
                    phys,
                    len,
                    perms: mapping.perms,
                    domain: domain_id,
                });
            }
        }
        Err(DeviceError::TranslationFault)
    }

    /// Enable one remappable interrupt source for an assigned device on a unique vector.
    pub fn route_interrupt(
        &mut self,
        assignment: &Assignment,
        device: DeviceId,
        source: u8,
        vector: VectorId,
    ) -> Result<InterruptRoute, DeviceError> {
        let slot = self.validate_assignment_for_device(device, assignment)?;
        if !slot.isolation.interrupt_remapping {
            return Err(DeviceError::InterruptIsolationUnavailable);
        }
        if source >= slot.isolation.interrupt_sources {
            return Err(DeviceError::IrqSourceOutOfRange);
        }
        for route in self.routes.iter().flatten() {
            if route.active {
                if route.device == device && route.source == source {
                    return Err(DeviceError::InterruptSourceInUse);
                }
                if route.vector == vector {
                    return Err(DeviceError::VectorInUse);
                }
            }
        }
        let route_index = free_table_slot(&self.routes).ok_or(DeviceError::RouteTableFull)?;
        let generation = fresh_generation(&self.routes, route_index)?;
        let route = RouteSlot {
            active: true,
            generation,
            device,
            source,
            vector,
            owner_assignment: assignment.id,
            owner_client: assignment.client,
        };
        let Some(entry) = self.routes.get_mut(route_index) else {
            return Err(DeviceError::RouteTableFull);
        };
        *entry = Some(route);
        self.stats.routes_enabled += 1;
        Ok(InterruptRoute {
            slot: route_index as u16,
            generation,
        })
    }

    /// Disable an interrupt route and invalidate pending deliveries from it.
    pub fn unroute_interrupt(
        &mut self,
        assignment: &Assignment,
        route: InterruptRoute,
    ) -> Result<(), DeviceError> {
        let route_index = usize::from(route.slot);
        let Some(route_slot) = self
            .routes
            .get(route_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::StaleInterruptRoute);
        };
        if !route_slot.active || route_slot.generation != route.generation {
            return Err(DeviceError::StaleInterruptRoute);
        }
        if route_slot.owner_assignment != assignment.id
            || route_slot.owner_client != assignment.client
        {
            return Err(DeviceError::InterruptRouteOwnerMismatch);
        }
        let _ = self.validate_assignment_live(assignment)?;
        let Some(entry) = self.routes.get_mut(route_index).and_then(Option::as_mut) else {
            return Err(DeviceError::StaleInterruptRoute);
        };
        entry.active = false;
        entry.generation = invalidate_generation(entry.generation);
        self.stats.routes_disabled += 1;
        self.invalidate_pending_for_route(route_index);
        Ok(())
    }

    fn invalidate_pending_for_route(&mut self, route_index: usize) {
        for index in 0..MAX_PENDING_INTERRUPTS {
            let matches = self
                .pending
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|pending| pending.active && pending.route_index == route_index);
            if matches {
                if let Some(pending) = self.pending.get_mut(index).and_then(Option::as_mut) {
                    pending.active = false;
                    pending.generation = invalidate_generation(pending.generation);
                }
                self.stats.interrupts_invalidated += 1;
            }
        }
    }

    /// Simulate an interrupt from a device requester ID and enqueue a bounded delivery.
    ///
    /// Routes are keyed by requester ID/BDF and source, so another device cannot inject onto a
    /// neighbor's vector through this remapped path.
    pub fn simulate_interrupt(
        &mut self,
        requester: PciBdf,
        source: u8,
    ) -> Result<InterruptDelivery, DeviceError> {
        let Some(device_id) = self.device_by_bdf(requester) else {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::UnknownRequester);
        };
        let device = *self.device_slot(device_id)?;
        if device.status != DeviceStatus::Assigned {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::InterruptUnrouted);
        }
        let mut matched_route: Option<(usize, RouteSlot)> = None;
        for (index, route) in self.routes.iter().enumerate() {
            let Some(route) = route else {
                continue;
            };
            if route.active && route.device == device_id && route.source == source {
                matched_route = Some((index, *route));
                break;
            }
        }
        let Some((route_index, route)) = matched_route else {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::InterruptUnrouted);
        };
        if device.assignment != Some(route.owner_assignment) {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::InterruptUnrouted);
        }
        let Some(pending_index) = free_table_slot(&self.pending) else {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::InterruptQueueFull);
        };
        let generation = match fresh_generation(&self.pending, pending_index) {
            Ok(generation) => generation,
            Err(error) => {
                self.stats.interrupts_dropped += 1;
                return Err(error);
            }
        };
        let pending = PendingSlot {
            active: true,
            generation,
            route_index,
            route_generation: route.generation,
            owner_assignment: route.owner_assignment,
            owner_client: route.owner_client,
            device: route.device,
            source: route.source,
            vector: route.vector,
        };
        let Some(entry) = self.pending.get_mut(pending_index) else {
            self.stats.interrupts_dropped += 1;
            return Err(DeviceError::InterruptQueueFull);
        };
        *entry = Some(pending);
        self.stats.interrupts_delivered += 1;
        Ok(InterruptDelivery {
            slot: pending_index as u16,
            generation,
            device: route.device,
            source: route.source,
            vector: route.vector,
        })
    }

    /// Acknowledge a pending delivery. Only the owning assignment may consume its token.
    pub fn ack_interrupt(
        &mut self,
        assignment: &Assignment,
        delivery: InterruptDelivery,
    ) -> Result<InterruptAck, DeviceError> {
        let pending_index = usize::from(delivery.slot);
        let Some(pending) = self
            .pending
            .get(pending_index)
            .and_then(Option::as_ref)
            .copied()
        else {
            return Err(DeviceError::StaleInterrupt);
        };
        if !pending.active
            || pending.generation != delivery.generation
            || pending.device != delivery.device
            || pending.source != delivery.source
            || pending.vector != delivery.vector
        {
            return Err(DeviceError::StaleInterrupt);
        }
        if pending.owner_assignment != assignment.id || pending.owner_client != assignment.client {
            return Err(DeviceError::InterruptOwnerMismatch);
        }
        let _ = self.validate_assignment_live(assignment)?;
        let Some(entry) = self.pending.get_mut(pending_index).and_then(Option::as_mut) else {
            return Err(DeviceError::StaleInterrupt);
        };
        entry.active = false;
        entry.generation = invalidate_generation(entry.generation);
        self.stats.interrupts_acknowledged += 1;
        Ok(InterruptAck {
            device: pending.device,
            source: pending.source,
            vector: pending.vector,
        })
    }

    /// Number of queued unacknowledged interrupt deliveries.
    #[must_use]
    pub fn pending_interrupt_count(&self) -> usize {
        self.pending
            .iter()
            .flatten()
            .filter(|pending| pending.active)
            .count()
    }

    /// Begin reset of a device's entire IOMMU group, tearing down any active assignment.
    ///
    /// Teardown revokes mappings, routes, pending deliveries, and buffers before entering the
    /// reset state so no client capability or DMA buffer remains usable.
    pub fn begin_reset(
        &mut self,
        device: DeviceId,
        cause: ResetCause,
    ) -> Result<ResetTicket, DeviceError> {
        let slot = *self.device_slot(device)?;
        match slot.status {
            DeviceStatus::Quarantined => return Err(DeviceError::DeviceQuarantined),
            DeviceStatus::Resetting => return Err(DeviceError::ResetInProgress),
            DeviceStatus::Available | DeviceStatus::Assigned => {}
        }
        let group = slot.group;
        let group_slot = *self.group_slot(group)?;
        if group_slot.active_reset.is_some() {
            return Err(DeviceError::ResetInProgress);
        }
        let reset_id = self
            .next_reset_id
            .checked_add(1)
            .ok_or(DeviceError::IdSpaceExhausted)?;
        let cleanup = if slot.status == DeviceStatus::Assigned {
            let Some(domain_id) = slot.domain else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DomainAssignmentMismatch,
                ));
            };
            let domain_index = usize::from(domain_id.0);
            let Some(domain) = self.domains.get(domain_index).and_then(Option::as_ref) else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DomainAssignmentMismatch,
                ));
            };
            if !domain.active || Some(domain.assignment_id) != slot.assignment {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DomainAssignmentMismatch,
                ));
            }
            self.teardown_domain(domain_index)
        } else {
            CleanupReport::default()
        };
        self.next_reset_id = reset_id;
        if let Ok(group_entry) = self.group_slot_mut(group) {
            group_entry.active_reset = Some(reset_id);
        }
        let (members, count) = self.group_members(group);
        for &index in members.iter().take(count) {
            if let Some(member) = self.devices.get_mut(index).and_then(Option::as_mut) {
                member.status = DeviceStatus::Resetting;
                member.assignment = None;
                member.domain = None;
                member.generation = member.generation.saturating_add(1);
            }
        }
        self.stats.resets_started += 1;
        Ok(ResetTicket {
            group,
            reset_id,
            cause,
            cleanup,
        })
    }

    /// Complete an in-progress reset with the supplied simulated hardware outcome.
    ///
    /// Any outcome other than a clean confirmed reset quarantines the whole group permanently
    /// for this manager. A confirmed-clean outcome for a group whose members lack reset support
    /// is refused and also leaves the group quarantined.
    pub fn complete_reset(
        &mut self,
        ticket: ResetTicket,
        outcome: ResetOutcome,
    ) -> Result<ResetCompletion, DeviceError> {
        let group_slot = *self
            .group_slot(ticket.group)
            .map_err(|_| DeviceError::StaleResetTicket)?;
        if group_slot.active_reset != Some(ticket.reset_id) {
            return Err(DeviceError::StaleResetTicket);
        }
        let (members, count) = self.group_members(ticket.group);
        if count == 0 {
            return Err(DeviceError::StaleResetTicket);
        }
        for &index in members.iter().take(count) {
            let Some(member) = self.devices.get(index).and_then(Option::as_ref) else {
                return Err(DeviceError::StaleResetTicket);
            };
            if member.status != DeviceStatus::Resetting {
                return Err(DeviceError::StaleResetTicket);
            }
        }
        let (_, _, reset_supported) = self
            .group_isolation(ticket.group)
            .map_err(|_| DeviceError::StaleResetTicket)?;
        let clean = outcome == ResetOutcome::ConfirmedClean && reset_supported;
        let new_status = if clean {
            DeviceStatus::Available
        } else {
            DeviceStatus::Quarantined
        };
        if let Ok(group_entry) = self.group_slot_mut(ticket.group) {
            group_entry.active_reset = None;
        }
        for &index in members.iter().take(count) {
            if let Some(member) = self.devices.get_mut(index).and_then(Option::as_mut) {
                member.status = new_status;
                member.assignment = None;
                member.domain = None;
                member.generation = member.generation.saturating_add(1);
            }
        }
        if clean {
            self.stats.resets_completed_clean += 1;
        } else {
            self.stats.resets_quarantined += 1;
            self.stats.devices_quarantined += count as u64;
        }
        if outcome == ResetOutcome::ConfirmedClean && !reset_supported {
            return Err(DeviceError::ResetUnsupported);
        }
        Ok(ResetCompletion {
            group: ticket.group,
            outcome,
            status: new_status,
            devices: count as u32,
            quarantined: !clean,
        })
    }

    /// Current manager counters.
    #[must_use]
    pub fn stats(&self) -> ManagerStats {
        self.stats
    }

    /// Validate every table invariant and return an audit snapshot.
    ///
    /// This is a self-consistency check over the simulated model only.
    pub fn audit(&self) -> Result<AuditReport, DeviceError> {
        let mut report = AuditReport {
            devices_bound: 0,
            devices_assigned: 0,
            devices_resetting: 0,
            devices_quarantined: 0,
            groups: 0,
            clients_registered: 0,
            active_domains: 0,
            active_buffers: 0,
            active_mappings: 0,
            active_routes: 0,
            pending_interrupts: 0,
            allocated_frames: 0,
        };

        for group in self.groups.iter().flatten() {
            let (members, count) = self.group_members(group.id);
            if count == 0 {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::GroupWithoutDevices,
                ));
            }
            report.groups += 1;
            let Some(first) = members
                .first()
                .copied()
                .and_then(|index| self.devices.get(index))
                .and_then(Option::as_ref)
            else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DeviceGroupInconsistent,
                ));
            };
            for &index in members.iter().take(count) {
                let Some(device) = self.devices.get(index).and_then(Option::as_ref) else {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DeviceGroupInconsistent,
                    ));
                };
                if device.status != first.status
                    || device.assignment != first.assignment
                    || device.domain != first.domain
                {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DeviceGroupInconsistent,
                    ));
                }
            }
            let resetting = first.status == DeviceStatus::Resetting;
            if resetting != group.active_reset.is_some() {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DeviceGroupInconsistent,
                ));
            }
            match first.status {
                DeviceStatus::Assigned => {
                    let Some(domain_id) = first.domain else {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DomainAssignmentMismatch,
                        ));
                    };
                    let Some(assignment_id) = first.assignment else {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DomainAssignmentMismatch,
                        ));
                    };
                    let Some(domain) = self
                        .domains
                        .get(usize::from(domain_id.0))
                        .and_then(Option::as_ref)
                    else {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DomainAssignmentMismatch,
                        ));
                    };
                    if !domain.active
                        || domain.group != group.id
                        || domain.assignment_id != assignment_id
                    {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DomainAssignmentMismatch,
                        ));
                    }
                    let active_for_group = self
                        .domains
                        .iter()
                        .flatten()
                        .filter(|domain| domain.active && domain.group == group.id)
                        .count();
                    if active_for_group != 1 {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DuplicateActiveGroupDomain,
                        ));
                    }
                }
                DeviceStatus::Available | DeviceStatus::Resetting | DeviceStatus::Quarantined => {
                    if first.assignment.is_some() || first.domain.is_some() {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DeviceGroupInconsistent,
                        ));
                    }
                }
            }
        }

        for (index, slot) in self.devices.iter().enumerate() {
            let Some(device) = slot else {
                continue;
            };
            if usize::from(device.id.0) != index {
                return Err(DeviceError::AuditFailed(AuditViolation::DeviceSlotMismatch));
            }
            if self.group_slot(device.group).is_err() {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DeviceGroupInconsistent,
                ));
            }
            report.devices_bound += 1;
            match device.status {
                DeviceStatus::Available => {}
                DeviceStatus::Assigned => {
                    report.devices_assigned += 1;
                    if device.assignment.is_none() || device.domain.is_none() {
                        return Err(DeviceError::AuditFailed(
                            AuditViolation::DeviceGroupInconsistent,
                        ));
                    }
                }
                DeviceStatus::Resetting => report.devices_resetting += 1,
                DeviceStatus::Quarantined => report.devices_quarantined += 1,
            }
        }
        report.clients_registered = self.clients.iter().flatten().count();

        for (index, slot) in self.domains.iter().enumerate() {
            let Some(domain) = slot else {
                continue;
            };
            if !domain.active {
                continue;
            }
            report.active_domains += 1;
            let domain_id = DomainId(index as u16);
            let (members, count) = self.group_members(domain.group);
            if count == 0 {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::DomainAssignmentMismatch,
                ));
            }
            for &member_index in members.iter().take(count) {
                let Some(device) = self.devices.get(member_index).and_then(Option::as_ref) else {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DomainAssignmentMismatch,
                    ));
                };
                if device.status != DeviceStatus::Assigned
                    || device.assignment != Some(domain.assignment_id)
                    || device.domain != Some(domain_id)
                {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DomainAssignmentMismatch,
                    ));
                }
            }
        }

        let mut expected_frames = [false; MAX_PHYS_FRAMES];
        for (index, slot) in self.buffers.iter().enumerate() {
            let Some(buffer) = slot else {
                continue;
            };
            if !buffer.active {
                continue;
            }
            report.active_buffers += 1;
            let Some(domain) = self
                .domains
                .get(usize::from(buffer.domain.0))
                .and_then(Option::as_ref)
            else {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanBuffer));
            };
            if !domain.active
                || domain.assignment_id != buffer.owner_assignment
                || domain.owner != buffer.owner_client
            {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanBuffer));
            }
            if buffer.pages == 0 || buffer.pages > MAX_BUFFER_PAGES {
                return Err(DeviceError::AuditFailed(AuditViolation::FrameRangeInvalid));
            }
            let range_start = usize::from(buffer.phys_start);
            let range_end = range_start.saturating_add(usize::from(buffer.pages));
            if range_end > MAX_PHYS_FRAMES {
                return Err(DeviceError::AuditFailed(AuditViolation::FrameRangeInvalid));
            }
            for offset in 0..usize::from(buffer.pages) {
                let frame_index = range_start + offset;
                let Some(marked) = expected_frames.get_mut(frame_index) else {
                    return Err(DeviceError::AuditFailed(AuditViolation::FrameRangeInvalid));
                };
                if *marked {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::FrameAccountingMismatch,
                    ));
                }
                *marked = true;
            }
            if buffer.mapped {
                let Some(mapping_index) = buffer.mapping else {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::BufferMappingMismatch,
                    ));
                };
                let Some(mapping) = self.mappings.get(mapping_index).and_then(Option::as_ref)
                else {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::BufferMappingMismatch,
                    ));
                };
                if !mapping.active
                    || mapping.domain != buffer.domain
                    || mapping.buffer_index != index
                    || mapping.buffer_generation != buffer.generation
                    || mapping.owner_assignment != buffer.owner_assignment
                    || mapping.owner_client != buffer.owner_client
                {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::BufferMappingMismatch,
                    ));
                }
            } else if buffer.mapping.is_some() {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::BufferMappingMismatch,
                ));
            }
        }

        for (index, slot) in self.mappings.iter().enumerate() {
            let Some(mapping) = slot else {
                continue;
            };
            if !mapping.active {
                continue;
            }
            report.active_mappings += 1;
            let Some(domain) = self
                .domains
                .get(usize::from(mapping.domain.0))
                .and_then(Option::as_ref)
            else {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
            };
            if !domain.active
                || domain.assignment_id != mapping.owner_assignment
                || domain.owner != mapping.owner_client
            {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
            }
            let Some(buffer) = self
                .buffers
                .get(mapping.buffer_index)
                .and_then(Option::as_ref)
            else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::MappingBufferMismatch,
                ));
            };
            if !buffer.active
                || buffer.generation != mapping.buffer_generation
                || buffer.domain != mapping.domain
                || !buffer.mapped
                || buffer.mapping != Some(index)
                || buffer.owner_assignment != mapping.owner_assignment
                || buffer.owner_client != mapping.owner_client
            {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::MappingBufferMismatch,
                ));
            }
            if mapping.pages == 0
                || mapping.pages > MAX_BUFFER_PAGES
                || !mapping.iova.is_multiple_of(PAGE_SIZE)
            {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
            }
            let Some(current_end) = mapping_end(mapping) else {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
            };
            if current_end > IOMMU_IOVA_LIMIT {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
            }
            for (other_index, other_slot) in self.mappings.iter().enumerate() {
                if other_index == index {
                    continue;
                }
                let Some(other) = other_slot else {
                    continue;
                };
                if !other.active || other.domain != mapping.domain {
                    continue;
                }
                let Some(other_end) = mapping_end(other) else {
                    return Err(DeviceError::AuditFailed(AuditViolation::OrphanMapping));
                };
                if mapping.iova < other_end && other.iova < current_end {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DuplicateIovaMapping,
                    ));
                }
            }
        }

        for (index, allocated) in self.frames.iter().enumerate() {
            let expected = expected_frames.get(index).copied().unwrap_or(false);
            if *allocated != expected {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::FrameAccountingMismatch,
                ));
            }
            if expected {
                report.allocated_frames += 1;
            }
        }

        for (index, slot) in self.routes.iter().enumerate() {
            let Some(route) = slot else {
                continue;
            };
            if !route.active {
                continue;
            }
            report.active_routes += 1;
            let Some(device) = self
                .devices
                .get(usize::from(route.device.0))
                .and_then(Option::as_ref)
            else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::RouteAssignmentMismatch,
                ));
            };
            if device.status != DeviceStatus::Assigned
                || device.assignment != Some(route.owner_assignment)
                || !device.isolation.interrupt_remapping
                || route.source >= device.isolation.interrupt_sources
            {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::RouteAssignmentMismatch,
                ));
            }
            let Some(domain) = self
                .domains
                .iter()
                .flatten()
                .find(|domain| domain.active && domain.assignment_id == route.owner_assignment)
            else {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::RouteAssignmentMismatch,
                ));
            };
            if domain.owner != route.owner_client || domain.group != device.group {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::RouteAssignmentMismatch,
                ));
            }
            for (other_index, other_slot) in self.routes.iter().enumerate() {
                if other_index == index {
                    continue;
                }
                let Some(other) = other_slot else {
                    continue;
                };
                if !other.active {
                    continue;
                }
                if other.device == route.device && other.source == route.source {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DuplicateRouteSource,
                    ));
                }
                if other.vector == route.vector {
                    return Err(DeviceError::AuditFailed(
                        AuditViolation::DuplicateRouteVector,
                    ));
                }
            }
        }

        for slot in self.pending.iter().flatten() {
            if !slot.active {
                continue;
            }
            report.pending_interrupts += 1;
            let Some(route) = self.routes.get(slot.route_index).and_then(Option::as_ref) else {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanInterrupt));
            };
            if !route.active
                || route.generation != slot.route_generation
                || route.owner_assignment != slot.owner_assignment
                || route.owner_client != slot.owner_client
                || route.device != slot.device
                || route.source != slot.source
                || route.vector != slot.vector
            {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::InterruptRouteMismatch,
                ));
            }
            let Some(domain) = self
                .domains
                .iter()
                .flatten()
                .find(|domain| domain.active && domain.assignment_id == slot.owner_assignment)
            else {
                return Err(DeviceError::AuditFailed(AuditViolation::OrphanInterrupt));
            };
            if domain.owner != slot.owner_client {
                return Err(DeviceError::AuditFailed(
                    AuditViolation::InterruptRouteMismatch,
                ));
            }
        }

        Ok(report)
    }
}
