#![allow(clippy::expect_used)]

//! Deterministic contract tests for the simulated auxiliary kernel device-isolation state
//! machine. These tests prove software protocol behavior only; physical isolation is BLOCKED.

use auxos_kernel_devices::sim;
use auxos_kernel_devices::{
    AuditReport, ClientId, ClientTrust, DeviceError, DeviceFirmwareProfile, DeviceId,
    DeviceManager, DeviceStatus, DmaAccess, DmaPerms, GroupId, IOMMU_IOVA_LIMIT, MAX_BUFFER_PAGES,
    MAX_CLIENTS, MAX_DOMAINS, MAX_PENDING_INTERRUPTS, PAGE_SIZE, PciBdf, PciError, ResetCause,
    ResetOutcome, SIMULATED_PHYS_BASE, SimulatedPciFabric, SimulatedPciFunction, VectorId,
};

fn manager() -> DeviceManager {
    let fabric = sim::reference_fabric().expect("simulated fabric");
    let discovery = fabric.enumerate().expect("simulated discovery");
    DeviceManager::bind(&discovery, sim::reference_profiles()).expect("simulated bind")
}

fn device_id(manager: &DeviceManager, bdf: PciBdf) -> DeviceId {
    manager
        .device_by_bdf(bdf)
        .expect("bound simulated endpoint")
}

fn register(manager: &mut DeviceManager, id: u16, trust: ClientTrust) -> ClientId {
    let client = ClientId(id);
    manager
        .register_client(client, trust)
        .expect("register client");
    client
}

fn raw_function(bdf: PciBdf) -> SimulatedPciFunction {
    SimulatedPciFunction {
        bdf,
        vendor_id: sim::SIMULATED_VENDOR_ID,
        device_id: 0x7777,
        revision: 0x00,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        secondary_bus: None,
        subsystem_vendor: sim::SIMULATED_VENDOR_ID,
        subsystem_device: 0x7778,
    }
}

fn bridge_function(bdf: PciBdf, secondary_bus: u8) -> SimulatedPciFunction {
    SimulatedPciFunction {
        bdf,
        vendor_id: sim::SIMULATED_VENDOR_ID,
        device_id: 0x00b0,
        revision: 0x01,
        base_class: 0x06,
        subclass: 0x04,
        prog_if: 0x00,
        header_type: 0x01,
        secondary_bus: Some(secondary_bus),
        subsystem_vendor: sim::SIMULATED_VENDOR_ID,
        subsystem_device: 0x00b1,
    }
}

fn assert_clean(manager: &DeviceManager) -> AuditReport {
    let report = manager.audit().expect("audit");
    assert_eq!(report.active_domains, 0);
    assert_eq!(report.active_buffers, 0);
    assert_eq!(report.active_mappings, 0);
    assert_eq!(report.active_routes, 0);
    assert_eq!(report.pending_interrupts, 0);
    assert_eq!(report.allocated_frames, 0);
    assert_eq!(report.devices_assigned, 0);
    assert_eq!(report.devices_resetting, 0);
    assert!(report.is_leak_free());
    report
}

#[test]
fn pci_enumeration_and_binding() {
    let fabric = sim::reference_fabric().expect("simulated fabric");
    let discovery = fabric.enumerate().expect("simulated enumeration");
    assert_eq!(sim::SIMULATION_LABEL, "simulated_fixture");
    assert_eq!(sim::PHYSICAL_ISOLATION_STATUS, "blocked");
    assert_eq!(discovery.len(), 8);
    assert_eq!(discovery.endpoint_count(), 7);
    assert_eq!(discovery.bridge_count(), 1);
    assert!(!discovery.is_empty());

    let bridge = discovery.find(sim::BRIDGE_BDF).expect("bridge discovered");
    assert!(bridge.is_bridge);
    assert_eq!(bridge.secondary_bus, Some(1));
    assert_eq!(bridge.vendor_id, sim::SIMULATED_VENDOR_ID);
    assert_eq!(bridge.device_id, 0x00b0);
    assert_eq!((bridge.base_class, bridge.subclass), (0x06, 0x04));
    assert_eq!(bridge.header_type, 0x01);
    assert_eq!(bridge.requester_id(), 0x00e0);

    let isolated = discovery
        .find(sim::ISOLATED_ENDPOINT)
        .expect("isolated endpoint discovered");
    assert!(!isolated.is_bridge);
    assert_eq!(isolated.vendor_id, sim::SIMULATED_VENDOR_ID);
    assert_eq!(isolated.device_id, 0x0030);
    assert_eq!(isolated.revision, 0x02);
    assert_eq!(isolated.subsystem_vendor, sim::SIMULATED_VENDOR_ID);
    assert_eq!(isolated.subsystem_device, 0x0030);
    assert_eq!(isolated.requester_id(), 3u16 << 3);

    for bdf in [
        sim::MULTIFUNCTION_ENDPOINT_0,
        sim::MULTIFUNCTION_ENDPOINT_1,
        sim::INSUFFICIENT_ENDPOINT,
        sim::RESET_UNSUPPORTED_ENDPOINT,
        sim::TAINTED_GROUP_PRIMARY,
        sim::TAINTED_GROUP_PEER,
    ] {
        assert!(discovery.find(bdf).is_some());
    }
    assert!(discovery.find(PciBdf::new(2, 0, 0)).is_none());

    let manager = DeviceManager::bind(&discovery, sim::reference_profiles()).expect("bind");
    assert_eq!(manager.device_count(), 7);
    assert_eq!(manager.stats().bridges_skipped, 1);
    assert!(manager.device_by_bdf(sim::BRIDGE_BDF).is_none());
    for bdf in [
        sim::ISOLATED_ENDPOINT,
        sim::MULTIFUNCTION_ENDPOINT_0,
        sim::MULTIFUNCTION_ENDPOINT_1,
        sim::INSUFFICIENT_ENDPOINT,
        sim::RESET_UNSUPPORTED_ENDPOINT,
        sim::TAINTED_GROUP_PRIMARY,
        sim::TAINTED_GROUP_PEER,
    ] {
        let id = device_id(&manager, bdf);
        let info = manager.device_info(id).expect("device info");
        assert_eq!(info.id, id);
        assert_eq!(info.function.bdf, bdf);
        assert_eq!(info.status, DeviceStatus::Available);
        assert_eq!(info.generation, 1);
    }
    let report = assert_clean(&manager);
    assert_eq!(report.devices_bound, 7);
    assert_eq!(report.groups, 5);
    assert_eq!(report.clients_registered, 0);

    assert_eq!(
        DeviceManager::bind(&discovery, &sim::REFERENCE_PROFILES[..6])
            .expect_err("missing profile"),
        DeviceError::MissingFirmwareProfile
    );
    let mut extra = sim::REFERENCE_PROFILES[0];
    extra.bdf = PciBdf::new(0, 0, 1);
    assert_eq!(
        DeviceManager::bind(&discovery, &[extra]).expect_err("unknown profile"),
        DeviceError::UnknownFirmwareProfile
    );
    assert_eq!(
        DeviceManager::bind(
            &discovery,
            &[sim::REFERENCE_PROFILES[0], sim::REFERENCE_PROFILES[0]]
        )
        .expect_err("duplicate profile"),
        DeviceError::DuplicateFirmwareProfile
    );
    let mut invalid_sources = sim::REFERENCE_PROFILES[0];
    invalid_sources.interrupt_sources = 9;
    assert_eq!(
        DeviceManager::bind(&discovery, &[invalid_sources]).expect_err("invalid profile"),
        DeviceError::InvalidFirmwareProfile
    );
    let mut invalid_bdf = sim::REFERENCE_PROFILES[0];
    invalid_bdf.bdf = PciBdf::new(0, 32, 0);
    assert_eq!(
        DeviceManager::bind(&discovery, &[invalid_bdf]).expect_err("invalid bdf"),
        DeviceError::InvalidFirmwareProfile
    );
}

#[test]
fn pci_enumeration_rejects_malformed_fixtures() {
    let empty = SimulatedPciFabric::new();
    assert_eq!(
        empty.enumerate().expect_err("empty fabric"),
        PciError::NoRootDevices
    );

    let mut duplicate = SimulatedPciFabric::new();
    duplicate
        .insert(raw_function(PciBdf::new(0, 1, 0)))
        .expect("first insert");
    assert_eq!(
        duplicate
            .insert(raw_function(PciBdf::new(0, 1, 0)))
            .expect_err("duplicate"),
        PciError::DuplicateFunction
    );
    assert_eq!(
        duplicate
            .insert(raw_function(PciBdf::new(0, 32, 0)))
            .expect_err("invalid bdf"),
        PciError::InvalidBdf
    );

    let mut full = SimulatedPciFabric::new();
    for device in 0..32u8 {
        full.insert(raw_function(PciBdf::new(0, device, 0)))
            .expect("insert capacity");
    }
    assert_eq!(
        full.insert(raw_function(PciBdf::new(1, 0, 0)))
            .expect_err("fabric full"),
        PciError::FunctionTableFull
    );

    let mut bridge_zero = SimulatedPciFabric::new();
    bridge_zero
        .insert(bridge_function(PciBdf::new(0, 1, 0), 0))
        .expect("insert bridge");
    assert_eq!(
        bridge_zero.enumerate().expect_err("bridge bus zero"),
        PciError::InvalidBridgeBus
    );

    let mut bridge_alias = SimulatedPciFabric::new();
    bridge_alias
        .insert(bridge_function(PciBdf::new(0, 1, 0), 2))
        .expect("first bridge");
    bridge_alias
        .insert(bridge_function(PciBdf::new(0, 2, 0), 2))
        .expect("second bridge");
    assert_eq!(
        bridge_alias.enumerate().expect_err("bridge alias"),
        PciError::DuplicateBridgeBus
    );

    let mut too_many_buses = SimulatedPciFabric::new();
    for bus in 0..16u8 {
        too_many_buses
            .insert(bridge_function(PciBdf::new(bus, 0, 0), bus + 1))
            .expect("insert bridge chain");
    }
    assert_eq!(
        too_many_buses.enumerate().expect_err("bus capacity"),
        PciError::BusTableFull
    );

    let mut too_many_functions = SimulatedPciFabric::new();
    for device in 0..25u8 {
        too_many_functions
            .insert(raw_function(PciBdf::new(0, device, 0)))
            .expect("insert endpoint");
    }
    assert_eq!(
        too_many_functions
            .enumerate()
            .expect_err("discovery capacity"),
        PciError::DiscoveryTableFull
    );

    let mut single_function = SimulatedPciFabric::new();
    single_function
        .insert(raw_function(PciBdf::new(0, 2, 0)))
        .expect("function 0");
    single_function
        .insert(raw_function(PciBdf::new(0, 2, 1)))
        .expect("hidden function 1");
    let discovery = single_function.enumerate().expect("enumerate single");
    assert_eq!(discovery.len(), 1);
    assert!(discovery.find(PciBdf::new(0, 2, 1)).is_none());

    let mut many = SimulatedPciFabric::new();
    for device in 0..17u8 {
        many.insert(raw_function(PciBdf::new(0, device, 0)))
            .expect("insert endpoint");
    }
    let many_discovery = many.enumerate().expect("discover many");
    let many_profiles: Vec<DeviceFirmwareProfile> = (0..17u8)
        .map(|device| DeviceFirmwareProfile {
            bdf: PciBdf::new(0, device, 0),
            iommu_group: GroupId(1),
            dma_remapping: true,
            interrupt_remapping: true,
            peer_isolated: true,
            reset_supported: true,
            interrupt_sources: 1,
        })
        .collect();
    assert_eq!(
        DeviceManager::bind(&many_discovery, &many_profiles).expect_err("device table"),
        DeviceError::DeviceTableFull
    );

    let mut groups = SimulatedPciFabric::new();
    for device in 0..9u8 {
        groups
            .insert(raw_function(PciBdf::new(0, device, 0)))
            .expect("insert endpoint");
    }
    let group_discovery = groups.enumerate().expect("discover groups");
    let group_profiles: Vec<DeviceFirmwareProfile> = (0..9u8)
        .map(|device| DeviceFirmwareProfile {
            bdf: PciBdf::new(0, device, 0),
            iommu_group: GroupId(u16::from(device) + 1),
            dma_remapping: true,
            interrupt_remapping: true,
            peer_isolated: true,
            reset_supported: true,
            interrupt_sources: 1,
        })
        .collect();
    assert_eq!(
        DeviceManager::bind(&group_discovery, &group_profiles).expect_err("group table"),
        DeviceError::GroupTableFull
    );
}

#[test]
fn insufficient_isolation_is_unavailable_to_untrusted_clients() {
    let mut manager = manager();
    let untrusted = register(&mut manager, 1, ClientTrust::Untrusted);
    let trusted = register(&mut manager, 2, ClientTrust::Trusted);

    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let insufficient = device_id(&manager, sim::INSUFFICIENT_ENDPOINT);
    let multi0 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_0);
    let multi1 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_1);
    let tainted0 = device_id(&manager, sim::TAINTED_GROUP_PRIMARY);
    let tainted1 = device_id(&manager, sim::TAINTED_GROUP_PEER);
    let reset_unsupported = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);

    let iso_report = manager.isolation_report(isolated).expect("isolated report");
    assert_eq!(iso_report.group, sim::GROUP_ISOLATED);
    assert!(
        manager
            .group_size(sim::GROUP_ISOLATED)
            .is_ok_and(|size| size == 1)
    );
    assert_eq!(iso_report.group_size, 1);
    assert!(iso_report.dma_remapping);
    assert!(iso_report.interrupt_remapping);
    assert!(iso_report.peer_isolated);
    assert!(iso_report.untrusted_assignable);
    assert!(!iso_report.group_assignment_required);
    assert!(iso_report.reset_supported);
    assert_eq!(iso_report.interrupt_sources, 8);

    let insufficient_report = manager
        .isolation_report(insufficient)
        .expect("insufficient report");
    assert_eq!(insufficient_report.group, sim::GROUP_INSUFFICIENT);
    assert_eq!(insufficient_report.group_size, 1);
    assert!(!insufficient_report.dma_remapping);
    assert!(!insufficient_report.interrupt_remapping);
    assert!(!insufficient_report.peer_isolated);
    assert!(!insufficient_report.untrusted_assignable);

    let multi0_report = manager.isolation_report(multi0).expect("multi0 report");
    assert_eq!(multi0_report.group_size, 2);
    assert!(multi0_report.untrusted_assignable);
    assert!(multi0_report.group_assignment_required);

    let tainted0_report = manager.isolation_report(tainted0).expect("tainted0 report");
    assert!(tainted0_report.dma_remapping);
    assert!(tainted0_report.interrupt_remapping);
    assert!(tainted0_report.peer_isolated);
    assert_eq!(tainted0_report.group_size, 2);
    assert!(!tainted0_report.untrusted_assignable);
    let tainted1_report = manager.isolation_report(tainted1).expect("tainted1 report");
    assert!(!tainted1_report.peer_isolated);
    assert!(!tainted1_report.untrusted_assignable);

    let reset_report = manager
        .isolation_report(reset_unsupported)
        .expect("reset report");
    assert!(!reset_report.reset_supported);
    assert!(reset_report.untrusted_assignable);
    assert_eq!(reset_report.interrupt_sources, 1);

    assert_eq!(
        manager
            .assign_device(insufficient, untrusted)
            .expect_err("untrusted refusal"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(manager.stats().insufficient_isolation_denials, 1);
    assert_eq!(
        manager.device_info(insufficient).expect("info").status,
        DeviceStatus::Available
    );
    let _ = assert_clean(&manager);

    assert_eq!(
        manager
            .assign_device(tainted0, untrusted)
            .expect_err("tainted group device refusal"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_PEER_TAINTED, untrusted)
            .expect_err("tainted group refusal"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(manager.stats().insufficient_isolation_denials, 3);
    assert_eq!(
        manager.device_info(tainted0).expect("info").status,
        DeviceStatus::Available
    );
    assert_eq!(
        manager.device_info(tainted1).expect("info").status,
        DeviceStatus::Available
    );

    assert_eq!(
        manager
            .assign_device(multi0, untrusted)
            .expect_err("group assignment required"),
        DeviceError::GroupAssignmentRequired
    );
    assert_eq!(manager.stats().insufficient_isolation_denials, 3);
    let group_assignment = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, untrusted)
        .expect("group assignment");
    assert!(group_assignment.isolation_enforced());
    assert_eq!(group_assignment.group(), sim::GROUP_MULTIFUNCTION_ISOLATED);
    assert_eq!(
        manager.device_info(multi0).expect("multi0").status,
        DeviceStatus::Assigned
    );
    assert_eq!(
        manager.device_info(multi1).expect("multi1").status,
        DeviceStatus::Assigned
    );
    let cleanup = manager
        .release_assignment(&group_assignment)
        .expect("release group");
    assert_eq!(cleanup.assignments_released, 1);
    assert_eq!(cleanup.devices_released, 2);
    assert_eq!(cleanup.domains_released, 1);
    assert_eq!(
        manager.device_info(multi0).expect("multi0").status,
        DeviceStatus::Available
    );
    assert_eq!(
        manager
            .allocate_buffer(&group_assignment, multi0, 1)
            .expect_err("stale group assignment"),
        DeviceError::StaleAssignment
    );

    let degraded = manager
        .assign_device(insufficient, trusted)
        .expect("trusted degraded assignment");
    assert!(!degraded.isolation_enforced());
    assert_eq!(degraded.client(), trusted);
    assert_eq!(
        manager.device_info(insufficient).expect("info").status,
        DeviceStatus::Assigned
    );
    assert_eq!(
        manager
            .route_interrupt(&degraded, insufficient, 0, VectorId(0x30))
            .expect_err("no interrupt remapping"),
        DeviceError::InterruptIsolationUnavailable
    );
    let buffer = manager
        .allocate_buffer(&degraded, insufficient, 1)
        .expect("degraded buffer");
    let _mapping = manager
        .map_buffer(&degraded, insufficient, buffer, 0, DmaPerms::READ_ONLY)
        .expect("degraded mapping");
    let translation = manager
        .translate(insufficient, 0, 8, DmaAccess::Read)
        .expect("degraded simulated read");
    assert_eq!(translation.len, 8);
    assert_eq!(translation.domain, degraded.domain());
    let cleanup = manager
        .release_assignment(&degraded)
        .expect("release degraded");
    assert_eq!(cleanup.buffers_freed, 1);
    assert_eq!(cleanup.pages_freed, 1);
    assert_eq!(cleanup.mappings_removed, 1);
    assert_eq!(
        manager.device_info(insufficient).expect("info").status,
        DeviceStatus::Available
    );

    let tainted = manager
        .assign_group(sim::GROUP_PEER_TAINTED, trusted)
        .expect("trusted degraded group");
    assert!(!tainted.isolation_enforced());
    let cleanup = manager
        .release_assignment(&tainted)
        .expect("release tainted");
    assert_eq!(cleanup.devices_released, 2);

    assert_eq!(
        manager.register_client(untrusted, ClientTrust::Trusted),
        Err(DeviceError::ClientAlreadyRegistered)
    );
    assert_eq!(
        manager.client_info(untrusted).expect("client").trust,
        ClientTrust::Untrusted
    );
    assert!(manager.client_info(ClientId(99)).is_none());
    assert_eq!(
        manager
            .assign_device(isolated, ClientId(99))
            .expect_err("unknown client"),
        DeviceError::UnknownClient
    );
    assert_eq!(
        manager
            .assign_device(DeviceId(99), untrusted)
            .expect_err("unknown device"),
        DeviceError::UnknownDevice
    );
    assert_eq!(
        manager
            .assign_group(GroupId(99), untrusted)
            .expect_err("unknown group"),
        DeviceError::UnknownGroup
    );
    let _ = assert_clean(&manager);
}

#[test]
fn exclusive_assignment_and_iommu_domain_isolation() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let bob = register(&mut manager, 2, ClientTrust::Untrusted);

    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let other = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let alice_assignment = manager
        .assign_device(isolated, alice)
        .expect("alice assignment");
    assert!(alice_assignment.isolation_enforced());

    assert_eq!(
        manager
            .assign_device(isolated, bob)
            .expect_err("bob denied"),
        DeviceError::AlreadyAssigned
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_ISOLATED, bob)
            .expect_err("group denied"),
        DeviceError::AlreadyAssigned
    );
    assert_eq!(
        manager
            .assign_device(isolated, alice)
            .expect_err("duplicate denied"),
        DeviceError::AlreadyAssigned
    );

    let bob_assignment = manager.assign_device(other, bob).expect("bob assignment");
    assert_ne!(alice_assignment.domain(), bob_assignment.domain());

    assert_eq!(
        manager
            .allocate_buffer(&alice_assignment, other, 1)
            .expect_err("cross device token"),
        DeviceError::StaleAssignment
    );
    assert_eq!(
        manager
            .allocate_buffer(&bob_assignment, isolated, 1)
            .expect_err("cross client token"),
        DeviceError::StaleAssignment
    );

    let alice_buffer = manager
        .allocate_buffer(&alice_assignment, isolated, 1)
        .expect("alice buffer");
    let bob_buffer = manager
        .allocate_buffer(&bob_assignment, other, 1)
        .expect("bob buffer");
    let bob_buffer_two = manager
        .allocate_buffer(&bob_assignment, other, 1)
        .expect("bob buffer two");
    let same_iova = 2 * PAGE_SIZE;
    let alice_mapping = manager
        .map_buffer(
            &alice_assignment,
            isolated,
            alice_buffer,
            same_iova,
            DmaPerms::READ_WRITE,
        )
        .expect("alice map");
    let bob_mapping = manager
        .map_buffer(
            &bob_assignment,
            other,
            bob_buffer,
            same_iova,
            DmaPerms::READ_WRITE,
        )
        .expect("bob map same iova in other domain");
    let _bob_mapping_two = manager
        .map_buffer(
            &bob_assignment,
            other,
            bob_buffer_two,
            same_iova + 4 * PAGE_SIZE,
            DmaPerms::READ_WRITE,
        )
        .expect("bob second map");
    assert_ne!(alice_mapping, bob_mapping);

    let alice_translation = manager
        .translate(isolated, same_iova + 16, 32, DmaAccess::Read)
        .expect("alice translation");
    let bob_translation = manager
        .translate(other, same_iova + 16, 32, DmaAccess::Read)
        .expect("bob translation");
    assert_eq!(alice_translation.phys, SIMULATED_PHYS_BASE + 16);
    assert_eq!(bob_translation.phys, SIMULATED_PHYS_BASE + PAGE_SIZE + 16);
    assert_ne!(alice_translation.phys, bob_translation.phys);
    assert_eq!(alice_translation.domain, alice_assignment.domain());
    assert_eq!(bob_translation.domain, bob_assignment.domain());
    assert_eq!(
        manager
            .translate(isolated, same_iova + 4 * PAGE_SIZE, 8, DmaAccess::Read)
            .expect_err("alice cannot see bob mapping"),
        DeviceError::TranslationFault
    );
    assert!(
        manager
            .translate(other, same_iova + 4 * PAGE_SIZE, 8, DmaAccess::Read)
            .is_ok()
    );

    assert_eq!(
        manager
            .unmap_buffer(&bob_assignment, alice_mapping)
            .expect_err("foreign mapping unmap"),
        DeviceError::MappingOwnerMismatch
    );
    assert_eq!(
        manager
            .unmap_buffer(&alice_assignment, bob_mapping)
            .expect_err("foreign mapping unmap"),
        DeviceError::MappingOwnerMismatch
    );
    assert_eq!(
        manager
            .free_buffer(&bob_assignment, alice_buffer)
            .expect_err("foreign buffer free"),
        DeviceError::BufferOwnerMismatch
    );
    assert_eq!(
        manager
            .map_buffer(
                &bob_assignment,
                other,
                alice_buffer,
                same_iova + 8 * PAGE_SIZE,
                DmaPerms::READ_WRITE,
            )
            .expect_err("foreign buffer map"),
        DeviceError::BufferOwnerMismatch
    );

    let cleanup = manager
        .release_assignment(&alice_assignment)
        .expect("release alice");
    assert_eq!(cleanup.assignments_released, 1);
    assert_eq!(cleanup.buffers_freed, 1);
    assert_eq!(cleanup.mappings_removed, 1);
    assert_eq!(cleanup.domains_released, 1);
    assert_eq!(
        manager
            .release_assignment(&alice_assignment)
            .expect_err("stale release"),
        DeviceError::StaleAssignment
    );
    let bob_now = manager
        .assign_device(isolated, bob)
        .expect("bob reassigns isolated");
    assert_ne!(bob_now.id(), alice_assignment.id());
    assert_eq!(
        manager
            .allocate_buffer(&alice_assignment, isolated, 1)
            .expect_err("stale token after reassignment"),
        DeviceError::StaleAssignment
    );
    assert!(manager.allocate_buffer(&bob_now, isolated, 1).is_ok());
    let cleanup_bob = manager.release_client(bob).expect("release bob client");
    assert_eq!(cleanup_bob.assignments_released, 2);
    assert_eq!(cleanup_bob.devices_released, 2);
    assert_eq!(cleanup_bob.buffers_freed, 3);
    assert_eq!(cleanup_bob.mappings_removed, 2);
    let _ = assert_clean(&manager);
}

#[test]
fn buffer_lifetimes_and_iommu_permissions() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let bob = register(&mut manager, 2, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let other = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let assignment = manager.assign_device(isolated, alice).expect("assign");
    let bob_assignment = manager.assign_device(other, bob).expect("bob assign");

    assert_eq!(
        manager
            .allocate_buffer(&assignment, isolated, 0)
            .expect_err("zero pages"),
        DeviceError::InvalidBufferPages
    );
    assert_eq!(
        manager
            .allocate_buffer(&assignment, isolated, MAX_BUFFER_PAGES + 1)
            .expect_err("too many pages"),
        DeviceError::InvalidBufferPages
    );
    assert_eq!(
        manager
            .allocate_buffer(&assignment, DeviceId(99), 1)
            .expect_err("unknown device"),
        DeviceError::UnknownDevice
    );

    let buffer = manager
        .allocate_buffer(&assignment, isolated, 2)
        .expect("allocate two pages");
    let second = manager
        .allocate_buffer(&assignment, isolated, 1)
        .expect("allocate second buffer");
    let active_report = manager.audit().expect("audit active");
    assert_eq!(active_report.active_buffers, 2);
    assert_eq!(active_report.allocated_frames, 3);

    let base_iova = 0x20_0000;
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                base_iova,
                DmaPerms::new(false, false)
            )
            .expect_err("empty perms"),
        DeviceError::InvalidPermissions
    );
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                base_iova + 1,
                DmaPerms::READ_ONLY
            )
            .expect_err("unaligned iova"),
        DeviceError::UnalignedIova
    );
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                IOMMU_IOVA_LIMIT,
                DmaPerms::READ_ONLY,
            )
            .expect_err("iova limit"),
        DeviceError::IovaOutOfRange
    );
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                u64::MAX - PAGE_SIZE + 1,
                DmaPerms::READ_ONLY,
            )
            .expect_err("overflow iova"),
        DeviceError::IovaOutOfRange
    );

    let mapping = manager
        .map_buffer(
            &assignment,
            isolated,
            buffer,
            base_iova,
            DmaPerms::READ_ONLY,
        )
        .expect("map read only");
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                base_iova + 8 * PAGE_SIZE,
                DmaPerms::READ_ONLY,
            )
            .expect_err("double map"),
        DeviceError::BufferAlreadyMapped
    );
    assert_eq!(
        manager
            .free_buffer(&assignment, buffer)
            .expect_err("still mapped"),
        DeviceError::BufferStillMapped
    );

    let read = manager
        .translate(isolated, base_iova + 3, 4, DmaAccess::Read)
        .expect("read translation");
    assert_eq!(read.phys, SIMULATED_PHYS_BASE + 3);
    assert_eq!(read.len, 4);
    assert_eq!(read.perms, DmaPerms::READ_ONLY);
    let second_page = manager
        .translate(isolated, base_iova + PAGE_SIZE + 7, 8, DmaAccess::Read)
        .expect("second page translation");
    assert_eq!(second_page.phys, SIMULATED_PHYS_BASE + PAGE_SIZE + 7);
    assert_eq!(
        manager
            .translate(isolated, base_iova, 8, DmaAccess::Write)
            .expect_err("write denied"),
        DeviceError::PermissionDenied
    );
    assert_eq!(
        manager
            .translate(isolated, base_iova, 0, DmaAccess::Read)
            .expect_err("zero length"),
        DeviceError::InvalidLength
    );
    assert_eq!(
        manager
            .translate(isolated, base_iova, 2 * PAGE_SIZE + 1, DmaAccess::Read)
            .expect_err("past mapping"),
        DeviceError::TranslationFault
    );
    assert_eq!(
        manager
            .translate(isolated, base_iova - PAGE_SIZE, 8, DmaAccess::Read)
            .expect_err("before mapping"),
        DeviceError::TranslationFault
    );

    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                second,
                base_iova + PAGE_SIZE,
                DmaPerms::WRITE_ONLY,
            )
            .expect_err("overlap"),
        DeviceError::IovaOverlap
    );
    let second_mapping = manager
        .map_buffer(
            &assignment,
            isolated,
            second,
            base_iova + 2 * PAGE_SIZE,
            DmaPerms::WRITE_ONLY,
        )
        .expect("map write only adjacent");
    assert_eq!(
        manager
            .translate(isolated, base_iova + 2 * PAGE_SIZE, 8, DmaAccess::Read)
            .expect_err("write-only read denied"),
        DeviceError::PermissionDenied
    );
    let write = manager
        .translate(isolated, base_iova + 2 * PAGE_SIZE + 1, 8, DmaAccess::Write)
        .expect("write-only write allowed");
    assert_eq!(write.phys, SIMULATED_PHYS_BASE + 2 * PAGE_SIZE + 1);
    assert_eq!(
        manager
            .unmap_buffer(&bob_assignment, mapping)
            .expect_err("foreign unmap"),
        DeviceError::MappingOwnerMismatch
    );

    manager
        .unmap_buffer(&assignment, mapping)
        .expect("unmap first");
    assert_eq!(
        manager
            .translate(isolated, base_iova, 8, DmaAccess::Read)
            .expect_err("unmapped fault"),
        DeviceError::TranslationFault
    );
    assert_eq!(
        manager
            .unmap_buffer(&assignment, mapping)
            .expect_err("double unmap"),
        DeviceError::StaleMapping
    );
    let remapped = manager
        .map_buffer(
            &assignment,
            isolated,
            buffer,
            base_iova,
            DmaPerms::READ_WRITE,
        )
        .expect("remap");
    assert_ne!(remapped, mapping);
    assert_eq!(
        manager
            .unmap_buffer(&assignment, mapping)
            .expect_err("old mapping handle"),
        DeviceError::StaleMapping
    );
    assert!(
        manager
            .translate(isolated, base_iova, 8, DmaAccess::Write)
            .is_ok()
    );
    manager
        .unmap_buffer(&assignment, remapped)
        .expect("unmap remapped");
    manager
        .unmap_buffer(&assignment, second_mapping)
        .expect("unmap second");
    manager
        .free_buffer(&assignment, buffer)
        .expect("free first");
    manager
        .free_buffer(&assignment, second)
        .expect("free second");
    assert_eq!(
        manager
            .free_buffer(&assignment, buffer)
            .expect_err("double free"),
        DeviceError::StaleBuffer
    );
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffer,
                base_iova,
                DmaPerms::READ_ONLY
            )
            .expect_err("stale buffer"),
        DeviceError::StaleBuffer
    );
    let report = manager.audit().expect("audit after free");
    assert_eq!(report.active_buffers, 0);
    assert_eq!(report.active_mappings, 0);
    assert_eq!(report.allocated_frames, 0);
    let _ = manager
        .release_assignment(&assignment)
        .expect("release alice");
    let _ = manager
        .release_assignment(&bob_assignment)
        .expect("release bob");
    let _ = assert_clean(&manager);
}

#[test]
fn interrupt_isolation_routing_and_acknowledgement() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let bob = register(&mut manager, 2, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let other = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let alice_assignment = manager
        .assign_device(isolated, alice)
        .expect("alice assign");
    let bob_assignment = manager.assign_device(other, bob).expect("bob assign");

    let alice_route = manager
        .route_interrupt(&alice_assignment, isolated, 0, VectorId(0x40))
        .expect("alice route");
    assert_eq!(
        manager
            .route_interrupt(&alice_assignment, isolated, 0, VectorId(0x41))
            .expect_err("duplicate source"),
        DeviceError::InterruptSourceInUse
    );
    assert_eq!(
        manager
            .route_interrupt(&alice_assignment, isolated, 8, VectorId(0x41))
            .expect_err("source out of range"),
        DeviceError::IrqSourceOutOfRange
    );
    assert_eq!(
        manager
            .route_interrupt(&bob_assignment, other, 0, VectorId(0x40))
            .expect_err("vector already in use"),
        DeviceError::VectorInUse
    );
    assert_eq!(
        manager
            .route_interrupt(&bob_assignment, other, 1, VectorId(0x50))
            .expect_err("bob source out of range"),
        DeviceError::IrqSourceOutOfRange
    );
    let bob_route = manager
        .route_interrupt(&bob_assignment, other, 0, VectorId(0x50))
        .expect("bob route");

    assert_eq!(
        manager
            .unroute_interrupt(&bob_assignment, alice_route)
            .expect_err("foreign unroute"),
        DeviceError::InterruptRouteOwnerMismatch
    );
    assert_eq!(
        manager
            .unroute_interrupt(&alice_assignment, bob_route)
            .expect_err("foreign unroute"),
        DeviceError::InterruptRouteOwnerMismatch
    );

    assert_eq!(
        manager
            .simulate_interrupt(PciBdf::new(2, 0, 0), 0)
            .expect_err("unknown requester"),
        DeviceError::UnknownRequester
    );
    assert_eq!(
        manager
            .simulate_interrupt(sim::MULTIFUNCTION_ENDPOINT_0, 0)
            .expect_err("unassigned requester"),
        DeviceError::InterruptUnrouted
    );
    assert_eq!(
        manager
            .simulate_interrupt(sim::ISOLATED_ENDPOINT, 1)
            .expect_err("unrouted source"),
        DeviceError::InterruptUnrouted
    );

    let delivery_a = manager
        .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
        .expect("alice delivery");
    let delivery_b = manager
        .simulate_interrupt(sim::RESET_UNSUPPORTED_ENDPOINT, 0)
        .expect("bob delivery");
    assert_eq!(delivery_a.device(), isolated);
    assert_eq!(delivery_a.source(), 0);
    assert_eq!(delivery_a.vector(), VectorId(0x40));
    assert_eq!(delivery_b.device(), other);
    assert_eq!(delivery_b.vector(), VectorId(0x50));
    assert_eq!(manager.pending_interrupt_count(), 2);

    assert_eq!(
        manager
            .ack_interrupt(&bob_assignment, delivery_a)
            .expect_err("foreign ack"),
        DeviceError::InterruptOwnerMismatch
    );
    assert_eq!(manager.pending_interrupt_count(), 2);
    let ack_a = manager
        .ack_interrupt(&alice_assignment, delivery_a)
        .expect("alice ack");
    assert_eq!(ack_a.device, isolated);
    assert_eq!(ack_a.source, 0);
    assert_eq!(ack_a.vector, VectorId(0x40));
    assert_eq!(manager.pending_interrupt_count(), 1);
    assert_eq!(
        manager
            .ack_interrupt(&alice_assignment, delivery_a)
            .expect_err("double ack"),
        DeviceError::StaleInterrupt
    );
    let ack_b = manager
        .ack_interrupt(&bob_assignment, delivery_b)
        .expect("bob ack");
    assert_eq!(ack_b.vector, VectorId(0x50));
    assert_eq!(manager.pending_interrupt_count(), 0);

    // Fill the bounded pending queue, then prove ack frees one slot.
    let mut pending = Vec::new();
    for _ in 0..MAX_PENDING_INTERRUPTS {
        pending.push(
            manager
                .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
                .expect("queue delivery"),
        );
    }
    assert_eq!(manager.pending_interrupt_count(), MAX_PENDING_INTERRUPTS);
    assert_eq!(
        manager
            .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
            .expect_err("queue full"),
        DeviceError::InterruptQueueFull
    );
    let before_invalidated = manager.stats().interrupts_invalidated;
    let first = pending.remove(0);
    let ack = manager
        .ack_interrupt(&alice_assignment, first)
        .expect("ack one");
    assert_eq!(ack.vector, VectorId(0x40));
    assert_eq!(
        manager.pending_interrupt_count(),
        MAX_PENDING_INTERRUPTS - 1
    );
    let replacement = manager
        .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
        .expect("replacement delivery");
    assert_eq!(manager.pending_interrupt_count(), MAX_PENDING_INTERRUPTS);

    manager
        .unroute_interrupt(&alice_assignment, alice_route)
        .expect("unroute alice");
    assert_eq!(
        manager.stats().interrupts_invalidated - before_invalidated,
        u64::from(MAX_PENDING_INTERRUPTS as u32)
    );
    assert_eq!(manager.pending_interrupt_count(), 0);
    assert_eq!(
        manager
            .ack_interrupt(&alice_assignment, replacement)
            .expect_err("stale delivery after unroute"),
        DeviceError::StaleInterrupt
    );
    assert_eq!(
        manager
            .unroute_interrupt(&alice_assignment, alice_route)
            .expect_err("double unroute"),
        DeviceError::StaleInterruptRoute
    );
    assert_eq!(
        manager
            .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
            .expect_err("route disabled"),
        DeviceError::InterruptUnrouted
    );

    let _ = manager
        .release_assignment(&bob_assignment)
        .expect("release bob");
    assert_eq!(
        manager
            .unroute_interrupt(&bob_assignment, bob_route)
            .expect_err("route cleaned with assignment"),
        DeviceError::StaleInterruptRoute
    );
    assert_eq!(
        manager
            .simulate_interrupt(sim::RESET_UNSUPPORTED_ENDPOINT, 0)
            .expect_err("bob route gone"),
        DeviceError::InterruptUnrouted
    );
    let bob_again = manager.assign_device(other, bob).expect("bob reassign");
    let reused_vector = manager
        .route_interrupt(&bob_again, other, 0, VectorId(0x40))
        .expect("vector free after cleanup");
    let delivery = manager
        .simulate_interrupt(sim::RESET_UNSUPPORTED_ENDPOINT, 0)
        .expect("new delivery");
    assert_eq!(
        manager
            .ack_interrupt(&alice_assignment, delivery)
            .expect_err("foreign ack on new delivery"),
        DeviceError::InterruptOwnerMismatch
    );
    let ack = manager
        .ack_interrupt(&bob_again, delivery)
        .expect("new ack");
    assert_eq!(ack.vector, VectorId(0x40));
    let _ = reused_vector;
    let _ = manager
        .release_assignment(&alice_assignment)
        .expect("release alice");
    let _ = manager
        .release_assignment(&bob_again)
        .expect("release bob again");
    let _ = assert_clean(&manager);
    let stats = manager.stats();
    assert_eq!(
        stats.interrupts_delivered,
        stats.interrupts_acknowledged + stats.interrupts_invalidated
    );
}

#[test]
fn reset_cleanup_and_quarantine() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let bob = register(&mut manager, 2, ClientTrust::Untrusted);
    let trusted = register(&mut manager, 3, ClientTrust::Trusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let reset_unsupported = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let multi0 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_0);
    let multi1 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_1);
    let tainted0 = device_id(&manager, sim::TAINTED_GROUP_PRIMARY);

    let assignment = manager.assign_device(isolated, alice).expect("assign");
    let buffer = manager
        .allocate_buffer(&assignment, isolated, 2)
        .expect("buffer");
    let mapping = manager
        .map_buffer(
            &assignment,
            isolated,
            buffer,
            0x40_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("mapping");
    let route = manager
        .route_interrupt(&assignment, isolated, 0, VectorId(0x41))
        .expect("route");
    let delivery = manager
        .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
        .expect("delivery");
    assert_eq!(manager.pending_interrupt_count(), 1);

    let ticket = manager
        .begin_reset(isolated, ResetCause::Fault)
        .expect("begin reset");
    assert_eq!(ticket.group(), sim::GROUP_ISOLATED);
    assert_eq!(ticket.cause(), ResetCause::Fault);
    let cleanup = ticket.cleanup();
    assert_eq!(cleanup.assignments_released, 1);
    assert_eq!(cleanup.devices_released, 1);
    assert_eq!(cleanup.buffers_freed, 1);
    assert_eq!(cleanup.pages_freed, 2);
    assert_eq!(cleanup.mappings_removed, 1);
    assert_eq!(cleanup.routes_disabled, 1);
    assert_eq!(cleanup.interrupts_invalidated, 1);
    assert_eq!(cleanup.domains_released, 1);

    let resetting = manager.audit().expect("audit resetting");
    assert_eq!(resetting.devices_resetting, 1);
    assert_eq!(resetting.active_buffers, 0);
    assert_eq!(resetting.active_mappings, 0);
    assert_eq!(resetting.active_routes, 0);
    assert_eq!(resetting.pending_interrupts, 0);
    assert_eq!(resetting.allocated_frames, 0);
    assert!(!resetting.is_leak_free());

    assert_eq!(
        manager
            .allocate_buffer(&assignment, isolated, 1)
            .expect_err("token dead during reset"),
        DeviceError::ResetInProgress
    );
    assert_eq!(
        manager
            .translate(isolated, 0x40_0000, 8, DmaAccess::Read)
            .expect_err("no dma during reset"),
        DeviceError::ResetInProgress
    );
    assert_eq!(
        manager
            .free_buffer(&assignment, buffer)
            .expect_err("buffer cleaned"),
        DeviceError::StaleBuffer
    );
    assert_eq!(
        manager
            .unmap_buffer(&assignment, mapping)
            .expect_err("mapping cleaned"),
        DeviceError::StaleMapping
    );
    assert_eq!(
        manager
            .unroute_interrupt(&assignment, route)
            .expect_err("route cleaned"),
        DeviceError::StaleInterruptRoute
    );
    assert_eq!(
        manager
            .ack_interrupt(&assignment, delivery)
            .expect_err("delivery cleaned"),
        DeviceError::StaleInterrupt
    );
    assert_eq!(
        manager
            .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
            .expect_err("no interrupts while resetting"),
        DeviceError::InterruptUnrouted
    );
    assert_eq!(
        manager
            .assign_device(isolated, bob)
            .expect_err("cannot assign resetting device"),
        DeviceError::ResetInProgress
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_ISOLATED, bob)
            .expect_err("cannot assign resetting group"),
        DeviceError::ResetInProgress
    );
    assert_eq!(
        manager
            .begin_reset(isolated, ResetCause::DriverReset)
            .expect_err("double reset start"),
        DeviceError::ResetInProgress
    );

    let unsupported_assignment = manager
        .assign_device(reset_unsupported, bob)
        .expect("assign unsupported");
    let unsupported_ticket = manager
        .begin_reset(reset_unsupported, ResetCause::AdminReset)
        .expect("begin unsupported reset");
    assert_eq!(unsupported_ticket.cause(), ResetCause::AdminReset);
    assert_eq!(
        manager
            .complete_reset(unsupported_ticket, ResetOutcome::ConfirmedClean)
            .expect_err("reset unsupported"),
        DeviceError::ResetUnsupported
    );
    assert_eq!(
        manager.device_info(reset_unsupported).expect("info").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager
            .complete_reset(unsupported_ticket, ResetOutcome::ConfirmedClean)
            .expect_err("stale ticket"),
        DeviceError::StaleResetTicket
    );
    assert_eq!(
        manager
            .assign_device(reset_unsupported, bob)
            .expect_err("quarantined"),
        DeviceError::DeviceQuarantined
    );
    assert_eq!(
        manager.begin_reset(reset_unsupported, ResetCause::Fault),
        Err(DeviceError::DeviceQuarantined)
    );
    assert_eq!(
        manager
            .translate(reset_unsupported, 0, 8, DmaAccess::Read)
            .expect_err("quarantined translate"),
        DeviceError::DeviceQuarantined
    );
    assert_eq!(
        manager
            .allocate_buffer(&unsupported_assignment, reset_unsupported, 1)
            .expect_err("quarantined allocation"),
        DeviceError::DeviceQuarantined
    );

    let completion = manager
        .complete_reset(ticket, ResetOutcome::ConfirmedClean)
        .expect("clean reset");
    assert_eq!(completion.status, DeviceStatus::Available);
    assert!(!completion.quarantined);
    assert_eq!(completion.devices, 1);
    assert_eq!(
        manager
            .complete_reset(ticket, ResetOutcome::ConfirmedClean)
            .expect_err("ticket consumed"),
        DeviceError::StaleResetTicket
    );
    assert_eq!(
        manager.device_info(isolated).expect("info").status,
        DeviceStatus::Available
    );
    assert_eq!(
        manager
            .allocate_buffer(&assignment, isolated, 1)
            .expect_err("old token stale"),
        DeviceError::StaleAssignment
    );
    let reassigned = manager.assign_device(isolated, bob).expect("reassign");
    assert_ne!(reassigned.id(), assignment.id());

    let buffer = manager
        .allocate_buffer(&reassigned, isolated, 1)
        .expect("buffer before quarantine");
    let _mapping = manager
        .map_buffer(
            &reassigned,
            isolated,
            buffer,
            0x50_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("mapping before quarantine");
    let _route = manager
        .route_interrupt(&reassigned, isolated, 0, VectorId(0x42))
        .expect("route before quarantine");
    let _pending = manager
        .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
        .expect("pending before quarantine");
    let quarantine_ticket = manager
        .begin_reset(isolated, ResetCause::DriverReset)
        .expect("begin quarantine reset");
    let completion = manager
        .complete_reset(quarantine_ticket, ResetOutcome::Unconfirmed)
        .expect("quarantine completion");
    assert_eq!(completion.status, DeviceStatus::Quarantined);
    assert!(completion.quarantined);
    assert_eq!(completion.outcome, ResetOutcome::Unconfirmed);
    assert_eq!(
        manager.device_info(isolated).expect("info").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager
            .assign_device(isolated, alice)
            .expect_err("quarantined untrusted"),
        DeviceError::DeviceQuarantined
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_ISOLATED, alice)
            .expect_err("quarantined group"),
        DeviceError::DeviceQuarantined
    );
    assert_eq!(
        manager
            .begin_reset(isolated, ResetCause::Fault)
            .expect_err("quarantined terminal"),
        DeviceError::DeviceQuarantined
    );
    assert_eq!(
        manager
            .complete_reset(quarantine_ticket, ResetOutcome::Failed)
            .expect_err("ticket consumed"),
        DeviceError::StaleResetTicket
    );
    let audit = manager.audit().expect("audit quarantine");
    assert_eq!(audit.devices_quarantined, 2);
    assert_eq!(audit.active_buffers, 0);
    assert_eq!(audit.allocated_frames, 0);
    assert!(audit.is_leak_free());

    let group2 = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, alice)
        .expect("assign group two");
    let group_buffer = manager
        .allocate_buffer(&group2, multi0, 1)
        .expect("group buffer");
    let _group_mapping = manager
        .map_buffer(
            &group2,
            multi0,
            group_buffer,
            0x60_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("shared-domain map");
    let shared = manager
        .translate(multi1, 0x60_0000, 8, DmaAccess::Read)
        .expect("shared domain translation via peer");
    assert_eq!(shared.domain, group2.domain());
    let _group_route = manager
        .route_interrupt(&group2, multi1, 1, VectorId(0x43))
        .expect("peer route");
    let group_ticket = manager
        .begin_reset(multi1, ResetCause::Fault)
        .expect("group reset on peer");
    assert_eq!(group_ticket.group(), sim::GROUP_MULTIFUNCTION_ISOLATED);
    assert_eq!(group_ticket.cleanup().devices_released, 2);
    assert_eq!(group_ticket.cleanup().buffers_freed, 1);
    assert_eq!(group_ticket.cleanup().mappings_removed, 1);
    assert_eq!(group_ticket.cleanup().routes_disabled, 1);
    assert_eq!(
        manager.device_info(multi0).expect("multi0").status,
        DeviceStatus::Resetting
    );
    assert_eq!(
        manager.device_info(multi1).expect("multi1").status,
        DeviceStatus::Resetting
    );
    let completion = manager
        .complete_reset(group_ticket, ResetOutcome::Failed)
        .expect("failed group reset");
    assert!(completion.quarantined);
    assert_eq!(completion.devices, 2);
    assert_eq!(
        manager.device_info(multi0).expect("multi0").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager.device_info(multi1).expect("multi1").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, alice)
            .expect_err("quarantined group two"),
        DeviceError::DeviceQuarantined
    );

    // Healthy admin reset of an available group completes cleanly and touches no resources.
    let degraded = manager
        .assign_group(sim::GROUP_PEER_TAINTED, trusted)
        .expect("trusted degraded group");
    assert!(!degraded.isolation_enforced());
    let _ = manager
        .release_assignment(&degraded)
        .expect("release degraded group");
    let admin_ticket = manager
        .begin_reset(tainted0, ResetCause::AdminReset)
        .expect("admin reset");
    assert_eq!(admin_ticket.cleanup(), Default::default());
    let completion = manager
        .complete_reset(admin_ticket, ResetOutcome::ConfirmedClean)
        .expect("clean admin reset");
    assert_eq!(completion.status, DeviceStatus::Available);
    assert_eq!(completion.devices, 2);
    assert!(!completion.quarantined);
    assert_eq!(
        manager.device_info(tainted0).expect("tainted").status,
        DeviceStatus::Available
    );

    let audit = assert_clean(&manager);
    assert_eq!(audit.devices_quarantined, 4);
    let stats = manager.stats();
    assert_eq!(
        stats.resets_started,
        stats.resets_completed_clean + stats.resets_quarantined
    );
    assert_eq!(stats.resets_started, 5);
    assert_eq!(stats.resets_completed_clean, 2);
    assert_eq!(stats.resets_quarantined, 3);
    assert_eq!(stats.devices_quarantined, 4);
}

#[test]
fn bounded_tables_and_client_cleanup() {
    let mut manager = manager();
    for id in 1..=u16::try_from(MAX_CLIENTS).expect("clients fit") {
        manager
            .register_client(ClientId(id), ClientTrust::Trusted)
            .expect("register bounded client");
    }
    assert_eq!(
        manager
            .register_client(ClientId(1), ClientTrust::Trusted)
            .expect_err("duplicate client"),
        DeviceError::ClientAlreadyRegistered
    );
    assert_eq!(
        manager
            .register_client(
                ClientId(u16::try_from(MAX_CLIENTS + 1).expect("fits")),
                ClientTrust::Trusted,
            )
            .expect_err("client table full"),
        DeviceError::ClientTableFull
    );
    let owner = ClientId(1);

    let a1 = manager
        .assign_group(sim::GROUP_ISOLATED, owner)
        .expect("domain one");
    let a2 = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, owner)
        .expect("domain two");
    let a3 = manager
        .assign_group(sim::GROUP_RESET_UNSUPPORTED, owner)
        .expect("domain three");
    let a4 = manager
        .assign_group(sim::GROUP_INSUFFICIENT, owner)
        .expect("domain four");
    assert_eq!(MAX_DOMAINS, 4);
    assert_eq!(
        manager
            .assign_group(sim::GROUP_PEER_TAINTED, owner)
            .expect_err("domain table full"),
        DeviceError::DomainTableFull
    );
    assert_eq!(
        manager
            .device_info(device_id(&manager, sim::TAINTED_GROUP_PRIMARY))
            .expect("tainted info")
            .status,
        DeviceStatus::Available
    );
    let audit = manager.audit().expect("audit full");
    assert_eq!(audit.active_domains, MAX_DOMAINS);
    assert_eq!(audit.devices_assigned, 5);

    let _ = manager.release_assignment(&a1).expect("free one domain");
    let a5 = manager
        .assign_group(sim::GROUP_PEER_TAINTED, owner)
        .expect("domain slot reused");
    let report = manager.release_client(owner).expect("release client");
    assert_eq!(report.assignments_released, 4);
    assert_eq!(report.devices_released, 6);
    assert_eq!(report.domains_released, 4);
    assert_eq!(
        manager
            .allocate_buffer(&a1, device_id(&manager, sim::ISOLATED_ENDPOINT), 1)
            .expect_err("stale token"),
        DeviceError::StaleAssignment
    );
    let _ = (a2, a3, a4, a5);
    let audit = assert_clean(&manager);
    assert_eq!(audit.devices_quarantined, 0);
    let stats = manager.stats();
    assert_eq!(stats.assignments_created, 5);
    assert_eq!(stats.assignments_released, 5);
    assert_eq!(stats.domains_created, 5);
    assert_eq!(stats.domains_released, 5);
}

#[test]
fn buffer_table_frame_and_mapping_capacity() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let assignment = manager.assign_device(isolated, alice).expect("assign");

    let mut buffers = Vec::new();
    for _ in 0..17 {
        buffers.push(
            manager
                .allocate_buffer(&assignment, isolated, 1)
                .expect("allocate"),
        );
    }
    let mut mappings = Vec::new();
    for (index, buffer) in buffers.iter().take(16).enumerate() {
        let iova = u64::try_from(index).expect("index") * PAGE_SIZE;
        mappings.push(
            manager
                .map_buffer(&assignment, isolated, *buffer, iova, DmaPerms::READ_WRITE)
                .expect("map"),
        );
    }
    assert_eq!(
        manager
            .map_buffer(
                &assignment,
                isolated,
                buffers[16],
                16 * PAGE_SIZE,
                DmaPerms::READ_WRITE,
            )
            .expect_err("mapping table full"),
        DeviceError::MappingTableFull
    );
    let audit = manager.audit().expect("audit mappings");
    assert_eq!(audit.active_mappings, 16);
    assert_eq!(audit.active_buffers, 17);
    assert_eq!(audit.allocated_frames, 17);
    let old_handle = mappings.remove(0);
    manager
        .unmap_buffer(&assignment, old_handle)
        .expect("unmap one");
    let new_handle = manager
        .map_buffer(
            &assignment,
            isolated,
            buffers[16],
            16 * PAGE_SIZE,
            DmaPerms::READ_WRITE,
        )
        .expect("reuse mapping slot");
    assert_ne!(new_handle, old_handle);
    assert_eq!(
        manager
            .unmap_buffer(&assignment, old_handle)
            .expect_err("stale mapping handle"),
        DeviceError::StaleMapping
    );
    manager
        .unmap_buffer(&assignment, new_handle)
        .expect("unmap reused");
    for handle in &mappings {
        manager
            .unmap_buffer(&assignment, *handle)
            .expect("unmap remaining");
    }
    for buffer in &buffers {
        manager
            .free_buffer(&assignment, *buffer)
            .expect("free buffer");
    }
    let audit = manager.audit().expect("audit freed");
    assert_eq!(audit.active_buffers, 0);
    assert_eq!(audit.allocated_frames, 0);
    let _ = manager.release_assignment(&assignment).expect("release");
    let _ = assert_clean(&manager);

    let mut manager = self::manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let assignment = manager.assign_device(isolated, alice).expect("assign");
    let mut count = 0u32;
    loop {
        match manager.allocate_buffer(&assignment, isolated, 1) {
            Ok(_) => count += 1,
            Err(error) => {
                assert_eq!(error, DeviceError::BufferTableFull);
                break;
            }
        }
    }
    assert_eq!(count, 64);
    let cleanup = manager.release_client(alice).expect("release all buffers");
    assert_eq!(cleanup.buffers_freed, 64);
    assert_eq!(cleanup.pages_freed, 64);
    let _ = assert_clean(&manager);

    let mut manager = self::manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let assignment = manager.assign_device(isolated, alice).expect("assign");
    for _ in 0..8 {
        let _ = manager
            .allocate_buffer(&assignment, isolated, MAX_BUFFER_PAGES)
            .expect("full frame buffer");
    }
    assert_eq!(
        manager
            .allocate_buffer(&assignment, isolated, 1)
            .expect_err("out of frames"),
        DeviceError::OutOfFrames
    );
    let audit = manager.audit().expect("audit frames");
    assert_eq!(audit.active_buffers, 8);
    assert_eq!(audit.allocated_frames, 128);
    let cleanup = manager.release_assignment(&assignment).expect("release");
    assert_eq!(cleanup.pages_freed, 128);
    let _ = assert_clean(&manager);
}

#[test]
fn route_table_capacity_and_vector_uniqueness() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let multi0 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_0);
    let multi1 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_1);
    let reset_unsupported = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let a1 = manager
        .assign_device(isolated, alice)
        .expect("assign isolated");
    let a2 = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, alice)
        .expect("assign group");
    let mut routes = Vec::new();
    for source in 0..8u8 {
        routes.push(
            manager
                .route_interrupt(&a1, isolated, source, VectorId(0x100 + u16::from(source)))
                .expect("route isolated source"),
        );
    }
    for source in 0..4u8 {
        routes.push(
            manager
                .route_interrupt(&a2, multi0, source, VectorId(0x108 + u16::from(source)))
                .expect("route multi0 source"),
        );
    }
    for source in 0..4u8 {
        routes.push(
            manager
                .route_interrupt(&a2, multi1, source, VectorId(0x10c + u16::from(source)))
                .expect("route multi1 source"),
        );
    }
    assert_eq!(routes.len(), 16);
    let a3 = manager
        .assign_device(reset_unsupported, alice)
        .expect("assign reset unsupported");
    assert_eq!(
        manager
            .route_interrupt(&a3, reset_unsupported, 0, VectorId(0x120))
            .expect_err("route table full"),
        DeviceError::RouteTableFull
    );
    let audit = manager.audit().expect("audit routes");
    assert_eq!(audit.active_routes, 16);
    manager
        .unroute_interrupt(&a1, routes[0])
        .expect("free route slot");
    let route = manager
        .route_interrupt(&a3, reset_unsupported, 0, VectorId(0x120))
        .expect("route slot reused");
    assert_eq!(manager.audit().expect("audit").active_routes, 16);
    manager
        .unroute_interrupt(&a3, route)
        .expect("unroute route");
    assert_eq!(
        manager
            .route_interrupt(&a3, reset_unsupported, 0, VectorId(0x108))
            .expect_err("vector collision"),
        DeviceError::VectorInUse
    );
    let cleanup = manager.release_client(alice).expect("release client");
    assert_eq!(cleanup.routes_disabled, 15);
    let _ = assert_clean(&manager);
}

#[test]
fn dma_simulated_drill() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let bob = register(&mut manager, 2, ClientTrust::Untrusted);
    let trusted = register(&mut manager, 3, ClientTrust::Trusted);
    let isolated = device_id(&manager, sim::ISOLATED_ENDPOINT);
    let insufficient = device_id(&manager, sim::INSUFFICIENT_ENDPOINT);
    let tainted = device_id(&manager, sim::TAINTED_GROUP_PRIMARY);
    let reset_unsupported = device_id(&manager, sim::RESET_UNSUPPORTED_ENDPOINT);
    let multi0 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_0);
    let multi1 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_1);

    let initial = manager.audit().expect("initial audit");
    assert_eq!(initial.devices_bound, 7);
    assert_eq!(initial.groups, 5);
    assert_eq!(manager.stats().bridges_skipped, 1);

    assert_eq!(
        manager
            .assign_device(insufficient, alice)
            .expect_err("untrusted denial"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(
        manager
            .assign_group(sim::GROUP_PEER_TAINTED, alice)
            .expect_err("untrusted tainted group denial"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(
        manager
            .assign_device(tainted, alice)
            .expect_err("untrusted tainted device denial"),
        DeviceError::InsufficientIsolation
    );
    assert_eq!(manager.stats().insufficient_isolation_denials, 3);

    let iso_assignment = manager
        .assign_device(isolated, alice)
        .expect("alice isolated assignment");
    assert_eq!(
        manager
            .assign_device(isolated, bob)
            .expect_err("exclusive assignment"),
        DeviceError::AlreadyAssigned
    );
    let buffer = manager
        .allocate_buffer(&iso_assignment, isolated, 1)
        .expect("buffer");
    let _iso_mapping = manager
        .map_buffer(
            &iso_assignment,
            isolated,
            buffer,
            0x10_0000,
            DmaPerms::READ_ONLY,
        )
        .expect("map");
    let translated = manager
        .translate(isolated, 0x10_0000, 8, DmaAccess::Read)
        .expect("translate read");
    assert_eq!(translated.phys, SIMULATED_PHYS_BASE);
    assert_eq!(
        manager
            .translate(isolated, 0x10_0000, 8, DmaAccess::Write)
            .expect_err("permission denied"),
        DeviceError::PermissionDenied
    );
    let _iso_route = manager
        .route_interrupt(&iso_assignment, isolated, 0, VectorId(0x40))
        .expect("route");
    let delivery = manager
        .simulate_interrupt(sim::ISOLATED_ENDPOINT, 0)
        .expect("delivery");
    assert_eq!(delivery.vector(), VectorId(0x40));

    // Bob owns an unrelated assignment; it cannot acknowledge Alice's delivery.
    let bob_assignment = manager
        .assign_device(reset_unsupported, bob)
        .expect("bob assignment");
    assert_eq!(
        manager
            .ack_interrupt(&bob_assignment, delivery)
            .expect_err("foreign ack"),
        DeviceError::InterruptOwnerMismatch
    );
    let ack = manager
        .ack_interrupt(&iso_assignment, delivery)
        .expect("ack");
    assert_eq!(ack.vector, VectorId(0x40));

    let group_assignment = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, alice)
        .expect("group assignment");
    let group_buffer = manager
        .allocate_buffer(&group_assignment, multi0, 1)
        .expect("group buffer");
    let _group_mapping = manager
        .map_buffer(
            &group_assignment,
            multi0,
            group_buffer,
            0x20_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("group map");
    let peer_translation = manager
        .translate(multi1, 0x20_0000, 16, DmaAccess::Write)
        .expect("peer translation");
    assert_eq!(peer_translation.domain, group_assignment.domain());
    let _ = manager
        .release_assignment(&group_assignment)
        .expect("release group assignment");

    let degraded = manager
        .assign_device(insufficient, trusted)
        .expect("degraded trusted assignment");
    assert!(!degraded.isolation_enforced());
    assert_eq!(
        manager
            .route_interrupt(&degraded, insufficient, 0, VectorId(0x30))
            .expect_err("no interrupt remapping"),
        DeviceError::InterruptIsolationUnavailable
    );
    let _ = manager
        .release_assignment(&degraded)
        .expect("release degraded");

    let bob_buffer = manager
        .allocate_buffer(&bob_assignment, reset_unsupported, 1)
        .expect("bob buffer");
    let _bob_mapping = manager
        .map_buffer(
            &bob_assignment,
            reset_unsupported,
            bob_buffer,
            0x30_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("bob map");
    let _bob_route = manager
        .route_interrupt(&bob_assignment, reset_unsupported, 0, VectorId(0x50))
        .expect("bob route");
    let bob_ticket = manager
        .begin_reset(reset_unsupported, ResetCause::Fault)
        .expect("bob reset");
    assert_eq!(bob_ticket.cleanup().buffers_freed, 1);
    assert_eq!(bob_ticket.cleanup().mappings_removed, 1);
    let completion = manager
        .complete_reset(bob_ticket, ResetOutcome::Unconfirmed)
        .expect("quarantine");
    assert!(completion.quarantined);
    assert_eq!(
        manager
            .assign_device(reset_unsupported, bob)
            .expect_err("quarantined"),
        DeviceError::DeviceQuarantined
    );

    let iso_ticket = manager
        .begin_reset(isolated, ResetCause::Fault)
        .expect("isolated reset");
    assert_eq!(iso_ticket.cleanup().buffers_freed, 1);
    assert_eq!(iso_ticket.cleanup().mappings_removed, 1);
    assert_eq!(iso_ticket.cleanup().routes_disabled, 1);
    let clean_completion = manager
        .complete_reset(iso_ticket, ResetOutcome::ConfirmedClean)
        .expect("clean reset");
    assert_eq!(clean_completion.status, DeviceStatus::Available);
    assert!(!clean_completion.quarantined);
    let reused = manager
        .assign_device(isolated, bob)
        .expect("reassign after clean reset");
    let reused_buffer = manager
        .allocate_buffer(&reused, isolated, 1)
        .expect("reused buffer");
    let _reused_mapping = manager
        .map_buffer(
            &reused,
            isolated,
            reused_buffer,
            0x10_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("reused map");
    let _ = manager.release_client(bob).expect("release bob");
    let _ = manager.release_client(trusted).expect("release trusted");
    let _ = manager.release_client(alice).expect("release alice");

    let audit = assert_clean(&manager);
    assert_eq!(audit.devices_bound, 7);
    assert_eq!(audit.groups, 5);
    assert_eq!(audit.devices_quarantined, 1);
    assert_eq!(audit.clients_registered, 3);
    assert_eq!(audit.allocated_frames, 0);
    let stats = manager.stats();
    assert_eq!(stats.bridges_skipped, 1);
    assert_eq!(stats.insufficient_isolation_denials, 3);
    assert_eq!(stats.assignments_created, stats.assignments_released);
    assert_eq!(stats.domains_created, stats.domains_released);
    assert_eq!(stats.buffers_allocated, stats.buffers_freed);
    assert_eq!(stats.pages_allocated, stats.pages_freed);
    assert_eq!(stats.mappings_created, stats.mappings_removed);
    assert_eq!(stats.routes_enabled, stats.routes_disabled);
    assert_eq!(
        stats.interrupts_delivered,
        stats.interrupts_acknowledged + stats.interrupts_invalidated
    );
    assert_eq!(
        stats.resets_started,
        stats.resets_completed_clean + stats.resets_quarantined
    );
    assert_eq!(stats.resets_started, 2);
    assert_eq!(stats.resets_completed_clean, 1);
    assert_eq!(stats.resets_quarantined, 1);
    assert_eq!(stats.devices_quarantined, 1);

    let marker = format!(
        "DMA_DRILL status=pass_simulated qualification={} physical_isolation={} pci_bound={} bridges_skipped={} groups={} pci_discovery=1 pci_bind=1 iommu_domains=1 dma_buffers=1 buffer_lifetimes=1 permission_enforcement=1 irq_isolation=1 irq_ack=1 exclusive_assignment=1 reset_quarantine=1 insufficient_isolation_denied={} cleanup_leaks=0 physical_hardware=absent",
        sim::SIMULATION_LABEL,
        sim::PHYSICAL_ISOLATION_STATUS,
        audit.devices_bound,
        stats.bridges_skipped,
        audit.groups,
        stats.insufficient_isolation_denials,
    );
    assert!(marker.starts_with("DMA_DRILL status=pass_simulated "));
    assert!(marker.contains("physical_isolation=blocked"));
    assert!(marker.contains("cleanup_leaks=0"));
    println!("{marker}");
}

#[test]
fn interrupt_requester_id_isolates_group_siblings() {
    let mut manager = manager();
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let multi0 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_0);
    let multi1 = device_id(&manager, sim::MULTIFUNCTION_ENDPOINT_1);
    let assignment = manager
        .assign_group(sim::GROUP_MULTIFUNCTION_ISOLATED, alice)
        .expect("assign group");
    assert_eq!(
        manager.device_info(multi1).expect("multi1").status,
        DeviceStatus::Assigned
    );

    let route = manager
        .route_interrupt(&assignment, multi0, 0, VectorId(0x41))
        .expect("route primary function");
    assert_eq!(
        manager
            .simulate_interrupt(sim::MULTIFUNCTION_ENDPOINT_1, 0)
            .expect_err("sibling requester must not share route"),
        DeviceError::InterruptUnrouted
    );
    assert_eq!(manager.stats().interrupts_dropped, 1);
    assert_eq!(manager.pending_interrupt_count(), 0);

    let delivery = manager
        .simulate_interrupt(sim::MULTIFUNCTION_ENDPOINT_0, 0)
        .expect("own requester delivery");
    assert_eq!(delivery.device(), multi0);
    assert_eq!(delivery.source(), 0);
    assert_eq!(delivery.vector(), VectorId(0x41));
    assert_eq!(manager.pending_interrupt_count(), 1);
    let ack = manager
        .ack_interrupt(&assignment, delivery)
        .expect("ack own delivery");
    assert_eq!(ack.device, multi0);
    assert_eq!(ack.vector, VectorId(0x41));

    manager
        .unroute_interrupt(&assignment, route)
        .expect("unroute");
    let cleanup = manager
        .release_assignment(&assignment)
        .expect("release assignment");
    assert_eq!(cleanup.assignments_released, 1);
    assert_eq!(cleanup.devices_released, 2);
    assert_eq!(cleanup.routes_disabled, 0);
    let audit = assert_clean(&manager);
    assert_eq!(audit.devices_bound, 7);
}

#[test]
fn group_reset_requires_all_members_support_confirmed_clean() {
    let bdf0 = PciBdf::new(0, 5, 0);
    let bdf1 = PciBdf::new(0, 5, 1);
    let mut fabric = SimulatedPciFabric::new();
    let mut function0 = raw_function(bdf0);
    function0.header_type = 0x80;
    let mut function1 = raw_function(bdf1);
    function1.header_type = 0x80;
    fabric.insert(function0).expect("insert function 0");
    fabric.insert(function1).expect("insert function 1");
    let discovery = fabric.enumerate().expect("enumerate pair");
    let profiles = [
        DeviceFirmwareProfile {
            bdf: bdf0,
            iommu_group: GroupId(7),
            dma_remapping: true,
            interrupt_remapping: true,
            peer_isolated: true,
            reset_supported: true,
            interrupt_sources: 2,
        },
        DeviceFirmwareProfile {
            bdf: bdf1,
            iommu_group: GroupId(7),
            dma_remapping: true,
            interrupt_remapping: true,
            peer_isolated: true,
            reset_supported: false,
            interrupt_sources: 2,
        },
    ];
    let mut manager = DeviceManager::bind(&discovery, &profiles).expect("bind pair");
    let alice = register(&mut manager, 1, ClientTrust::Untrusted);
    let device0 = device_id(&manager, bdf0);
    let device1 = device_id(&manager, bdf1);
    let group = GroupId(7);
    let assignment = manager.assign_group(group, alice).expect("assign pair");

    let buffer = manager
        .allocate_buffer(&assignment, device0, 1)
        .expect("allocate buffer");
    let mapping = manager
        .map_buffer(
            &assignment,
            device0,
            buffer,
            0x80_0000,
            DmaPerms::READ_WRITE,
        )
        .expect("map buffer");
    let route = manager
        .route_interrupt(&assignment, device1, 0, VectorId(0x77))
        .expect("route peer");
    let delivery = manager
        .simulate_interrupt(bdf1, 0)
        .expect("pending peer delivery");

    let ticket = manager
        .begin_reset(device1, ResetCause::Fault)
        .expect("begin group reset");
    assert_eq!(ticket.group(), group);
    let cleanup = ticket.cleanup();
    assert_eq!(cleanup.assignments_released, 1);
    assert_eq!(cleanup.devices_released, 2);
    assert_eq!(cleanup.buffers_freed, 1);
    assert_eq!(cleanup.mappings_removed, 1);
    assert_eq!(cleanup.routes_disabled, 1);
    assert_eq!(cleanup.interrupts_invalidated, 1);
    assert_eq!(cleanup.domains_released, 1);
    assert_eq!(
        manager
            .allocate_buffer(&assignment, device0, 1)
            .expect_err("assignment torn down"),
        DeviceError::ResetInProgress
    );
    assert_eq!(
        manager
            .ack_interrupt(&assignment, delivery)
            .expect_err("delivery invalidated"),
        DeviceError::StaleInterrupt
    );
    assert_eq!(
        manager
            .unroute_interrupt(&assignment, route)
            .expect_err("route invalidated"),
        DeviceError::StaleInterruptRoute
    );
    assert_eq!(
        manager
            .unmap_buffer(&assignment, mapping)
            .expect_err("mapping invalidated"),
        DeviceError::StaleMapping
    );

    assert_eq!(
        manager
            .complete_reset(ticket, ResetOutcome::ConfirmedClean)
            .expect_err("one member lacks reset support"),
        DeviceError::ResetUnsupported
    );
    assert_eq!(
        manager.device_info(device0).expect("device 0").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager.device_info(device1).expect("device 1").status,
        DeviceStatus::Quarantined
    );
    assert_eq!(
        manager.complete_reset(ticket, ResetOutcome::ConfirmedClean),
        Err(DeviceError::StaleResetTicket)
    );
    assert_eq!(
        manager.assign_group(group, alice),
        Err(DeviceError::DeviceQuarantined)
    );
    assert_eq!(manager.stats().resets_started, 1);
    assert_eq!(manager.stats().resets_quarantined, 1);
    assert_eq!(manager.stats().resets_completed_clean, 0);
    assert_eq!(manager.stats().devices_quarantined, 2);
    let audit = manager.audit().expect("audit quarantined pair");
    assert_eq!(audit.devices_quarantined, 2);
    assert_eq!(audit.active_buffers, 0);
    assert_eq!(audit.allocated_frames, 0);
    assert!(audit.is_leak_free());
}
