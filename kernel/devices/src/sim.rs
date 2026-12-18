//! Clearly labeled **simulated** PCI/IOMMU/IRQ fixture for kernel device isolation drills.
//!
//! Every vendor/device ID, topology edge, IOMMU group, interrupt capability, and reset property
//! here is synthetic fixture data. It is not a capture from any physical machine and must never
//! be used to claim hardware qualification. The fixture exists so the deterministic state
//! machine in [`crate::DeviceManager`] can be tested without hardware.
//!
//! Physical PCI discovery, VT-d/AMD-Vi programming, ACS observation, MSI-X/interrupt-remapping
//! table installation, and FLR/reset completion are all absent and remain BLOCKED.

use crate::pci::{PciBdf, PciError, SimulatedPciFabric, SimulatedPciFunction};
use crate::types::{DeviceFirmwareProfile, GroupId};

/// Label attached to every qualification/report surface for this fixture.
pub const SIMULATION_LABEL: &str = "simulated_fixture";

/// Physical isolation acceptance is blocked in this environment.
pub const PHYSICAL_ISOLATION_STATUS: &str = "blocked";

/// Synthetic vendor ID (`0x5349`, ASCII "SI") used by every fixture function.
pub const SIMULATED_VENDOR_ID: u16 = 0x5349;

/// Synthetic PCI-to-PCI bridge on root bus 0.
pub const BRIDGE_BDF: PciBdf = PciBdf::new(0, 0x1c, 0);
/// Isolated singleton endpoint with full remap and reset support.
pub const ISOLATED_ENDPOINT: PciBdf = PciBdf::new(0, 3, 0);
/// First function of a fully isolated multifunction pair.
pub const MULTIFUNCTION_ENDPOINT_0: PciBdf = PciBdf::new(0, 2, 0);
/// Second function of a fully isolated multifunction pair.
pub const MULTIFUNCTION_ENDPOINT_1: PciBdf = PciBdf::new(0, 2, 1);
/// Endpoint that lacks DMA remapping, interrupt remapping, and peer isolation.
pub const INSUFFICIENT_ENDPOINT: PciBdf = PciBdf::new(0, 4, 0);
/// Isolated endpoint behind the bridge whose reset support is absent.
pub const RESET_UNSUPPORTED_ENDPOINT: PciBdf = PciBdf::new(1, 1, 0);
/// Primary function of a group tainted by a non-peer-isolated peer.
pub const TAINTED_GROUP_PRIMARY: PciBdf = PciBdf::new(1, 0, 0);
/// Peer function that makes its shared IOMMU group insufficient for untrusted clients.
pub const TAINTED_GROUP_PEER: PciBdf = PciBdf::new(1, 0, 1);

/// Fully isolated singleton group (8 interrupt sources, reset supported).
pub const GROUP_ISOLATED: GroupId = GroupId(1);
/// Fully isolated two-function multifunction group (4 interrupt sources each).
pub const GROUP_MULTIFUNCTION_ISOLATED: GroupId = GroupId(2);
/// Isolated group with missing reset support.
pub const GROUP_RESET_UNSUPPORTED: GroupId = GroupId(3);
/// Individually insufficient singleton group (no DMA/interrupt remap or peer isolation).
pub const GROUP_INSUFFICIENT: GroupId = GroupId(4);
/// Multi-function group tainted because one member lacks ACS/peer isolation.
pub const GROUP_PEER_TAINTED: GroupId = GroupId(5);

const REFERENCE_FUNCTIONS: [SimulatedPciFunction; 8] = [
    SimulatedPciFunction {
        bdf: MULTIFUNCTION_ENDPOINT_0,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0020,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x80,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0020,
    },
    SimulatedPciFunction {
        bdf: MULTIFUNCTION_ENDPOINT_1,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0021,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x80,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0021,
    },
    SimulatedPciFunction {
        bdf: ISOLATED_ENDPOINT,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0030,
        revision: 0x02,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0030,
    },
    SimulatedPciFunction {
        bdf: INSUFFICIENT_ENDPOINT,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0040,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0040,
    },
    SimulatedPciFunction {
        bdf: BRIDGE_BDF,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x00b0,
        revision: 0x01,
        base_class: 0x06,
        subclass: 0x04,
        prog_if: 0x00,
        header_type: 0x01,
        secondary_bus: Some(1),
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x00b1,
    },
    SimulatedPciFunction {
        bdf: TAINTED_GROUP_PRIMARY,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0100,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x80,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0100,
    },
    SimulatedPciFunction {
        bdf: TAINTED_GROUP_PEER,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0101,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x80,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0101,
    },
    SimulatedPciFunction {
        bdf: RESET_UNSUPPORTED_ENDPOINT,
        vendor_id: SIMULATED_VENDOR_ID,
        device_id: 0x0110,
        revision: 0x01,
        base_class: 0x00,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        secondary_bus: None,
        subsystem_vendor: SIMULATED_VENDOR_ID,
        subsystem_device: 0x0110,
    },
];

/// Simulated firmware isolation table matching the seven fixture endpoints.
pub const REFERENCE_PROFILES: [DeviceFirmwareProfile; 7] = [
    DeviceFirmwareProfile {
        bdf: MULTIFUNCTION_ENDPOINT_0,
        iommu_group: GROUP_MULTIFUNCTION_ISOLATED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: true,
        reset_supported: true,
        interrupt_sources: 4,
    },
    DeviceFirmwareProfile {
        bdf: MULTIFUNCTION_ENDPOINT_1,
        iommu_group: GROUP_MULTIFUNCTION_ISOLATED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: true,
        reset_supported: true,
        interrupt_sources: 4,
    },
    DeviceFirmwareProfile {
        bdf: ISOLATED_ENDPOINT,
        iommu_group: GROUP_ISOLATED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: true,
        reset_supported: true,
        interrupt_sources: 8,
    },
    DeviceFirmwareProfile {
        bdf: INSUFFICIENT_ENDPOINT,
        iommu_group: GROUP_INSUFFICIENT,
        dma_remapping: false,
        interrupt_remapping: false,
        peer_isolated: false,
        reset_supported: true,
        interrupt_sources: 2,
    },
    DeviceFirmwareProfile {
        bdf: TAINTED_GROUP_PRIMARY,
        iommu_group: GROUP_PEER_TAINTED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: true,
        reset_supported: true,
        interrupt_sources: 4,
    },
    DeviceFirmwareProfile {
        bdf: TAINTED_GROUP_PEER,
        iommu_group: GROUP_PEER_TAINTED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: false,
        reset_supported: true,
        interrupt_sources: 4,
    },
    DeviceFirmwareProfile {
        bdf: RESET_UNSUPPORTED_ENDPOINT,
        iommu_group: GROUP_RESET_UNSUPPORTED,
        dma_remapping: true,
        interrupt_remapping: true,
        peer_isolated: true,
        reset_supported: false,
        interrupt_sources: 1,
    },
];

/// Build the simulated PCI fabric fixture. Always succeeds for the static table.
pub fn reference_fabric() -> Result<SimulatedPciFabric, PciError> {
    let mut fabric = SimulatedPciFabric::new();
    for function in &REFERENCE_FUNCTIONS {
        fabric.insert(*function)?;
    }
    Ok(fabric)
}

/// Borrow the simulated firmware profile table.
#[must_use]
pub fn reference_profiles() -> &'static [DeviceFirmwareProfile] {
    &REFERENCE_PROFILES
}
