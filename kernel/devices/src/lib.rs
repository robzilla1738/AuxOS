//! AuxOS kernel device isolation and DMA state machine (`kernel/devices`, no_std).
//!
//! This crate models PCI discovery/binding, IOMMU groups and domains, exclusive device
//! assignment, DMA buffer lifetimes, interrupt isolation/routing/acknowledgement, reset
//! quarantine, and cleanup auditing as a fixed-capacity deterministic state machine.
//!
//! **Qualification is simulated only.** Every topology, PCI identity, IOMMU group, interrupt
//! route, frame address, and reset outcome comes from the explicitly labeled simulation
//! fixture in [`sim`]. Physical PCI enumeration, VT-d/AMD-Vi programming, interrupt remapping,
//! and hardware reset-completion observation are not implemented; physical isolation acceptance
//! remains BLOCKED. A device whose IOMMU group lacks DMA remapping, interrupt remapping, or peer
//! isolation is never assignable to an untrusted client.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod manager;
pub mod pci;
pub mod sim;
pub mod types;

pub use manager::DeviceManager;
pub use pci::{
    ABSENT_VENDOR_ID, DiscoveredFunction, MAX_DISCOVERED_BUSES, MAX_DISCOVERED_FUNCTIONS,
    MAX_PCI_FUNCTIONS, PciBdf, PciDiscovery, PciError, SimulatedPciFabric, SimulatedPciFunction,
};
pub use types::*;
