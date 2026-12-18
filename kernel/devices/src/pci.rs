//! Simulated PCI configuration space, deterministic bus enumeration, and discovery results.
//!
//! This module models the PCI enumeration algorithm against an in-memory configuration-space
//! fixture. It never touches port I/O, ECAM, firmware, or physical hardware.

/// Capacity of the simulated PCI configuration space fabric.
pub const MAX_PCI_FUNCTIONS: usize = 32;

/// Maximum number of discovered functions in one enumeration result.
pub const MAX_DISCOVERED_FUNCTIONS: usize = 24;

/// Maximum number of buses (root bus plus bridge secondary buses) walked in one enumeration.
pub const MAX_DISCOVERED_BUSES: usize = 16;

/// Vendor ID returned for an absent function (both vendor and device read as `0xffff`).
pub const ABSENT_VENDOR_ID: u16 = 0xffff;

/// Errors produced by the simulated PCI fabric or its enumeration algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciError {
    /// A bus/device/function address is outside validated PCI ranges.
    InvalidBdf,
    /// A function already exists at the supplied address.
    DuplicateFunction,
    /// The simulated fabric capacity is exhausted.
    FunctionTableFull,
    /// A bridge reported a secondary bus number of zero.
    InvalidBridgeBus,
    /// A bridge points at an already discovered bus (cycle or illegal bus alias).
    DuplicateBridgeBus,
    /// More buses were discovered than [`MAX_DISCOVERED_BUSES`] allows.
    BusTableFull,
    /// Enumeration found more functions than [`MAX_DISCOVERED_FUNCTIONS`] allows.
    DiscoveryTableFull,
    /// No function was present on the root bus.
    NoRootDevices,
}

/// PCI bus/device/function address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciBdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciBdf {
    /// Construct an address without validating the device/function fields.
    #[must_use]
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Self {
            bus,
            device,
            function,
        }
    }

    /// True when device is in `0..32` and function is in `0..8`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.device < 32 && self.function < 8
    }

    /// PCI requester ID encoding used by the simulated IOMMU and interrupt remapper.
    #[must_use]
    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8) | ((self.device as u16) << 3) | self.function as u16
    }
}

/// One simulated PCI configuration space function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedPciFunction {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision: u8,
    pub base_class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub secondary_bus: Option<u8>,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
}

impl SimulatedPciFunction {
    /// True for PCI-to-PCI bridge functions (base class `0x06`, subclass `0x04`).
    #[must_use]
    pub const fn is_bridge_class(&self) -> bool {
        self.base_class == 0x06 && self.subclass == 0x04
    }

    /// True when the header-type multifunction bit (`0x80`) is set.
    #[must_use]
    pub const fn is_multifunction(&self) -> bool {
        (self.header_type & 0x80) != 0
    }
}

/// In-memory simulated PCI configuration space exposing 32-bit config reads at standard offsets.
#[derive(Debug, Clone, Copy)]
pub struct SimulatedPciFabric {
    functions: [Option<SimulatedPciFunction>; MAX_PCI_FUNCTIONS],
}

impl SimulatedPciFabric {
    /// Create an empty simulated fabric.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            functions: [None; MAX_PCI_FUNCTIONS],
        }
    }

    /// Insert one simulated function. Rejects invalid or duplicate addresses and capacity
    /// exhaustion.
    pub fn insert(&mut self, function: SimulatedPciFunction) -> Result<(), PciError> {
        if !function.bdf.is_valid() {
            return Err(PciError::InvalidBdf);
        }
        if self.find(function.bdf).is_some() {
            return Err(PciError::DuplicateFunction);
        }
        for slot in &mut self.functions {
            if slot.is_none() {
                *slot = Some(function);
                return Ok(());
            }
        }
        Err(PciError::FunctionTableFull)
    }

    fn find(&self, bdf: PciBdf) -> Option<&SimulatedPciFunction> {
        self.functions
            .iter()
            .flatten()
            .find(|function| function.bdf == bdf)
    }

    /// Simulated 32-bit config-space read. Absent functions return `0xffff_ffff` at offset 0.
    fn read_config(&self, bdf: PciBdf, offset: u8) -> u32 {
        let Some(function) = self.find(bdf) else {
            return if offset == 0x00 { 0xffff_ffff } else { 0 };
        };
        match offset {
            0x00 => (u32::from(function.device_id) << 16) | u32::from(function.vendor_id),
            0x08 => {
                (u32::from(function.base_class) << 24)
                    | (u32::from(function.subclass) << 16)
                    | (u32::from(function.prog_if) << 8)
                    | u32::from(function.revision)
            }
            0x0c => (u32::from(function.header_type) << 16) | 0x0000_0001,
            0x18 => {
                let secondary = function.secondary_bus.unwrap_or(0);
                (u32::from(secondary) << 8) | u32::from(bdf.bus)
            }
            0x2c => {
                (u32::from(function.subsystem_device) << 16) | u32::from(function.subsystem_vendor)
            }
            _ => 0,
        }
    }

    /// Walk the simulated PCI hierarchy starting at bus 0, following PCI-PCI bridges, and decode
    /// present functions (respecting the multifunction bit on function 0).
    pub fn enumerate(&self) -> Result<PciDiscovery, PciError> {
        let mut buses = [0u8; MAX_DISCOVERED_BUSES];
        buses[0] = 0;
        let mut bus_count = 1usize;
        let mut next_bus = 0usize;
        let mut discovery = PciDiscovery::new();
        let mut root_functions = 0usize;

        while next_bus < bus_count {
            let bus = buses[next_bus];
            next_bus += 1;

            for device in 0..32u8 {
                let fn0 = PciBdf::new(bus, device, 0);
                let fn0_id = self.read_config(fn0, 0x00);
                if (fn0_id & 0xffff) as u16 == ABSENT_VENDOR_ID {
                    continue;
                }
                let fn0_header_word = self.read_config(fn0, 0x0c);
                let fn0_header = ((fn0_header_word >> 16) & 0xff) as u8;
                let multifunction = (fn0_header & 0x80) != 0;
                let function_limit = if multifunction { 8u8 } else { 1u8 };

                for function in 0..function_limit {
                    let bdf = PciBdf::new(bus, device, function);
                    let id_word = if function == 0 {
                        fn0_id
                    } else {
                        self.read_config(bdf, 0x00)
                    };
                    let vendor_id = (id_word & 0xffff) as u16;
                    if vendor_id == ABSENT_VENDOR_ID {
                        continue;
                    }
                    let device_id = (id_word >> 16) as u16;
                    let class_rev = self.read_config(bdf, 0x08);
                    let revision = (class_rev & 0xff) as u8;
                    let prog_if = ((class_rev >> 8) & 0xff) as u8;
                    let subclass = ((class_rev >> 16) & 0xff) as u8;
                    let base_class = ((class_rev >> 24) & 0xff) as u8;
                    let header_word = if function == 0 {
                        fn0_header_word
                    } else {
                        self.read_config(bdf, 0x0c)
                    };
                    let header_type = ((header_word >> 16) & 0xff) as u8;
                    let subsystem_word = self.read_config(bdf, 0x2c);
                    let subsystem_vendor = (subsystem_word & 0xffff) as u16;
                    let subsystem_device = (subsystem_word >> 16) as u16;
                    let is_bridge = base_class == 0x06 && subclass == 0x04;
                    let secondary_bus = if is_bridge {
                        let bus_word = self.read_config(bdf, 0x18);
                        let secondary = ((bus_word >> 8) & 0xff) as u8;
                        if secondary == 0 {
                            return Err(PciError::InvalidBridgeBus);
                        }
                        if buses[..bus_count].contains(&secondary) {
                            return Err(PciError::DuplicateBridgeBus);
                        }
                        if bus_count >= MAX_DISCOVERED_BUSES {
                            return Err(PciError::BusTableFull);
                        }
                        buses[bus_count] = secondary;
                        bus_count += 1;
                        Some(secondary)
                    } else {
                        None
                    };
                    if bus == 0 {
                        root_functions += 1;
                    }
                    discovery.push(DiscoveredFunction {
                        bdf,
                        vendor_id,
                        device_id,
                        revision,
                        base_class,
                        subclass,
                        prog_if,
                        header_type,
                        is_bridge,
                        secondary_bus,
                        subsystem_vendor,
                        subsystem_device,
                    })?;
                }
            }
        }

        if root_functions == 0 {
            return Err(PciError::NoRootDevices);
        }
        Ok(discovery)
    }
}

impl Default for SimulatedPciFabric {
    fn default() -> Self {
        Self::new()
    }
}

/// Decoded function returned by simulated PCI discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredFunction {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision: u8,
    pub base_class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    pub is_bridge: bool,
    pub secondary_bus: Option<u8>,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
}

impl DiscoveredFunction {
    /// PCI requester ID derived from this function's bus/device/function.
    #[must_use]
    pub const fn requester_id(&self) -> u16 {
        self.bdf.requester_id()
    }
}

/// Bounded discovery result from one simulated bus enumeration.
#[derive(Debug, Clone)]
pub struct PciDiscovery {
    functions: [Option<DiscoveredFunction>; MAX_DISCOVERED_FUNCTIONS],
    count: usize,
}

impl PciDiscovery {
    const fn new() -> Self {
        Self {
            functions: [None; MAX_DISCOVERED_FUNCTIONS],
            count: 0,
        }
    }

    fn push(&mut self, function: DiscoveredFunction) -> Result<(), PciError> {
        if self.count >= MAX_DISCOVERED_FUNCTIONS {
            return Err(PciError::DiscoveryTableFull);
        }
        let slot = self
            .functions
            .get_mut(self.count)
            .ok_or(PciError::DiscoveryTableFull)?;
        *slot = Some(function);
        self.count += 1;
        Ok(())
    }

    /// Number of discovered functions (endpoints plus bridges).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when discovery found no functions.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterate discovered functions in deterministic scan order.
    pub fn functions(&self) -> impl Iterator<Item = &DiscoveredFunction> {
        self.functions.iter().take(self.count).flatten()
    }

    /// Iterate discovered non-bridge endpoints.
    pub fn endpoints(&self) -> impl Iterator<Item = &DiscoveredFunction> {
        self.functions().filter(|function| !function.is_bridge)
    }

    /// Find one discovered function by exact address.
    #[must_use]
    pub fn find(&self, bdf: PciBdf) -> Option<&DiscoveredFunction> {
        self.functions().find(|function| function.bdf == bdf)
    }

    /// Number of discovered bridges.
    #[must_use]
    pub fn bridge_count(&self) -> usize {
        self.functions()
            .filter(|function| function.is_bridge)
            .count()
    }

    /// Number of discovered non-bridge endpoints.
    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.endpoints().count()
    }
}
