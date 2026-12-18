use crate::error::IoError;
use crate::types::{DeviceTick, ReclaimReport, ResourceUsage};

/// Maximum simultaneously attached simulated USB input devices.
pub const MAX_USB_DEVICES: usize = 2;
/// Capacity of the bounded simulated USB input event queue.
pub const MAX_USB_INPUT_EVENTS: usize = 8;

/// Monotonic simulated USB device identifier. Identifiers are never reused.
pub type UsbDeviceId = u32;

/// Supported simulated USB input peripheral classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbDeviceKind {
    /// Boot keyboard style key input.
    Keyboard,
    /// Relative pointer and button input.
    Mouse,
}

impl UsbDeviceKind {
    /// Stable lowercase report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Mouse => "mouse",
        }
    }
}

/// Attached simulated USB input device identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbDeviceInfo {
    /// Monotonic device identifier assigned at attach.
    pub id: UsbDeviceId,
    /// Supported input class.
    pub kind: UsbDeviceKind,
}

/// Simulated USB input report payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbInputEventKind {
    /// Key press or release.
    Key {
        /// Usage code supplied by the fixture.
        code: u8,
        /// True for press, false for release.
        pressed: bool,
    },
    /// Relative pointer movement.
    PointerMove {
        /// Horizontal delta.
        dx: i16,
        /// Vertical delta.
        dy: i16,
    },
    /// Pointer button press or release.
    Button {
        /// Button index supplied by the fixture.
        button: u8,
        /// True for press, false for release.
        pressed: bool,
    },
}

/// One queued input event attributed to its originating USB device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbInputEvent {
    /// Device that produced the event.
    pub device_id: UsbDeviceId,
    /// Input report payload.
    pub input: UsbInputEventKind,
}

/// Result of a simulated USB unplug/detach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbDetachReport {
    /// Device that was removed.
    pub device_id: UsbDeviceId,
    /// Queued events from that device discarded during unplug.
    pub queued_events_purged: usize,
}

/// Observable status of the simulated USB input fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbStatus {
    /// Currently attached devices in stable slots.
    pub attached: [Option<UsbDeviceInfo>; MAX_USB_DEVICES],
    /// Queued input events awaiting host polling.
    pub queued_events: usize,
    /// Maximum bounded input queue capacity.
    pub queue_capacity: usize,
    /// Total attach events processed.
    pub attaches: u64,
    /// Total detach events processed.
    pub detaches: u64,
    /// Accepted input reports.
    pub reports_received: u64,
    /// Input events returned to the host.
    pub events_delivered: u64,
    /// Queued events discarded because their device was unplugged.
    pub events_purged: u64,
}

/// Deterministic software fixture for the USB input attach/detach/event protocol.
///
/// This is explicitly a simulation: it stores fixed-capacity device and event tables and
/// performs no xHCI, MMIO, DMA or interrupt access.
#[derive(Debug)]
pub(crate) struct SimulatedUsbInput {
    devices: [Option<UsbDeviceInfo>; MAX_USB_DEVICES],
    queue: [Option<UsbInputEvent>; MAX_USB_INPUT_EVENTS],
    next_device_id: UsbDeviceId,
    attaches: u64,
    detaches: u64,
    reports_received: u64,
    events_delivered: u64,
    events_purged: u64,
}

impl SimulatedUsbInput {
    pub(crate) const fn new() -> Self {
        Self {
            devices: [None; MAX_USB_DEVICES],
            queue: [None; MAX_USB_INPUT_EVENTS],
            next_device_id: 1,
            attaches: 0,
            detaches: 0,
            reports_received: 0,
            events_delivered: 0,
            events_purged: 0,
        }
    }

    pub(crate) fn attach(&mut self, kind: UsbDeviceKind) -> Result<UsbDeviceId, IoError> {
        let slot_index = self
            .devices
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IoError::UsbDeviceLimit)?;
        let device_id = self.next_device_id;
        let next_device_id = device_id.checked_add(1).ok_or(IoError::CounterExhausted)?;
        let Some(slot) = self.devices.get_mut(slot_index) else {
            return Err(IoError::UsbDeviceLimit);
        };
        *slot = Some(UsbDeviceInfo {
            id: device_id,
            kind,
        });
        self.next_device_id = next_device_id;
        self.attaches = self.attaches.saturating_add(1);
        Ok(device_id)
    }

    fn is_attached(&self, device_id: UsbDeviceId) -> bool {
        self.devices
            .iter()
            .flatten()
            .any(|device| device.id == device_id)
    }

    pub(crate) fn detach(&mut self, device_id: UsbDeviceId) -> Result<UsbDetachReport, IoError> {
        let Some(index) = self
            .devices
            .iter()
            .position(|slot| matches!(slot, Some(device) if device.id == device_id))
        else {
            return Err(IoError::UsbDeviceNotAttached);
        };
        let Some(slot) = self.devices.get_mut(index) else {
            return Err(IoError::UsbDeviceNotAttached);
        };
        *slot = None;
        self.detaches = self.detaches.saturating_add(1);

        let mut compacted = [None; MAX_USB_INPUT_EVENTS];
        let mut write_index = 0usize;
        let mut purged = 0usize;
        for slot in &mut self.queue {
            if let Some(event) = slot.take() {
                if event.device_id == device_id {
                    purged += 1;
                } else if let Some(destination) = compacted.get_mut(write_index) {
                    *destination = Some(event);
                    write_index += 1;
                }
            }
        }
        self.queue = compacted;
        self.events_purged = self.events_purged.saturating_add(purged as u64);
        Ok(UsbDetachReport {
            device_id,
            queued_events_purged: purged,
        })
    }

    pub(crate) fn inject_input(
        &mut self,
        device_id: UsbDeviceId,
        input: UsbInputEventKind,
    ) -> Result<(), IoError> {
        if !self.is_attached(device_id) {
            return Err(IoError::UsbDeviceNotAttached);
        }
        let slot_index = self
            .queue
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IoError::UsbInputQueueFull)?;
        let Some(slot) = self.queue.get_mut(slot_index) else {
            return Err(IoError::UsbInputQueueFull);
        };
        *slot = Some(UsbInputEvent { device_id, input });
        self.reports_received = self.reports_received.saturating_add(1);
        Ok(())
    }

    pub(crate) fn poll_input(&mut self) -> Result<Option<UsbInputEvent>, IoError> {
        let event = self.queue.first_mut().and_then(|slot| slot.take());
        let Some(event) = event else {
            return Ok(None);
        };
        self.queue.rotate_left(1);
        if let Some(last) = self.queue.last_mut() {
            *last = None;
        }
        self.events_delivered = self.events_delivered.saturating_add(1);
        Ok(Some(event))
    }

    pub(crate) fn resource_usage(&self) -> ResourceUsage {
        let queued = self.queue.iter().filter(|slot| slot.is_some()).count() as u32;
        ResourceUsage {
            queued_items: queued,
            ..ResourceUsage::ZERO
        }
    }

    pub(crate) fn reset_for_restart(&mut self, _now: u64) -> ReclaimReport {
        let queued = self.queue.iter().filter(|slot| slot.is_some()).count() as u32;
        self.queue = [None; MAX_USB_INPUT_EVENTS];
        ReclaimReport {
            queued_items: queued,
            ..ReclaimReport::ZERO
        }
    }

    pub(crate) fn status(&self) -> UsbStatus {
        UsbStatus {
            attached: self.devices,
            queued_events: self.queue.iter().filter(|slot| slot.is_some()).count(),
            queue_capacity: MAX_USB_INPUT_EVENTS,
            attaches: self.attaches,
            detaches: self.detaches,
            reports_received: self.reports_received,
            events_delivered: self.events_delivered,
            events_purged: self.events_purged,
        }
    }

    pub(crate) fn advance(&mut self, _now: u64) -> DeviceTick {
        DeviceTick::default()
    }
}
