use core::fmt;

/// Structured failures returned by the supervised native driver protocol.
///
/// Every failed operation leaves supervisor, driver and simulated device state unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// Restart policy or internal configuration is outside bounded limits.
    InvalidConfiguration,
    /// A timeout, latency, length or other scalar argument is invalid.
    InvalidArgument,
    /// A caller-supplied output buffer cannot hold the requested data.
    BufferTooSmall,
    /// A monotonic clock or request/identifier counter would overflow.
    CounterExhausted,
    /// The supervised machine has already powered off.
    PoweredOff,
    /// A power-off transition was requested after the machine was already off.
    AlreadyPoweredOff,
    /// `bring_up` was called for a driver that is not offline.
    DriverNotOffline,
    /// The driver has no live endpoint (offline, pending restart or stopped).
    DriverNotReady,
    /// The driver exhausted its bounded restart budget and refuses new work.
    DriverQuarantined,
    /// The handle belongs to an older driver generation and is no longer valid.
    StaleHandle,
    /// A device operation was issued with a handle for a different driver kind.
    HandleKindMismatch,
    /// The bounded NVMe submission queue is full.
    NvmeQueueFull,
    /// The requested logical block range lies outside the simulated namespace.
    NvmeOutOfRange,
    /// The NVMe transfer length is zero, not sector aligned, or too large.
    NvmeInvalidLength,
    /// The request identifier is unknown in the current driver generation.
    NvmeInvalidRequest,
    /// All supported USB input device slots are occupied.
    UsbDeviceLimit,
    /// No attached USB device matches the supplied identifier.
    UsbDeviceNotAttached,
    /// The bounded USB input event queue is full.
    UsbInputQueueFull,
    /// The wired network link is down.
    NetLinkDown,
    /// The bounded network queue is full.
    NetQueueFull,
    /// A network frame has zero length.
    NetFrameEmpty,
    /// A network frame exceeds the simulated MTU.
    NetFrameTooLarge,
    /// All simulated display buffers are allocated.
    DisplayBufferLimit,
    /// The display buffer identifier does not exist in this driver generation.
    DisplayInvalidBuffer,
    /// The display buffer is owned by scanout or is already being presented.
    DisplayBufferBusy,
    /// A display buffer write extends outside the fixed frame.
    DisplayBounds,
    /// The bounded display scanout queue is full.
    DisplayQueueFull,
    /// The display fence identifier is unknown in this driver generation.
    DisplayInvalidFence,
}

impl IoError {
    /// Stable lowercase wire/report name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfiguration => "invalid_configuration",
            Self::InvalidArgument => "invalid_argument",
            Self::BufferTooSmall => "buffer_too_small",
            Self::CounterExhausted => "counter_exhausted",
            Self::PoweredOff => "powered_off",
            Self::AlreadyPoweredOff => "already_powered_off",
            Self::DriverNotOffline => "driver_not_offline",
            Self::DriverNotReady => "driver_not_ready",
            Self::DriverQuarantined => "driver_quarantined",
            Self::StaleHandle => "stale_handle",
            Self::HandleKindMismatch => "handle_kind_mismatch",
            Self::NvmeQueueFull => "nvme_queue_full",
            Self::NvmeOutOfRange => "nvme_out_of_range",
            Self::NvmeInvalidLength => "nvme_invalid_length",
            Self::NvmeInvalidRequest => "nvme_invalid_request",
            Self::UsbDeviceLimit => "usb_device_limit",
            Self::UsbDeviceNotAttached => "usb_device_not_attached",
            Self::UsbInputQueueFull => "usb_input_queue_full",
            Self::NetLinkDown => "net_link_down",
            Self::NetQueueFull => "net_queue_full",
            Self::NetFrameEmpty => "net_frame_empty",
            Self::NetFrameTooLarge => "net_frame_too_large",
            Self::DisplayBufferLimit => "display_buffer_limit",
            Self::DisplayInvalidBuffer => "display_invalid_buffer",
            Self::DisplayBufferBusy => "display_buffer_busy",
            Self::DisplayBounds => "display_bounds",
            Self::DisplayQueueFull => "display_queue_full",
            Self::DisplayInvalidFence => "display_invalid_fence",
        }
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
