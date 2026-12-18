use crate::digest_bytes;
use crate::error::IoError;
use crate::types::{DeviceTick, ReclaimReport, ResourceUsage};

/// Maximum frame size (MTU) for the simulated wired network.
pub const NET_MAX_FRAME_BYTES: usize = 64;
/// Bounded capacity of the simulated transmit queue.
pub const NET_TX_DEPTH: usize = 4;
/// Bounded capacity of the simulated receive queue.
pub const NET_RX_DEPTH: usize = 4;
/// Default deterministic transmit completion latency in ticks.
pub const NET_DEFAULT_TX_LATENCY_TICKS: u64 = 1;
/// Fixed simulated wired NIC hardware address.
pub const WIRED_NET_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
/// Simulated wired-link MTU in bytes.
pub const WIRED_NET_MTU: usize = NET_MAX_FRAME_BYTES;

/// Monotonic simulated network transmit identifier.
pub type NetTxId = u32;

/// Observable status of the simulated wired network fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetStatus {
    /// Physical link state (simulated cable state).
    pub link_up: bool,
    /// Frames awaiting simulated transmission.
    pub tx_queued: usize,
    /// Frames awaiting host receive.
    pub rx_queued: usize,
    /// Transmit queue capacity.
    pub tx_queue_capacity: usize,
    /// Receive queue capacity.
    pub rx_queue_capacity: usize,
    /// Future transmit completion latency in ticks.
    pub tx_latency_ticks: u64,
    /// Fixed simulated NIC MAC address.
    pub mac: [u8; 6],
    /// Link MTU.
    pub mtu: usize,
    /// Total accepted transmit submissions.
    pub frames_submitted: u64,
    /// Total transmits completed by the simulated NIC.
    pub frames_transmitted: u64,
    /// Total incoming frames accepted from the simulated wire.
    pub frames_received: u64,
    /// Total incoming frames delivered to the host.
    pub frames_delivered: u64,
    /// Total transmit frames dropped by link loss.
    pub tx_dropped: u64,
    /// Total receive frames dropped by link loss.
    pub rx_dropped: u64,
    /// Identifier of the most recent completed transmit.
    pub last_tx_id: Option<NetTxId>,
    /// FNV-1a digest of the most recent completed transmit payload.
    pub last_tx_digest: Option<u64>,
    /// Length of the most recent completed transmit payload.
    pub last_tx_len: Option<usize>,
}

/// Outcome of a simulated wired link state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetLinkReport {
    /// Link state after the transition.
    pub link_up: bool,
    /// Pending transmit frames dropped during this transition.
    pub tx_dropped: u32,
    /// Queued receive frames dropped during this transition.
    pub rx_dropped: u32,
    /// Total frame bytes reclaimed by dropping queued frames.
    pub bytes_dropped: u64,
}

#[derive(Debug, Clone, Copy)]
struct NetFrame {
    len: u8,
    data: [u8; NET_MAX_FRAME_BYTES],
}

impl NetFrame {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > NET_MAX_FRAME_BYTES {
            return None;
        }
        let len = u8::try_from(bytes.len()).ok()?;
        let mut data = [0u8; NET_MAX_FRAME_BYTES];
        let destination = data.get_mut(..bytes.len())?;
        destination.copy_from_slice(bytes);
        Some(Self { len, data })
    }

    fn as_bytes(&self) -> &[u8] {
        match self.data.get(..usize::from(self.len)) {
            Some(bytes) => bytes,
            None => &[],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NetTxEntry {
    id: NetTxId,
    frame: NetFrame,
    complete_tick: u64,
    deadline_tick: u64,
}

/// Deterministic software fixture for the wired network link/queue protocol.
///
/// This is explicitly a simulation: it stores bounded transmit/receive frame queues and a
/// simulated link state. It performs no PCIe, MMIO, DMA, PHY or interrupt access.
#[derive(Debug)]
pub(crate) struct SimulatedWiredNet {
    link_up: bool,
    tx: [Option<NetTxEntry>; NET_TX_DEPTH],
    rx: [Option<NetFrame>; NET_RX_DEPTH],
    tx_latency_ticks: u64,
    next_tx_id: NetTxId,
    frames_submitted: u64,
    frames_transmitted: u64,
    frames_received: u64,
    frames_delivered: u64,
    tx_dropped: u64,
    rx_dropped: u64,
    last_tx_id: Option<NetTxId>,
    last_tx_digest: Option<u64>,
    last_tx_len: Option<usize>,
}

impl SimulatedWiredNet {
    pub(crate) const fn new() -> Self {
        Self {
            link_up: true,
            tx: [None; NET_TX_DEPTH],
            rx: [None; NET_RX_DEPTH],
            tx_latency_ticks: NET_DEFAULT_TX_LATENCY_TICKS,
            next_tx_id: 1,
            frames_submitted: 0,
            frames_transmitted: 0,
            frames_received: 0,
            frames_delivered: 0,
            tx_dropped: 0,
            rx_dropped: 0,
            last_tx_id: None,
            last_tx_digest: None,
            last_tx_len: None,
        }
    }

    pub(crate) fn set_latency(&mut self, latency_ticks: u64) -> Result<(), IoError> {
        if latency_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        self.tx_latency_ticks = latency_ticks;
        Ok(())
    }

    pub(crate) fn set_link(&mut self, up: bool) -> NetLinkReport {
        if self.link_up == up {
            return NetLinkReport {
                link_up: up,
                tx_dropped: 0,
                rx_dropped: 0,
                bytes_dropped: 0,
            };
        }
        if up {
            self.link_up = true;
            return NetLinkReport {
                link_up: true,
                tx_dropped: 0,
                rx_dropped: 0,
                bytes_dropped: 0,
            };
        }
        self.link_up = false;
        let mut tx_dropped = 0u32;
        let mut rx_dropped = 0u32;
        let mut bytes_dropped = 0u64;
        for slot in &mut self.tx {
            if let Some(entry) = slot.take() {
                tx_dropped = tx_dropped.saturating_add(1);
                bytes_dropped = bytes_dropped.saturating_add(u64::from(entry.frame.len));
            }
        }
        for slot in &mut self.rx {
            if let Some(frame) = slot.take() {
                rx_dropped = rx_dropped.saturating_add(1);
                bytes_dropped = bytes_dropped.saturating_add(u64::from(frame.len));
            }
        }
        self.tx_dropped = self.tx_dropped.saturating_add(u64::from(tx_dropped));
        self.rx_dropped = self.rx_dropped.saturating_add(u64::from(rx_dropped));
        NetLinkReport {
            link_up: false,
            tx_dropped,
            rx_dropped,
            bytes_dropped,
        }
    }

    pub(crate) fn transmit(
        &mut self,
        now: u64,
        frame: &[u8],
        timeout_ticks: u64,
    ) -> Result<NetTxId, IoError> {
        if timeout_ticks == 0 {
            return Err(IoError::InvalidArgument);
        }
        if frame.is_empty() {
            return Err(IoError::NetFrameEmpty);
        }
        if frame.len() > NET_MAX_FRAME_BYTES {
            return Err(IoError::NetFrameTooLarge);
        }
        if !self.link_up {
            return Err(IoError::NetLinkDown);
        }
        let slot_index = self
            .tx
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IoError::NetQueueFull)?;
        let complete_tick = now
            .checked_add(self.tx_latency_ticks)
            .ok_or(IoError::CounterExhausted)?;
        let deadline_tick = now
            .checked_add(timeout_ticks)
            .ok_or(IoError::CounterExhausted)?;
        let tx_id = self.next_tx_id;
        let next_tx_id = tx_id.checked_add(1).ok_or(IoError::CounterExhausted)?;
        let frame = NetFrame::from_bytes(frame).ok_or(IoError::NetFrameTooLarge)?;
        let Some(slot) = self.tx.get_mut(slot_index) else {
            return Err(IoError::NetQueueFull);
        };
        *slot = Some(NetTxEntry {
            id: tx_id,
            frame,
            complete_tick,
            deadline_tick,
        });
        self.next_tx_id = next_tx_id;
        self.frames_submitted = self.frames_submitted.saturating_add(1);
        Ok(tx_id)
    }

    pub(crate) fn inject_receive(&mut self, frame: &[u8]) -> Result<(), IoError> {
        if frame.is_empty() {
            return Err(IoError::NetFrameEmpty);
        }
        if frame.len() > NET_MAX_FRAME_BYTES {
            return Err(IoError::NetFrameTooLarge);
        }
        if !self.link_up {
            return Err(IoError::NetLinkDown);
        }
        let slot_index = self
            .rx
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IoError::NetQueueFull)?;
        let frame = NetFrame::from_bytes(frame).ok_or(IoError::NetFrameTooLarge)?;
        let Some(slot) = self.rx.get_mut(slot_index) else {
            return Err(IoError::NetQueueFull);
        };
        *slot = Some(frame);
        self.frames_received = self.frames_received.saturating_add(1);
        Ok(())
    }

    pub(crate) fn receive(&mut self, out: &mut [u8]) -> Result<Option<usize>, IoError> {
        if !self.link_up {
            return Err(IoError::NetLinkDown);
        }
        let Some(frame) = self.rx.first().and_then(|slot| slot.as_ref()) else {
            return Ok(None);
        };
        let bytes = frame.as_bytes();
        if out.len() < bytes.len() {
            return Err(IoError::BufferTooSmall);
        }
        let Some(destination) = out.get_mut(..bytes.len()) else {
            return Err(IoError::BufferTooSmall);
        };
        destination.copy_from_slice(bytes);
        let len = bytes.len();
        if let Some(front) = self.rx.first_mut() {
            *front = None;
        }
        self.rx.rotate_left(1);
        if let Some(last) = self.rx.last_mut() {
            *last = None;
        }
        self.frames_delivered = self.frames_delivered.saturating_add(1);
        Ok(Some(len))
    }

    pub(crate) fn advance(&mut self, now: u64) -> DeviceTick {
        let mut completed = 0u32;
        let mut timed_out = 0u32;
        loop {
            let mut next: Option<(usize, NetTxEntry)> = None;
            for (index, slot) in self.tx.iter().enumerate() {
                let Some(entry) = slot.as_ref() else {
                    continue;
                };
                if entry.complete_tick > entry.deadline_tick || entry.complete_tick > now {
                    continue;
                }
                let replace = match next {
                    None => true,
                    Some((_, best)) => {
                        (entry.complete_tick, entry.id) < (best.complete_tick, best.id)
                    }
                };
                if replace {
                    next = Some((index, *entry));
                }
            }
            let Some((index, entry)) = next else {
                break;
            };
            if let Some(slot) = self.tx.get_mut(index) {
                *slot = None;
            }
            let bytes = entry.frame.as_bytes();
            self.last_tx_id = Some(entry.id);
            self.last_tx_digest = Some(digest_bytes(bytes));
            self.last_tx_len = Some(bytes.len());
            self.frames_transmitted = self.frames_transmitted.saturating_add(1);
            completed = completed.saturating_add(1);
        }
        for slot in &self.tx {
            if let Some(entry) = slot.as_ref()
                && entry.complete_tick > entry.deadline_tick
                && entry.deadline_tick <= now
            {
                timed_out = timed_out.saturating_add(1);
            }
        }
        DeviceTick {
            completed,
            timed_out,
        }
    }

    pub(crate) fn resource_usage(&self) -> ResourceUsage {
        let tx_count = self.tx.iter().filter(|slot| slot.is_some()).count();
        let rx_count = self.rx.iter().filter(|slot| slot.is_some()).count();
        let mut reserved_bytes = 0u64;
        for entry in self.tx.iter().flatten() {
            reserved_bytes = reserved_bytes.saturating_add(u64::from(entry.frame.len));
        }
        for frame in self.rx.iter().flatten() {
            reserved_bytes = reserved_bytes.saturating_add(u64::from(frame.len));
        }
        ResourceUsage {
            pending_operations: tx_count as u32,
            queued_items: rx_count as u32,
            owned_buffers: 0,
            reserved_bytes,
        }
    }

    pub(crate) fn reset_for_restart(&mut self, _now: u64) -> ReclaimReport {
        let mut tx_count = 0u32;
        let mut rx_count = 0u32;
        let mut reserved_bytes = 0u64;
        for slot in &mut self.tx {
            if let Some(entry) = slot.take() {
                tx_count = tx_count.saturating_add(1);
                reserved_bytes = reserved_bytes.saturating_add(u64::from(entry.frame.len));
            }
        }
        for slot in &mut self.rx {
            if let Some(frame) = slot.take() {
                rx_count = rx_count.saturating_add(1);
                reserved_bytes = reserved_bytes.saturating_add(u64::from(frame.len));
            }
        }
        ReclaimReport {
            pending_operations: tx_count,
            queued_items: rx_count,
            reserved_bytes,
            ..ReclaimReport::ZERO
        }
    }

    pub(crate) fn status(&self) -> NetStatus {
        NetStatus {
            link_up: self.link_up,
            tx_queued: self.tx.iter().filter(|slot| slot.is_some()).count(),
            rx_queued: self.rx.iter().filter(|slot| slot.is_some()).count(),
            tx_queue_capacity: NET_TX_DEPTH,
            rx_queue_capacity: NET_RX_DEPTH,
            tx_latency_ticks: self.tx_latency_ticks,
            mac: WIRED_NET_MAC,
            mtu: WIRED_NET_MTU,
            frames_submitted: self.frames_submitted,
            frames_transmitted: self.frames_transmitted,
            frames_received: self.frames_received,
            frames_delivered: self.frames_delivered,
            tx_dropped: self.tx_dropped,
            rx_dropped: self.rx_dropped,
            last_tx_id: self.last_tx_id,
            last_tx_digest: self.last_tx_digest,
            last_tx_len: self.last_tx_len,
        }
    }
}
