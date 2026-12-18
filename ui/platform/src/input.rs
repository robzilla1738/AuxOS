//! Owned keyboard/supervisor input endpoint translating events with provenance.

use core::fmt;

pub const MAX_INPUT_EVENTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    InvalidConsumer,
    EndpointAlreadyAttached,
    InvalidEndpoint,
    QueueFull,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConsumer => "invalid_input_consumer",
            Self::EndpointAlreadyAttached => "input_endpoint_already_attached",
            Self::InvalidEndpoint => "invalid_input_endpoint",
            Self::QueueFull => "input_queue_full",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Tab,
    Enter,
}

impl Key {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tab => "key_tab",
            Self::Enter => "key_return",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputProvenance {
    HardwareTrusted,
    SyntheticScripted,
}

impl InputProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareTrusted => "hardware_trusted",
            Self::SyntheticScripted => "synthetic_scripted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEventKind {
    Key(Key),
    SupervisorRevokeDocumentGrant,
}

impl InputEventKind {
    pub const fn event_name(self) -> &'static str {
        match self {
            Self::Key(Key::Tab) => "key_tab",
            Self::Key(Key::Enter) => "key_return",
            Self::SupervisorRevokeDocumentGrant => "supervisor_revoke_document_grant",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: InputEventKind,
    pub provenance: InputProvenance,
}

/// Attenuated handle identifying which consumer may post/poll the owned endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEndpoint {
    consumer: u32,
}

impl InputEndpoint {
    pub fn consumer(&self) -> u32 {
        self.consumer
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueueSlot {
    event: InputEvent,
}

impl QueueSlot {
    const fn empty() -> Self {
        Self {
            event: InputEvent {
                kind: InputEventKind::Key(Key::Tab),
                provenance: InputProvenance::SyntheticScripted,
            },
        }
    }
}

/// Bounded input service queue owned by the input router and scoped to one consumer endpoint.
#[derive(Debug)]
pub struct InputService {
    queue: [QueueSlot; MAX_INPUT_EVENTS],
    head: usize,
    len: usize,
    consumer: Option<u32>,
    posted: u64,
    delivered: u64,
    hardware_count: u64,
    synthetic_count: u64,
}

impl InputService {
    pub const fn new() -> Self {
        Self {
            queue: [QueueSlot::empty(); MAX_INPUT_EVENTS],
            head: 0,
            len: 0,
            consumer: None,
            posted: 0,
            delivered: 0,
            hardware_count: 0,
            synthetic_count: 0,
        }
    }

    pub fn attach_consumer(&mut self, consumer: u32) -> Result<InputEndpoint, InputError> {
        if consumer == 0 {
            return Err(InputError::InvalidConsumer);
        }
        if self.consumer.is_some() {
            return Err(InputError::EndpointAlreadyAttached);
        }
        self.consumer = Some(consumer);
        Ok(InputEndpoint { consumer })
    }

    pub fn post(
        &mut self,
        endpoint: InputEndpoint,
        kind: InputEventKind,
        provenance: InputProvenance,
    ) -> Result<(), InputError> {
        if self.consumer != Some(endpoint.consumer) {
            return Err(InputError::InvalidEndpoint);
        }
        if self.len >= MAX_INPUT_EVENTS {
            return Err(InputError::QueueFull);
        }
        let tail = (self.head + self.len) % MAX_INPUT_EVENTS;
        self.queue[tail] = QueueSlot {
            event: InputEvent { kind, provenance },
        };
        self.len += 1;
        self.posted += 1;
        match provenance {
            InputProvenance::HardwareTrusted => self.hardware_count += 1,
            InputProvenance::SyntheticScripted => self.synthetic_count += 1,
        }
        Ok(())
    }

    pub fn poll(&mut self, endpoint: InputEndpoint) -> Result<Option<InputEvent>, InputError> {
        if self.consumer != Some(endpoint.consumer) {
            return Err(InputError::InvalidEndpoint);
        }
        if self.len == 0 {
            return Ok(None);
        }
        let event = self.queue[self.head].event;
        self.head = (self.head + 1) % MAX_INPUT_EVENTS;
        self.len -= 1;
        self.delivered += 1;
        Ok(Some(event))
    }

    pub fn queued(&self) -> usize {
        self.len
    }

    pub fn posted(&self) -> u64 {
        self.posted
    }

    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    pub fn hardware_count(&self) -> u64 {
        self.hardware_count
    }

    pub fn synthetic_count(&self) -> u64 {
        self.synthetic_count
    }
}

impl Default for InputService {
    fn default() -> Self {
        Self::new()
    }
}
