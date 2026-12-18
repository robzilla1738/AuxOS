//! Fixed-capacity `#![no_std]` kernel IPC and authority state machine for AuxOS.
//!
//! The `KernelAuthority::step` transitions are a zero-allocation kernel implementation of
//! the `SPEC` executable authority model (`spec/authority`). Endpoint Send/Receive/
//! CancelSend and task death preserve handle ownership, enforce bounded queues/slots,
//! and reject post-revocation admissions. Notifications and interrupt delivery extend the
//! model with bounded waiter lists and explicit masked/unrouted/revoked refusals.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod extensions;
pub mod state;
pub mod transition;
pub mod types;

pub use extensions::{
    InterruptDelivery, InterruptStatus, IpcError, NotificationSignal, NotificationWait,
};
pub use state::{
    KernelAuthority, MAX_ENDPOINT_QUEUE, MAX_GRANTS, MAX_INTERRUPTS, MAX_OBJECTS, MAX_REVOCATIONS,
    MAX_SLOTS_PER_TASK, MAX_TASKS, MAX_WAITERS,
};
pub use types::{
    BootstrapGrant, Bounds, Epoch, Generation, GrantId, Handle, MessageId, ModelError, ObjectId,
    ObjectKind, Operation, Outcome, RevocationId, RevocationProgress, Rights, SlotIndex, TaskId,
    TransferMode,
};
