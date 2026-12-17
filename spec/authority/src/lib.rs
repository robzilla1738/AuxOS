#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod explore;
#[cfg(any(test, feature = "fault-injection"))]
pub mod faults;
pub mod invariants;
pub mod prng;
pub mod state;
pub mod trace;
pub mod transition;
pub mod types;

pub use invariants::{check_invariants, check_state_invariants};
pub use state::{
    AuthorityModel, BudgetAccount, EndpointState, Grant, KernelObject, QueuedTransfer,
    RevocationReceipt, Slot, SlotState, Task, TaskLifecycle,
};
pub use types::{
    BootstrapGrant, Bounds, Epoch, Generation, GrantId, Handle, InvariantId, MessageId, ModelError,
    ObjectId, ObjectKind, Operation, Outcome, RevocationId, Rights, SlotIndex, TaskId,
    TransferMode, Violation,
};
