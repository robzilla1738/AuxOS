//! Pending external effects, idempotent dispatch, and lease fencing.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ContinuityError;
use crate::sha256::Sha256;
use crate::types::{EffectId, validate_name};
use crate::{MAX_EFFECT_PAYLOAD_BYTES, MAX_EFFECTS};

const REQUEST_DOMAIN: &[u8] = b"auxos.continuity.effect-request.v1\0";

/// Delivery state of an external effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectState {
    /// Declared in the workspace but never sent to the external service.
    Pending,
    /// A send may have reached the service without a confirmed acknowledgement.
    Dispatched,
    /// Confirmed by the external service receipt.
    Committed { receipt_id: u64 },
}

impl EffectState {
    /// Stable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dispatched => "dispatched",
            Self::Committed { .. } => "committed",
        }
    }

    /// Whether the effect has a confirmed terminal receipt.
    pub const fn is_committed(self) -> bool {
        matches!(self, Self::Committed { .. })
    }
}

/// A typed outbound effect embedded in a workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalEffect {
    effect_id: EffectId,
    idempotency_key: u64,
    service: String,
    payload: Vec<u8>,
    state: EffectState,
}

impl ExternalEffect {
    /// Creates a new pending external effect.
    pub fn new(
        effect_id: EffectId,
        idempotency_key: u64,
        service: &str,
        payload: &[u8],
    ) -> Result<Self, ContinuityError> {
        let effect = Self {
            effect_id,
            idempotency_key,
            service: String::from(service),
            payload: payload.to_vec(),
            state: EffectState::Pending,
        };
        effect.validate()?;
        Ok(effect)
    }

    /// Stable effect identifier.
    pub const fn effect_id(&self) -> EffectId {
        self.effect_id
    }

    /// Durable idempotency key sent to the external service.
    pub const fn idempotency_key(&self) -> u64 {
        self.idempotency_key
    }

    /// Target service name.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Effect payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Current reconciliation state.
    pub const fn state(&self) -> EffectState {
        self.state
    }

    /// Digest binding the immutable request identity: effect id, service, and payload.
    pub fn request_digest(&self) -> [u8; 32] {
        request_digest(self.effect_id, &self.service, &self.payload)
    }

    pub(crate) fn validate(&self) -> Result<(), ContinuityError> {
        if self.effect_id == 0 || self.idempotency_key == 0 {
            return Err(ContinuityError::InvalidEffect);
        }
        validate_name(&self.service)?;
        if self.payload.is_empty() || self.payload.len() > MAX_EFFECT_PAYLOAD_BYTES {
            return Err(ContinuityError::InvalidEffect);
        }
        if matches!(self.state, EffectState::Committed { receipt_id: 0 }) {
            return Err(ContinuityError::InvalidEffect);
        }
        Ok(())
    }

    pub(crate) fn same_request(&self, other: &Self) -> bool {
        self.effect_id == other.effect_id
            && self.idempotency_key == other.idempotency_key
            && self.service == other.service
            && self.payload == other.payload
    }

    pub(crate) fn with_state(&self, state: EffectState) -> Self {
        let mut next = self.clone();
        next.state = state;
        next
    }
}

fn request_digest(effect_id: EffectId, service: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DOMAIN);
    hasher.update(&effect_id.to_be_bytes());
    hasher.update(&(service.len() as u32).to_be_bytes());
    hasher.update(service.as_bytes());
    hasher.update(&(payload.len() as u32).to_be_bytes());
    hasher.update(payload);
    hasher.finalize()
}

/// Request passed to the external effect ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectDispatch {
    effect_id: EffectId,
    idempotency_key: u64,
    service: String,
    payload: Vec<u8>,
    request_digest: [u8; 32],
    lease_epoch: u64,
}

impl EffectDispatch {
    /// Builds a dispatch request from a validated effect and the current workspace lease epoch.
    pub fn from_effect(effect: &ExternalEffect, lease_epoch: u64) -> Result<Self, ContinuityError> {
        effect.validate()?;
        if lease_epoch == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        Ok(Self {
            effect_id: effect.effect_id,
            idempotency_key: effect.idempotency_key,
            service: effect.service.clone(),
            payload: effect.payload.clone(),
            request_digest: effect.request_digest(),
            lease_epoch,
        })
    }

    /// Idempotency key for this request.
    pub const fn idempotency_key(&self) -> u64 {
        self.idempotency_key
    }

    /// Lease epoch that authorizes this attempt.
    pub const fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }
}

/// Confirmed receipt returned by the external effect ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectReceipt {
    pub receipt_id: u64,
    pub effect_id: EffectId,
    pub idempotency_key: u64,
    pub request_digest: [u8; 32],
}

/// Result of an accepted dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectDispatchResult {
    pub receipt: EffectReceipt,
    /// `true` when this call created the external effect; `false` when an existing receipt
    /// was returned for a duplicate idempotency key.
    pub executed: bool,
}

/// Endpoint-level outcome of dispatching one workspace effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    Committed {
        receipt: EffectReceipt,
        executed: bool,
    },
    UnknownAck,
    AlreadyCommitted {
        receipt_id: u64,
    },
}

/// Deterministic status report from reconciling all pending workspace effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EffectReconciliationReport {
    pub reconciled_from_service: u32,
    pub dispatched_pending: u32,
    pub retried_after_dispatch: u32,
    pub ack_unknown: u32,
    pub already_committed: u32,
    pub pending_remaining: u32,
    pub duplicate_suppressed_delta: u32,
    pub total_executions: u64,
}

/// Deterministic in-memory external effect service with idempotency keys and lease fences.
#[derive(Debug)]
pub struct EffectLedger {
    next_receipt_id: u64,
    executions: Vec<ExecutionRecord>,
    fences: Vec<LeaseFence>,
    lost_acks: Vec<u64>,
    total_executions: u64,
    dispatch_calls: u64,
    duplicate_suppressed: u64,
    stale_rejected: u64,
}

#[derive(Debug, Clone)]
struct ExecutionRecord {
    receipt: EffectReceipt,
    service: String,
}

#[derive(Debug, Clone, Copy)]
struct LeaseFence {
    idempotency_key: u64,
    epoch: u64,
}

impl EffectLedger {
    /// Creates an empty external service model.
    pub const fn new() -> Self {
        Self {
            next_receipt_id: 1,
            executions: Vec::new(),
            fences: Vec::new(),
            lost_acks: Vec::new(),
            total_executions: 0,
            dispatch_calls: 0,
            duplicate_suppressed: 0,
            stale_rejected: 0,
        }
    }

    /// Injects a single lost acknowledgement on the next dispatch for `idempotency_key`.
    pub fn inject_ack_loss(&mut self, idempotency_key: u64) {
        self.lost_acks.push(idempotency_key);
    }

    /// Advances and records the lease fence for an effect key.
    pub fn fence(&mut self, idempotency_key: u64, lease_epoch: u64) -> Result<(), ContinuityError> {
        if idempotency_key == 0 || lease_epoch == 0 {
            return Err(ContinuityError::InvalidArgument);
        }
        if let Some(fence) = self
            .fences
            .iter_mut()
            .find(|fence| fence.idempotency_key == idempotency_key)
        {
            if fence.epoch > lease_epoch {
                return Err(ContinuityError::StaleLease);
            }
            fence.epoch = lease_epoch;
        } else {
            self.fences.push(LeaseFence {
                idempotency_key,
                epoch: lease_epoch,
            });
        }
        Ok(())
    }

    /// Queries the committed receipt for an idempotency key, if any.
    pub fn query(&self, idempotency_key: u64) -> Option<EffectReceipt> {
        self.executions
            .iter()
            .find(|record| record.receipt.idempotency_key == idempotency_key)
            .map(|record| record.receipt)
    }

    /// Executes or deduplicates one effect request.
    pub fn dispatch(
        &mut self,
        request: &EffectDispatch,
    ) -> Result<EffectDispatchResult, ContinuityError> {
        if request.effect_id == 0
            || request.idempotency_key == 0
            || request.lease_epoch == 0
            || validate_name(&request.service).is_err()
            || request.payload.is_empty()
            || request.payload.len() > MAX_EFFECT_PAYLOAD_BYTES
            || request.request_digest
                != request_digest(request.effect_id, &request.service, &request.payload)
        {
            return Err(ContinuityError::InvalidEffect);
        }

        if let Some(fence) = self
            .fences
            .iter()
            .find(|fence| fence.idempotency_key == request.idempotency_key)
            && fence.epoch > request.lease_epoch
        {
            self.stale_rejected += 1;
            return Err(ContinuityError::StaleLease);
        }

        self.dispatch_calls += 1;

        if let Some(record) = self
            .executions
            .iter()
            .find(|record| record.receipt.idempotency_key == request.idempotency_key)
            .cloned()
        {
            if record.receipt.effect_id != request.effect_id
                || record.service != request.service
                || record.receipt.request_digest != request.request_digest
            {
                return Err(ContinuityError::IdempotencyConflict);
            }
            self.duplicate_suppressed += 1;
            self.advance_fence(request.idempotency_key, request.lease_epoch);
            if self.consume_lost_ack(request.idempotency_key) {
                return Err(ContinuityError::AckLost);
            }
            return Ok(EffectDispatchResult {
                receipt: record.receipt,
                executed: false,
            });
        }

        let receipt_id = self.next_receipt_id;
        self.next_receipt_id = self
            .next_receipt_id
            .checked_add(1)
            .ok_or(ContinuityError::CounterExhausted)?;
        let receipt = EffectReceipt {
            receipt_id,
            effect_id: request.effect_id,
            idempotency_key: request.idempotency_key,
            request_digest: request.request_digest,
        };
        self.executions.push(ExecutionRecord {
            receipt,
            service: request.service.clone(),
        });
        self.total_executions += 1;
        self.advance_fence(request.idempotency_key, request.lease_epoch);
        if self.consume_lost_ack(request.idempotency_key) {
            return Err(ContinuityError::AckLost);
        }
        Ok(EffectDispatchResult {
            receipt,
            executed: true,
        })
    }

    fn advance_fence(&mut self, idempotency_key: u64, lease_epoch: u64) {
        if let Some(fence) = self
            .fences
            .iter_mut()
            .find(|fence| fence.idempotency_key == idempotency_key)
        {
            if fence.epoch < lease_epoch {
                fence.epoch = lease_epoch;
            }
        } else {
            self.fences.push(LeaseFence {
                idempotency_key,
                epoch: lease_epoch,
            });
        }
    }

    fn consume_lost_ack(&mut self, idempotency_key: u64) -> bool {
        if let Some(index) = self
            .lost_acks
            .iter()
            .position(|key| *key == idempotency_key)
        {
            let _ = self.lost_acks.remove(index);
            true
        } else {
            false
        }
    }

    /// Number of times the external effect for `idempotency_key` actually executed (0 or 1).
    pub fn execution_count(&self, idempotency_key: u64) -> u64 {
        self.executions
            .iter()
            .filter(|record| record.receipt.idempotency_key == idempotency_key)
            .count() as u64
    }

    /// Total external executions across all keys.
    pub const fn total_executions(&self) -> u64 {
        self.total_executions
    }

    /// Total accepted dispatch attempts, including deduplicated retries.
    pub const fn dispatch_calls(&self) -> u64 {
        self.dispatch_calls
    }

    /// Number of duplicate dispatch attempts that returned an existing receipt.
    pub const fn duplicate_suppressed(&self) -> u64 {
        self.duplicate_suppressed
    }

    /// Number of stale-lease dispatch attempts rejected before execution.
    pub const fn stale_rejected(&self) -> u64 {
        self.stale_rejected
    }

    /// Current lease fence epoch for a key, if fenced.
    pub fn fence_epoch(&self, idempotency_key: u64) -> Option<u64> {
        self.fences
            .iter()
            .find(|fence| fence.idempotency_key == idempotency_key)
            .map(|fence| fence.epoch)
    }

    /// Maximum number of effects tracked by one workspace.
    pub const fn max_effects() -> usize {
        MAX_EFFECTS
    }
}

impl Default for EffectLedger {
    fn default() -> Self {
        Self::new()
    }
}
