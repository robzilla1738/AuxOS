//! Typed provider registry, task contracts, and intersected authority limits.

use crate::types::{Cancellation, IntentError, Name, PrincipalId, Privacy, Rights, Visibility};

/// Maximum installed providers (provider ids are slot indices `1..=MAX_PROVIDERS`).
pub const MAX_PROVIDERS: usize = 8;

/// Typed value/port identifier.
pub type TypeId = u16;
/// Provider slot identifier (`1..=MAX_PROVIDERS`).
pub type ProviderId = u16;

/// Metadata for one installed typed provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSpec {
    /// Slot identifier.
    pub id: ProviderId,
    /// Human-readable provider name bound into plan digests.
    pub name: Name,
    /// Required input type.
    pub input_type: TypeId,
    /// Produced output type.
    pub output_type: TypeId,
    /// Effect/authority bits required to run this provider.
    pub rights: Rights,
    /// Data exposure class of the provider.
    pub privacy: Privacy,
    /// Declared quality score (`0..=100`).
    pub quality: u8,
    /// Estimated wall-clock ticks for one execution.
    pub estimated_ticks: u32,
    /// Estimated compute units for one execution.
    pub compute_units: u32,
    /// Estimated spend credits for one execution.
    pub spend: u32,
    /// Provider descriptor revision bound into plan digests.
    pub revision: u32,
    /// Cancellation guarantee the provider actually offers.
    pub cancellation: Cancellation,
}

impl ProviderSpec {
    fn validate(&self) -> Result<(), IntentError> {
        if self.id == 0 || self.id as usize > MAX_PROVIDERS {
            return Err(IntentError::InvalidProvider);
        }
        if self.input_type == 0 || self.output_type == 0 {
            return Err(IntentError::InvalidType);
        }
        if self.quality > 100 || self.estimated_ticks == 0 || self.revision == 0 {
            return Err(IntentError::InvalidProvider);
        }
        Ok(())
    }
}

/// Fixed-capacity registry of installed providers indexed by provider id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderRegistry {
    providers: [Option<ProviderSpec>; MAX_PROVIDERS],
}

impl ProviderRegistry {
    /// Empty registry.
    pub const fn new() -> Self {
        Self {
            providers: [None; MAX_PROVIDERS],
        }
    }

    /// Install a provider descriptor at its declared slot.
    pub fn register(&mut self, spec: ProviderSpec) -> Result<(), IntentError> {
        spec.validate()?;
        let index = (spec.id - 1) as usize;
        if self.providers[index].is_some() {
            return Err(IntentError::ProviderExists);
        }
        self.providers[index] = Some(spec);
        Ok(())
    }

    /// Look up a provider by id.
    pub fn provider(&self, id: ProviderId) -> Option<&ProviderSpec> {
        if id == 0 || id as usize > MAX_PROVIDERS {
            return None;
        }
        self.providers[(id - 1) as usize].as_ref()
    }
}

/// Bounds that grants, organization policy, and the task request must all allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Allowed effect/authority bits.
    pub rights: Rights,
    /// Maximum spend credits.
    pub max_spend: u32,
    /// Maximum permitted data exposure.
    pub max_privacy: Privacy,
    /// Maximum wall-clock ticks.
    pub deadline_ticks: u32,
}

impl Limits {
    /// Intersect two bound sets, keeping only the stricter ceiling on each axis.
    pub fn intersect(self, other: Self) -> Self {
        Self {
            rights: self.rights.intersection(other.rights),
            max_spend: self.max_spend.min(other.max_spend),
            max_privacy: self.max_privacy.stricter(other.max_privacy),
            deadline_ticks: self.deadline_ticks.min(other.deadline_ticks),
        }
    }

    /// Intersect existing grants, organization policy, and the task request.
    pub fn effective(grant: Self, org_policy: Self, request: Self) -> Self {
        grant.intersect(org_policy).intersect(request)
    }
}

/// A typed intent task: principal, purpose, typed input/output, taint visibility, and request limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskSpec {
    /// Originating principal (must be non-zero).
    pub principal: PrincipalId,
    /// Declared task purpose label.
    pub purpose: Name,
    /// Typed task input.
    pub input_type: TypeId,
    /// Typed task output.
    pub output_type: TypeId,
    /// Visibility/taint of input data.
    pub input_visibility: Visibility,
    /// Requested authority ceilings before intersection.
    pub limits: Limits,
}

impl TaskSpec {
    /// Construct and validate a task contract.
    pub fn new(
        principal: PrincipalId,
        purpose: Name,
        input_type: TypeId,
        output_type: TypeId,
        input_visibility: Visibility,
        limits: Limits,
    ) -> Result<Self, IntentError> {
        let task = Self {
            principal,
            purpose,
            input_type,
            output_type,
            input_visibility,
            limits,
        };
        task.validate()?;
        Ok(task)
    }

    /// Check structural task validity.
    pub fn validate(&self) -> Result<(), IntentError> {
        if self.principal == 0
            || self.input_type == 0
            || self.output_type == 0
            || self.limits.deadline_ticks == 0
        {
            return Err(IntentError::InvalidTask);
        }
        Ok(())
    }
}
