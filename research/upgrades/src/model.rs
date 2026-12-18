//! Abstract storage-migration model for the MIGRATE research task.
//!
//! The model describes a branch migration coordinated with an UPDATE schema
//! checkpoint advance. It is a software model only; physical storage, torn
//! sectors, and hardware power cuts are outside its scope.

use core::fmt;

pub const MIGRATION_SCHEMA_V1: u32 = 1;
pub const MIGRATION_SCHEMA_V2: u32 = 2;
pub const PUBLISH_FLUSH_BOUNDARIES: u32 = 2;
pub const MODEL_PHASE_COUNT: usize = 6;
pub const MODEL_ACTION_COUNT: usize = 4;
pub const MODEL_FAULT_COUNT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPresence {
    Clean,
    Restored,
}

impl TargetPresence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Restored => "Restored",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    SourceReady,
    Exported,
    RestoreInterrupted,
    Restored,
    CheckpointInterrupted,
    Migrated,
}

impl Phase {
    pub const ALL: [Self; MODEL_PHASE_COUNT] = [
        Self::SourceReady,
        Self::Exported,
        Self::RestoreInterrupted,
        Self::Restored,
        Self::CheckpointInterrupted,
        Self::Migrated,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceReady => "SourceReady",
            Self::Exported => "Exported",
            Self::RestoreInterrupted => "RestoreInterrupted",
            Self::Restored => "Restored",
            Self::CheckpointInterrupted => "CheckpointInterrupted",
            Self::Migrated => "Migrated",
        }
    }

    pub const fn target_presence(self) -> TargetPresence {
        match self {
            Self::SourceReady | Self::Exported | Self::RestoreInterrupted => TargetPresence::Clean,
            Self::Restored | Self::CheckpointInterrupted | Self::Migrated => {
                TargetPresence::Restored
            }
        }
    }

    pub const fn checkpoint_schema(self) -> u32 {
        match self {
            Self::Migrated => MIGRATION_SCHEMA_V2,
            _ => MIGRATION_SCHEMA_V1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Export,
    Restore,
    CommitCheckpoint,
    ConfirmComplete,
}

impl Action {
    pub const ALL: [Self; MODEL_ACTION_COUNT] = [
        Self::Export,
        Self::Restore,
        Self::CommitCheckpoint,
        Self::ConfirmComplete,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Export => "Export",
            Self::Restore => "Restore",
            Self::CommitCheckpoint => "CommitCheckpoint",
            Self::ConfirmComplete => "ConfirmComplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    BeforeFlush1,
    AfterFlush1,
    BeforeFlush2,
    AfterFlush2,
}

impl Fault {
    pub const ALL: [Self; MODEL_FAULT_COUNT] = [
        Self::None,
        Self::BeforeFlush1,
        Self::AfterFlush1,
        Self::BeforeFlush2,
        Self::AfterFlush2,
    ];

    pub const CRASH_FAULTS: [Self; 4] = [
        Self::BeforeFlush1,
        Self::AfterFlush1,
        Self::BeforeFlush2,
        Self::AfterFlush2,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::BeforeFlush1 => "BeforeFlush1",
            Self::AfterFlush1 => "AfterFlush1",
            Self::BeforeFlush2 => "BeforeFlush2",
            Self::AfterFlush2 => "AfterFlush2",
        }
    }

    pub const fn is_crash(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `(flush_index, after_flush)` for a crash fault.
    pub const fn crash_plan(self) -> Option<(u32, bool)> {
        match self {
            Self::None => None,
            Self::BeforeFlush1 => Some((1, false)),
            Self::AfterFlush1 => Some((1, true)),
            Self::BeforeFlush2 => Some((2, false)),
            Self::AfterFlush2 => Some((2, true)),
        }
    }

    /// True when the block root publish has durably committed its new root.
    pub const fn durable_commit(self) -> bool {
        matches!(self, Self::None | Self::AfterFlush2)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepResult {
    Ok,
    ErrDeviceIo,
}

impl StepResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ErrDeviceIo => "err_device_io",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelState {
    pub phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub next: Phase,
    pub result: StepResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelObservation {
    pub target_presence: TargetPresence,
    pub target_exact: bool,
    pub source_ack_intact: bool,
    pub checkpoint_schema: u32,
    pub active_version: u64,
    pub boot_active_v2: bool,
    pub rollback_to_v1_allowed: bool,
    pub acknowledged_objects_lost: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelError {
    InvalidTransition {
        phase: Phase,
        action: Action,
        fault: Fault,
    },
    NoRecoveryAction {
        phase: Phase,
    },
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition {
                phase,
                action,
                fault,
            } => write!(
                f,
                "invalid migration transition: phase={} action={} fault={}",
                phase.as_str(),
                action.as_str(),
                fault.as_str()
            ),
            Self::NoRecoveryAction { phase } => {
                write!(f, "no recovery action from phase={}", phase.as_str())
            }
        }
    }
}

/// UPDATE `check_schema_checkpoint`: v1 release supports schema 1 only.
pub const fn rollback_to_v1_allowed(checkpoint_schema: u32) -> bool {
    checkpoint_schema == MIGRATION_SCHEMA_V1
}

impl ModelState {
    pub const fn new(phase: Phase) -> Self {
        Self { phase }
    }

    pub const fn observation(self) -> ModelObservation {
        let target_presence = self.phase.target_presence();
        let checkpoint_schema = self.phase.checkpoint_schema();
        ModelObservation {
            target_presence,
            target_exact: true,
            source_ack_intact: true,
            checkpoint_schema,
            active_version: MIGRATION_SCHEMA_V2 as u64,
            boot_active_v2: true,
            rollback_to_v1_allowed: rollback_to_v1_allowed(checkpoint_schema),
            acknowledged_objects_lost: 0,
        }
    }

    pub const fn invariant_holds(self) -> bool {
        let observation = self.observation();
        matches!(
            observation.target_presence,
            TargetPresence::Clean | TargetPresence::Restored
        ) && observation.target_exact
            && observation.source_ack_intact
            && observation.checkpoint_schema >= MIGRATION_SCHEMA_V1
            && observation.checkpoint_schema <= MIGRATION_SCHEMA_V2
            && observation.rollback_to_v1_allowed
                == rollback_to_v1_allowed(observation.checkpoint_schema)
            && observation.boot_active_v2
            && observation.acknowledged_objects_lost == 0
    }

    pub fn apply(self, action: Action, fault: Fault) -> Result<Transition, ModelError> {
        let invalid = || ModelError::InvalidTransition {
            phase: self.phase,
            action,
            fault,
        };
        match (self.phase, action) {
            (Phase::SourceReady, Action::Export) if !fault.is_crash() => Ok(Transition {
                next: Phase::Exported,
                result: StepResult::Ok,
            }),
            (Phase::Exported | Phase::RestoreInterrupted, Action::Restore) => {
                if fault.durable_commit() {
                    Ok(Transition {
                        next: Phase::Restored,
                        result: if fault.is_crash() {
                            StepResult::ErrDeviceIo
                        } else {
                            StepResult::Ok
                        },
                    })
                } else {
                    Ok(Transition {
                        next: Phase::RestoreInterrupted,
                        result: StepResult::ErrDeviceIo,
                    })
                }
            }
            (Phase::Restored | Phase::CheckpointInterrupted, Action::CommitCheckpoint) => {
                if fault.durable_commit() {
                    Ok(Transition {
                        next: Phase::Migrated,
                        result: if fault.is_crash() {
                            StepResult::ErrDeviceIo
                        } else {
                            StepResult::Ok
                        },
                    })
                } else {
                    Ok(Transition {
                        next: Phase::CheckpointInterrupted,
                        result: StepResult::ErrDeviceIo,
                    })
                }
            }
            (Phase::Migrated, Action::ConfirmComplete) if !fault.is_crash() => Ok(Transition {
                next: Phase::Migrated,
                result: StepResult::Ok,
            }),
            _ => Err(invalid()),
        }
    }
}

/// Deterministic recovery planner after an interruption or a completed step.
pub fn recovery_action(phase: Phase) -> Result<Action, ModelError> {
    match phase {
        Phase::SourceReady => Err(ModelError::NoRecoveryAction { phase }),
        Phase::Exported | Phase::RestoreInterrupted => Ok(Action::Restore),
        Phase::Restored | Phase::CheckpointInterrupted => Ok(Action::CommitCheckpoint),
        Phase::Migrated => Ok(Action::ConfirmComplete),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_invariants_and_recovery_plan_hold() -> Result<(), ModelError> {
        let mut valid_transitions = 0usize;
        for phase in Phase::ALL {
            let mut recovery_phase = phase;
            if phase != Phase::SourceReady {
                for _ in 0..2 {
                    let action = recovery_action(recovery_phase)?;
                    let transition = ModelState::new(recovery_phase).apply(action, Fault::None)?;
                    recovery_phase = transition.next;
                }
                assert_eq!(recovery_phase, Phase::Migrated);
            }
            assert!(ModelState::new(phase).invariant_holds());
            for action in Action::ALL {
                for fault in Fault::ALL {
                    if let Ok(transition) = ModelState::new(phase).apply(action, fault) {
                        valid_transitions += 1;
                        assert!(ModelState::new(transition.next).invariant_holds());
                        assert_eq!(
                            transition.result == StepResult::ErrDeviceIo,
                            fault.is_crash()
                        );
                    }
                }
            }
        }
        assert_eq!(valid_transitions, 22);
        Ok(())
    }
}
