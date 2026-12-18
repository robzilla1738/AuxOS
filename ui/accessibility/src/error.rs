//! Error taxonomy for the accessibility state machine.

use core::fmt;

/// Errors returned by accessible tree validation, focus navigation, input methods,
/// magnification and alternative control dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    DuplicateKey,
    MissingParent,
    TooManyNodes,
    TooDeep,
    InvalidRoot,
    InvalidName,
    TextTooLong,
    InvalidBounds,
    InvalidActionBinding,
    InvalidFocusable,
    InvalidModal,
    InvalidProtectedConfirmation,
    FocusNotAvailable,
    InvalidScale,
    InvalidZoom,
    UnknownVoiceCommand,
    VoiceActionUnavailable,
    AlternativeControlDisabled,
    SyntheticProtectedInput,
    ProtectedConfirmationNotArmed,
}

impl AccessError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateKey => "duplicate_key",
            Self::MissingParent => "missing_parent",
            Self::TooManyNodes => "too_many_nodes",
            Self::TooDeep => "too_deep",
            Self::InvalidRoot => "invalid_root",
            Self::InvalidName => "invalid_name",
            Self::TextTooLong => "text_too_long",
            Self::InvalidBounds => "invalid_bounds",
            Self::InvalidActionBinding => "invalid_action_binding",
            Self::InvalidFocusable => "invalid_focusable",
            Self::InvalidModal => "invalid_modal",
            Self::InvalidProtectedConfirmation => "invalid_protected_confirmation",
            Self::FocusNotAvailable => "focus_not_available",
            Self::InvalidScale => "invalid_scale",
            Self::InvalidZoom => "invalid_zoom",
            Self::UnknownVoiceCommand => "unknown_voice_command",
            Self::VoiceActionUnavailable => "voice_action_unavailable",
            Self::AlternativeControlDisabled => "alternative_control_disabled",
            Self::SyntheticProtectedInput => "synthetic_protected_input",
            Self::ProtectedConfirmationNotArmed => "protected_confirmation_not_armed",
        }
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::error::Error for AccessError {}
