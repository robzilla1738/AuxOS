//! Validation errors for theme configuration.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeError {
    ScaleOutOfRange(u16),
}

impl fmt::Display for ThemeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScaleOutOfRange(percent) => write!(formatter, "scale_out_of_range:{percent}"),
        }
    }
}

impl core::error::Error for ThemeError {}
