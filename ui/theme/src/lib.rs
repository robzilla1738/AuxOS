//! AuxOS visual design system: "Ink & Lumen".
//!
//! Zero-dependency, `no_std`-friendly semantic tokens for a calm modern desktop:
//! deep ink/slate surfaces, luminous indigo and teal accents, warm amber highlights,
//! a strict typographic hierarchy, spacing/radius/elevation scales, focus rings,
//! motion with reduced-motion collapse, and deterministic dark/light/high-contrast
//! palettes with integer WCAG contrast math.
//!
//! Consumers resolve every visual decision through [`Theme`]: compositor and shell
//! use [`Theme::resolve`] for component styles and [`Theme::layout`] for RTL/scale
//! mapping; accessibility uses [`palette`] roles and [`color`] contrast helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod color;
pub mod error;
pub mod layout;
pub mod motion;
pub mod palette;
pub mod style;
pub mod theme;
pub mod tokens;
pub mod typography;

pub use color::{
    Color, WCAG_AA_LARGE_X100, WCAG_AA_NORMAL_X100, WCAG_AAA_NORMAL_X100, contrast_ratio_x100,
    meets_contrast, relative_luminance_q30,
};
pub use error::ThemeError;
pub use layout::{
    Direction, LayoutContext, LogicalInsets, LogicalRect, MAX_SCALE_PERCENT, MIN_SCALE_PERCENT,
    PhysicalInsets, PhysicalRect, Scale,
};
pub use motion::{Duration, Easing, MotionRole, MotionToken, ResolvedMotion, Spring, SpringPreset};
pub use palette::{Appearance, DARK, HIGH_CONTRAST, LIGHT, Palette, PaletteToken};
pub use style::{ComponentRole, ComponentStyle, FocusRing, Paint, StyleState};
pub use theme::Theme;
pub use tokens::{BorderWidth, Elevation, Metric, Radius, Shadow, Spacing};
pub use typography::{FontFamily, TextRole, TypeToken};
