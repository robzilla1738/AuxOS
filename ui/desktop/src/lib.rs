//! AuxOS Desktop Showcase (`auxos-desktop-showcase`).
//!
//! A polished, deterministic headless desktop built over the real AuxOS semantic crates:
//! `auxos-shell`, `auxos-generated-ui`, `auxos-accessibility`, `auxos-compositor`,
//! `auxos-graphics` and the `auxos-theme` Ink & Lumen design system. The crate resolves every
//! color, type, spacing, radius, elevation, motion, focus and protected-prompt style from the
//! shared theme, owns the 1440x900 scene geometry, a keyboard-driven desktop controller, and a
//! deterministic SVG renderer that produces the checked preview fixtures at
//! `ui/desktop/fixtures/auxos_desktop*.svg`.
//!
//! No external crates, no `unsafe`, no production panic paths.

#![forbid(unsafe_code)]

pub use auxos_theme::Appearance;

pub mod layout;
pub mod model;
pub mod render;
pub mod state;
pub mod theme;

pub use layout::{
    DESIGN_HEIGHT, DESIGN_WIDTH, DesignRect, LOGICAL_HEIGHT, LOGICAL_WIDTH, PROTECTED_BAND,
    WindowId,
};
pub use model::{
    APP_NAME, ASSISTANT_VIEW_SOURCE, Accent, AssistantNodeScene, AssistantScene, CONTROL_TOGGLES,
    ControlCenterScene, DesktopScene, EditorScene, FileScene, MonitorScene, NotificationScene,
    PALETTE_COMMANDS, PaletteCommand, PaletteIcon, PaletteItemScene, PaletteScene, ProcessScene,
    ProtectedPromptScene, TerminalScene, ToggleIcon, ToggleScene, WindowScene,
};
pub use render::render_svg;
pub use state::{DesktopError, DesktopEvent, DesktopKey, DesktopState};
pub use theme::{ColorTokens, ContrastPair, FontTokens, RadiusTokens, Rgb, SpaceTokens, Theme};

/// Relative path of the committed dark preview fixture inside the crate.
pub const PREVIEW_FIXTURE: &str = "fixtures/auxos_desktop.svg";
/// Relative path of the committed light preview fixture inside the crate.
pub const PREVIEW_LIGHT_FIXTURE: &str = "fixtures/auxos_desktop_light.svg";
/// Relative path of the committed high-contrast preview fixture inside the crate.
pub const PREVIEW_HIGH_CONTRAST_FIXTURE: &str = "fixtures/auxos_desktop_high_contrast.svg";

/// Relative fixture path for one Ink & Lumen appearance.
pub const fn preview_fixture(appearance: Appearance) -> &'static str {
    match appearance {
        Appearance::Dark => PREVIEW_FIXTURE,
        Appearance::Light => PREVIEW_LIGHT_FIXTURE,
        Appearance::HighContrast => PREVIEW_HIGH_CONTRAST_FIXTURE,
    }
}

/// Render the canonical showcase scene (`DesktopState::showcase`) to deterministic SVG.
pub fn showcase_svg() -> Result<String, DesktopError> {
    let state = DesktopState::showcase()?;
    Ok(render_svg(&state.scene()))
}

/// Render the canonical showcase scene in a specific Ink & Lumen appearance.
pub fn showcase_svg_for(appearance: Appearance) -> Result<String, DesktopError> {
    let state = DesktopState::showcase_with_appearance(appearance)?;
    Ok(render_svg(&state.scene()))
}
