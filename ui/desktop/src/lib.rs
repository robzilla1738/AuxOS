//! AuxOS Desktop Showcase (`auxos-desktop-showcase`).
//!
//! A polished, deterministic headless desktop built over the real AuxOS semantic crates:
//! `auxos-shell`, `auxos-generated-ui`, `auxos-accessibility`, `auxos-compositor` and
//! `auxos-graphics`. The crate owns the visual design tokens, the 1440x900 scene geometry, a
//! keyboard-driven desktop controller, and a deterministic SVG renderer that produces the checked
//! preview fixture at `ui/desktop/fixtures/auxos_desktop.svg`.
//!
//! No external crates, no `unsafe`, no production panic paths.

#![forbid(unsafe_code)]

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

/// Relative path of the committed preview fixture inside the crate.
pub const PREVIEW_FIXTURE: &str = "fixtures/auxos_desktop.svg";

/// Render the canonical showcase scene (`DesktopState::showcase`) to deterministic SVG.
pub fn showcase_svg() -> Result<String, DesktopError> {
    let state = DesktopState::showcase()?;
    Ok(render_svg(&state.scene()))
}
