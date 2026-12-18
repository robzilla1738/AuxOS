//! Semantic component styles resolved exclusively from palette and scale tokens.

use crate::color::Color;
use crate::layout::LogicalInsets;
use crate::motion::{MotionRole, ResolvedMotion};
use crate::palette::{Palette, PaletteToken};
use crate::theme::Theme;
use crate::tokens::{BorderWidth, Elevation, Metric, Radius, Shadow, Spacing};
use crate::typography::{TextRole, TypeToken};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComponentRole {
    Desktop,
    Window,
    WindowTitlebar,
    Sidebar,
    SidebarItem,
    CommandPalette,
    CommandPaletteInput,
    CommandPaletteItem,
    Editor,
    Terminal,
    ButtonPrimary,
    ButtonSecondary,
    ButtonGhost,
    Input,
    BadgeNeutral,
    BadgeAccent,
    BadgeSuccess,
    BadgeWarning,
    BadgeDanger,
    ProtectedPrompt,
}

impl ComponentRole {
    pub const ALL: [ComponentRole; 20] = [
        Self::Desktop,
        Self::Window,
        Self::WindowTitlebar,
        Self::Sidebar,
        Self::SidebarItem,
        Self::CommandPalette,
        Self::CommandPaletteInput,
        Self::CommandPaletteItem,
        Self::Editor,
        Self::Terminal,
        Self::ButtonPrimary,
        Self::ButtonSecondary,
        Self::ButtonGhost,
        Self::Input,
        Self::BadgeNeutral,
        Self::BadgeAccent,
        Self::BadgeSuccess,
        Self::BadgeWarning,
        Self::BadgeDanger,
        Self::ProtectedPrompt,
    ];

    pub const fn is_interactive(self) -> bool {
        matches!(
            self,
            Self::SidebarItem
                | Self::CommandPaletteInput
                | Self::CommandPaletteItem
                | Self::ButtonPrimary
                | Self::ButtonSecondary
                | Self::ButtonGhost
                | Self::Input
        )
    }

    pub const fn motion(self) -> MotionRole {
        match self {
            Self::Desktop => MotionRole::Instant,
            Self::Window => MotionRole::WindowOpen,
            Self::WindowTitlebar => MotionRole::Instant,
            Self::Sidebar | Self::SidebarItem => MotionRole::SidebarSlide,
            Self::CommandPalette => MotionRole::OverlayOpen,
            Self::CommandPaletteInput | Self::Input => MotionRole::Focus,
            Self::CommandPaletteItem => MotionRole::Hover,
            Self::Editor => MotionRole::Focus,
            Self::Terminal => MotionRole::WindowOpen,
            Self::ButtonPrimary | Self::ButtonSecondary | Self::ButtonGhost => MotionRole::Hover,
            Self::BadgeNeutral
            | Self::BadgeAccent
            | Self::BadgeSuccess
            | Self::BadgeWarning
            | Self::BadgeDanger => MotionRole::Instant,
            Self::ProtectedPrompt => MotionRole::OverlayOpen,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StyleState {
    Rest,
    Hover,
    Pressed,
    Focused,
    Selected,
    Disabled,
}

impl StyleState {
    pub const ALL: [StyleState; 6] = [
        Self::Rest,
        Self::Hover,
        Self::Pressed,
        Self::Focused,
        Self::Selected,
        Self::Disabled,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paint {
    Transparent,
    Solid(Color),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusRing {
    pub width_px: u16,
    pub offset_px: u16,
    pub color: Color,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentStyle {
    pub role: ComponentRole,
    pub state: StyleState,
    pub background: Paint,
    pub foreground: Color,
    pub border_color: Color,
    pub border_width: u16,
    pub radius: u16,
    pub padding: LogicalInsets,
    pub text_role: TextRole,
    pub text: TypeToken,
    pub elevation: Elevation,
    pub shadow: Shadow,
    pub motion: ResolvedMotion,
    pub focus_ring: FocusRing,
    pub focus_visible: bool,
    pub min_height: i32,
}

#[derive(Debug, Clone, Copy)]
struct Recipe {
    background: Option<PaletteToken>,
    foreground: PaletteToken,
    border: PaletteToken,
    border_width: BorderWidth,
    radius: Radius,
    padding_vertical: Spacing,
    padding_horizontal: Spacing,
    text_role: TextRole,
    elevation: Elevation,
    min_height: Option<Metric>,
}

#[derive(Debug, Clone, Copy)]
struct StateColors {
    background: Option<PaletteToken>,
    foreground: PaletteToken,
    border: PaletteToken,
}

fn recipe(role: ComponentRole) -> Recipe {
    match role {
        ComponentRole::Desktop => Recipe {
            background: Some(PaletteToken::Canvas),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::Border,
            border_width: BorderWidth::None,
            radius: Radius::None,
            padding_vertical: Spacing::None,
            padding_horizontal: Spacing::None,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: None,
        },
        ComponentRole::Window => Recipe {
            background: Some(PaletteToken::Surface),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::Border,
            border_width: BorderWidth::Hairline,
            radius: Radius::Xl,
            padding_vertical: Spacing::None,
            padding_horizontal: Spacing::None,
            text_role: TextRole::Body,
            elevation: Elevation::High,
            min_height: None,
        },
        ComponentRole::WindowTitlebar => Recipe {
            background: Some(PaletteToken::SurfaceRaised),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::None,
            radius: Radius::None,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Label,
            elevation: Elevation::Flat,
            min_height: Some(Metric::TitlebarHeight),
        },
        ComponentRole::Sidebar => Recipe {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::Hairline,
            radius: Radius::None,
            padding_vertical: Spacing::Md,
            padding_horizontal: Spacing::Md,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: None,
        },
        ComponentRole::SidebarItem => Recipe {
            background: None,
            foreground: PaletteToken::TextSecondary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::None,
            radius: Radius::Sm,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Md,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: Some(Metric::SidebarItemHeight),
        },
        ComponentRole::CommandPalette => Recipe {
            background: Some(PaletteToken::SurfaceOverlay),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
            border_width: BorderWidth::Hairline,
            radius: Radius::Xl,
            padding_vertical: Spacing::Lg,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Body,
            elevation: Elevation::Overlay,
            min_height: None,
        },
        ComponentRole::CommandPaletteInput => Recipe {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
            border_width: BorderWidth::Hairline,
            radius: Radius::Md,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Md,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: Some(Metric::ControlHeightLarge),
        },
        ComponentRole::CommandPaletteItem => Recipe {
            background: None,
            foreground: PaletteToken::TextSecondary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::None,
            radius: Radius::Sm,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Md,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: Some(Metric::CommandPaletteRowHeight),
        },
        ComponentRole::Editor => Recipe {
            background: Some(PaletteToken::EditorBackground),
            foreground: PaletteToken::EditorForeground,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::Hairline,
            radius: Radius::Md,
            padding_vertical: Spacing::Lg,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Code,
            elevation: Elevation::Flat,
            min_height: None,
        },
        ComponentRole::Terminal => Recipe {
            background: Some(PaletteToken::TerminalBackground),
            foreground: PaletteToken::TerminalForeground,
            border: PaletteToken::Border,
            border_width: BorderWidth::Hairline,
            radius: Radius::Md,
            padding_vertical: Spacing::Lg,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Code,
            elevation: Elevation::Medium,
            min_height: None,
        },
        ComponentRole::ButtonPrimary => Recipe {
            background: Some(PaletteToken::Accent),
            foreground: PaletteToken::OnAccent,
            border: PaletteToken::Accent,
            border_width: BorderWidth::None,
            radius: Radius::Md,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Label,
            elevation: Elevation::Flat,
            min_height: Some(Metric::ControlHeightMedium),
        },
        ComponentRole::ButtonSecondary => Recipe {
            background: Some(PaletteToken::SurfaceRaised),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
            border_width: BorderWidth::Hairline,
            radius: Radius::Md,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Label,
            elevation: Elevation::Flat,
            min_height: Some(Metric::ControlHeightMedium),
        },
        ComponentRole::ButtonGhost => Recipe {
            background: None,
            foreground: PaletteToken::TextSecondary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::None,
            radius: Radius::Md,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Label,
            elevation: Elevation::Flat,
            min_height: Some(Metric::ControlHeightMedium),
        },
        ComponentRole::Input => Recipe {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
            border_width: BorderWidth::Hairline,
            radius: Radius::Md,
            padding_vertical: Spacing::Sm,
            padding_horizontal: Spacing::Md,
            text_role: TextRole::Body,
            elevation: Elevation::Flat,
            min_height: Some(Metric::ControlHeightMedium),
        },
        ComponentRole::BadgeNeutral => Recipe {
            background: Some(PaletteToken::SurfaceHover),
            foreground: PaletteToken::TextSecondary,
            border: PaletteToken::BorderSubtle,
            border_width: BorderWidth::None,
            radius: Radius::Full,
            padding_vertical: Spacing::Xxs,
            padding_horizontal: Spacing::Sm,
            text_role: TextRole::Caption,
            elevation: Elevation::Flat,
            min_height: Some(Metric::BadgeHeight),
        },
        ComponentRole::BadgeAccent => Recipe {
            background: Some(PaletteToken::AccentSubtle),
            foreground: PaletteToken::Accent,
            border: PaletteToken::Accent,
            border_width: BorderWidth::None,
            radius: Radius::Full,
            padding_vertical: Spacing::Xxs,
            padding_horizontal: Spacing::Sm,
            text_role: TextRole::Caption,
            elevation: Elevation::Flat,
            min_height: Some(Metric::BadgeHeight),
        },
        ComponentRole::BadgeSuccess => Recipe {
            background: Some(PaletteToken::SuccessSubtle),
            foreground: PaletteToken::Success,
            border: PaletteToken::Success,
            border_width: BorderWidth::None,
            radius: Radius::Full,
            padding_vertical: Spacing::Xxs,
            padding_horizontal: Spacing::Sm,
            text_role: TextRole::Caption,
            elevation: Elevation::Flat,
            min_height: Some(Metric::BadgeHeight),
        },
        ComponentRole::BadgeWarning => Recipe {
            background: Some(PaletteToken::WarningSubtle),
            foreground: PaletteToken::Warning,
            border: PaletteToken::Warning,
            border_width: BorderWidth::None,
            radius: Radius::Full,
            padding_vertical: Spacing::Xxs,
            padding_horizontal: Spacing::Sm,
            text_role: TextRole::Caption,
            elevation: Elevation::Flat,
            min_height: Some(Metric::BadgeHeight),
        },
        ComponentRole::BadgeDanger => Recipe {
            background: Some(PaletteToken::DangerSubtle),
            foreground: PaletteToken::Danger,
            border: PaletteToken::Danger,
            border_width: BorderWidth::None,
            radius: Radius::Full,
            padding_vertical: Spacing::Xxs,
            padding_horizontal: Spacing::Sm,
            text_role: TextRole::Caption,
            elevation: Elevation::Flat,
            min_height: Some(Metric::BadgeHeight),
        },
        ComponentRole::ProtectedPrompt => Recipe {
            background: Some(PaletteToken::ProtectedBackground),
            foreground: PaletteToken::ProtectedForeground,
            border: PaletteToken::ProtectedBorder,
            border_width: BorderWidth::Strong,
            radius: Radius::Lg,
            padding_vertical: Spacing::Lg,
            padding_horizontal: Spacing::Lg,
            text_role: TextRole::Subheading,
            elevation: Elevation::Overlay,
            min_height: None,
        },
    }
}

fn state_colors(role: ComponentRole, state: StyleState, recipe: Recipe) -> StateColors {
    let base = StateColors {
        background: recipe.background,
        foreground: recipe.foreground,
        border: recipe.border,
    };
    if !role.is_interactive() {
        return base;
    }
    match (role, state) {
        (ComponentRole::ButtonPrimary, StyleState::Hover) => StateColors {
            background: Some(PaletteToken::AccentHover),
            foreground: PaletteToken::OnAccent,
            border: PaletteToken::AccentHover,
        },
        (ComponentRole::ButtonPrimary, StyleState::Pressed) => StateColors {
            background: Some(PaletteToken::AccentPressed),
            foreground: PaletteToken::OnAccent,
            border: PaletteToken::AccentPressed,
        },
        (ComponentRole::ButtonPrimary, StyleState::Disabled) => StateColors {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextDisabled,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::ButtonSecondary, StyleState::Hover) => StateColors {
            background: Some(PaletteToken::SurfaceHover),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
        },
        (
            ComponentRole::Input | ComponentRole::CommandPaletteInput,
            StyleState::Hover | StyleState::Focused,
        ) => StateColors {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::Accent,
        },
        (ComponentRole::ButtonSecondary, StyleState::Pressed) => StateColors {
            background: Some(PaletteToken::SurfaceActive),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderStrong,
        },
        (ComponentRole::ButtonSecondary, StyleState::Disabled) => StateColors {
            background: Some(PaletteToken::SurfaceSunken),
            foreground: PaletteToken::TextDisabled,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::ButtonGhost, StyleState::Hover) => StateColors {
            background: Some(PaletteToken::SurfaceHover),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::ButtonGhost, StyleState::Pressed) => StateColors {
            background: Some(PaletteToken::SurfaceActive),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::ButtonGhost, StyleState::Selected) => StateColors {
            background: Some(PaletteToken::SurfaceSelected),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::ButtonGhost, StyleState::Disabled) => StateColors {
            background: None,
            foreground: PaletteToken::TextDisabled,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::Input | ComponentRole::CommandPaletteInput, StyleState::Disabled) => {
            StateColors {
                background: Some(PaletteToken::SurfaceSunken),
                foreground: PaletteToken::TextDisabled,
                border: PaletteToken::BorderSubtle,
            }
        }
        (ComponentRole::SidebarItem, StyleState::Hover) => StateColors {
            background: Some(PaletteToken::SurfaceHover),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::SidebarItem, StyleState::Pressed) => StateColors {
            background: Some(PaletteToken::SurfaceActive),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::SidebarItem, StyleState::Selected) => StateColors {
            background: Some(PaletteToken::SurfaceSelected),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::SidebarItem, StyleState::Disabled) => StateColors {
            background: None,
            foreground: PaletteToken::TextDisabled,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::CommandPaletteItem, StyleState::Hover) => StateColors {
            background: Some(PaletteToken::SurfaceHover),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::CommandPaletteItem, StyleState::Pressed) => StateColors {
            background: Some(PaletteToken::SurfaceActive),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::CommandPaletteItem, StyleState::Selected) => StateColors {
            background: Some(PaletteToken::AccentSubtle),
            foreground: PaletteToken::TextPrimary,
            border: PaletteToken::BorderSubtle,
        },
        (ComponentRole::CommandPaletteItem, StyleState::Disabled) => StateColors {
            background: None,
            foreground: PaletteToken::TextDisabled,
            border: PaletteToken::BorderSubtle,
        },
        _ => base,
    }
}

fn paint_from(background: Option<PaletteToken>, palette: &Palette) -> Paint {
    match background {
        Some(token) => Paint::Solid(token.color(palette)),
        None => Paint::Transparent,
    }
}

impl Theme {
    pub fn resolve(&self, role: ComponentRole, state: StyleState) -> ComponentStyle {
        let palette = self.palette();
        let recipe = recipe(role);
        let resolved_state = if role.is_interactive() {
            state
        } else {
            StyleState::Rest
        };
        let colors = state_colors(role, resolved_state, recipe);
        let focus_ring = self.focus_ring();
        ComponentStyle {
            role,
            state: resolved_state,
            background: paint_from(colors.background, &palette),
            foreground: colors.foreground.color(&palette),
            border_color: colors.border.color(&palette),
            border_width: self.border_width(recipe.border_width),
            radius: self.radius(recipe.radius),
            padding: LogicalInsets::symmetric(
                self.space(recipe.padding_vertical),
                self.space(recipe.padding_horizontal),
            ),
            text_role: recipe.text_role,
            text: self.typography(recipe.text_role),
            elevation: recipe.elevation,
            shadow: self.elevation_shadow(recipe.elevation),
            motion: self.motion(role.motion()),
            focus_ring,
            focus_visible: role.is_interactive() && resolved_state == StyleState::Focused,
            min_height: recipe.min_height.map_or(0, |metric| self.metric(metric)),
        }
    }
}
