//! Desktop design tokens resolved from the `auxos-theme` "Ink & Lumen" design system.
//!
//! The desktop showcase consumes the shared theme palettes, typography, spacing, radius,
//! elevation, motion, focus and protected-prompt styles instead of carrying its own palette.
//! Every palette is checked against the same WCAG contrast math used by `auxos-accessibility`
//! (`ContrastMode::{Normal, Increased, High}` require 4.5:1, 7:1 and 15:1 foreground ratios).

use auxos_accessibility::contrast::{
    Color as AccessibilityColor, ContrastMode, contrast_ratio_x100 as accessibility_contrast_x100,
};
use auxos_theme::{
    Appearance, Color, ComponentRole, ComponentStyle, Direction, Elevation, FocusRing, FontFamily,
    HIGH_CONTRAST, MotionRole, Paint, Palette, PaletteToken, Radius, ResolvedMotion, Scale, Shadow,
    Spacing, StyleState, TextRole, Theme as InkTheme, TypeToken, contrast_ratio_x100,
};

/// sRGB color token (`r`, `g`, `b` in 0..=255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Build a preview color token from an Ink & Lumen semantic color.
    pub const fn from_theme(color: Color) -> Self {
        Self {
            r: color.r,
            g: color.g,
            b: color.b,
        }
    }

    /// Uppercase `#RRGGBB` value suitable for deterministic SVG attributes.
    pub fn hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn to_accessibility(self) -> AccessibilityColor {
        AccessibilityColor::new(self.r, self.g, self.b)
    }

    pub fn to_theme(self) -> Color {
        Color::rgb(self.r, self.g, self.b)
    }
}

/// One semantic foreground/background token pair checked for contrast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContrastPair {
    pub label: &'static str,
    pub foreground: Rgb,
    pub background: Rgb,
}

/// Surface, border, text and accent colors resolved from one Ink & Lumen palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColorTokens {
    pub bg_deep: Rgb,
    pub bg_base: Rgb,
    pub surface_1: Rgb,
    pub surface_2: Rgb,
    pub surface_3: Rgb,
    pub sidebar_bg: Rgb,
    pub editor_bg: Rgb,
    pub terminal_bg: Rgb,
    pub input_bg: Rgb,
    pub border: Rgb,
    pub border_soft: Rgb,
    pub border_strong: Rgb,
    pub border_focus: Rgb,
    pub text_primary: Rgb,
    pub text_secondary: Rgb,
    pub text_muted: Rgb,
    pub indigo: Rgb,
    pub indigo_bright: Rgb,
    pub indigo_deep: Rgb,
    pub on_accent: Rgb,
    pub teal: Rgb,
    pub amber: Rgb,
    pub amber_bright: Rgb,
    pub amber_ink: Rgb,
    pub rose: Rgb,
    pub green: Rgb,
    pub selection: Rgb,
    pub accent_soft: Rgb,
    pub teal_soft: Rgb,
    pub amber_soft: Rgb,
    pub terminal_foreground: Rgb,
    pub editor_foreground: Rgb,
    pub syntax_keyword: Rgb,
    pub syntax_string: Rgb,
    pub syntax_number: Rgb,
    pub protected_background: Rgb,
    pub protected_foreground: Rgb,
    pub protected_border: Rgb,
}

impl ColorTokens {
    fn from_palette(palette: Palette, appearance: Appearance) -> Self {
        let token = |role: PaletteToken| Rgb::from_theme(role.color(&palette));
        let high = appearance.is_high_contrast();
        Self {
            bg_deep: token(PaletteToken::Canvas),
            bg_base: token(PaletteToken::SurfaceSunken),
            surface_1: token(PaletteToken::Surface),
            surface_2: token(PaletteToken::SurfaceRaised),
            surface_3: if high {
                token(PaletteToken::SurfaceRaised)
            } else {
                token(PaletteToken::SurfaceHover)
            },
            sidebar_bg: token(PaletteToken::SurfaceSunken),
            editor_bg: token(PaletteToken::EditorBackground),
            terminal_bg: token(PaletteToken::TerminalBackground),
            input_bg: token(PaletteToken::SurfaceSunken),
            border: token(PaletteToken::Border),
            border_soft: token(PaletteToken::BorderSubtle),
            border_strong: token(PaletteToken::BorderStrong),
            border_focus: token(PaletteToken::FocusRing),
            text_primary: token(PaletteToken::TextPrimary),
            text_secondary: token(PaletteToken::TextSecondary),
            text_muted: token(PaletteToken::TextMuted),
            indigo: token(PaletteToken::Accent),
            indigo_bright: token(PaletteToken::AccentHover),
            indigo_deep: token(PaletteToken::AccentPressed),
            on_accent: token(PaletteToken::OnAccent),
            teal: token(PaletteToken::Teal),
            amber: if high {
                token(PaletteToken::ProtectedBorder)
            } else {
                token(PaletteToken::Highlight)
            },
            amber_bright: if high {
                token(PaletteToken::ProtectedBorder)
            } else {
                token(PaletteToken::Warning)
            },
            amber_ink: token(PaletteToken::OnHighlight),
            rose: token(PaletteToken::Danger),
            green: token(PaletteToken::Success),
            selection: token(PaletteToken::Selection),
            accent_soft: token(PaletteToken::AccentSubtle),
            teal_soft: token(PaletteToken::TealSubtle),
            amber_soft: token(PaletteToken::HighlightSubtle),
            terminal_foreground: token(PaletteToken::TerminalForeground),
            editor_foreground: token(PaletteToken::EditorForeground),
            syntax_keyword: token(PaletteToken::SyntaxKeyword),
            syntax_string: token(PaletteToken::SyntaxString),
            syntax_number: token(PaletteToken::SyntaxNumber),
            protected_background: token(PaletteToken::ProtectedBackground),
            protected_foreground: token(PaletteToken::ProtectedForeground),
            protected_border: token(PaletteToken::ProtectedBorder),
        }
    }
}

/// Font stacks and type scale derived from Ink & Lumen `TextRole` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontTokens {
    pub sans: &'static str,
    pub mono: &'static str,
    pub display: i32,
    pub heading: i32,
    pub title: i32,
    pub body: i32,
    pub small: i32,
    pub caption: i32,
    pub micro: i32,
    pub mono_size: i32,
    pub mono_small: i32,
    pub weight_regular: u16,
    pub weight_medium: u16,
    pub weight_semibold: u16,
    pub weight_bold: u16,
}

/// Spacing scale derived from Ink & Lumen `Spacing` tokens (4-point rhythm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceTokens {
    pub xs: i32,
    pub sm: i32,
    pub md: i32,
    pub lg: i32,
    pub xl: i32,
    pub xxl: i32,
    pub section: i32,
}

/// Corner radii derived from Ink & Lumen `Radius` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadiusTokens {
    pub xs: i32,
    pub sm: i32,
    pub md: i32,
    pub lg: i32,
    pub xl: i32,
    pub pill: i32,
}

/// Complete desktop design-token theme resolved from an Ink & Lumen appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub mode: ContrastMode,
    pub appearance: Appearance,
    pub color: ColorTokens,
    pub font: FontTokens,
    pub space: SpaceTokens,
    pub radius: RadiusTokens,
    ink: InkTheme,
    palette: Palette,
}

impl Theme {
    /// Resolve the default Ink & Lumen theme for an accessibility contrast mode.
    pub fn for_contrast(mode: ContrastMode) -> Self {
        let appearance = match mode {
            ContrastMode::High => Appearance::HighContrast,
            ContrastMode::Normal | ContrastMode::Increased => Appearance::Dark,
        };
        Self::for_scene(mode, appearance, false, false)
    }

    /// Resolve a named Ink & Lumen appearance (dark, light, or high contrast).
    pub fn for_appearance(appearance: Appearance) -> Self {
        let mode = match appearance {
            Appearance::HighContrast => ContrastMode::High,
            Appearance::Dark | Appearance::Light => ContrastMode::Normal,
        };
        Self::for_scene(mode, appearance, false, false)
    }

    /// Resolve a theme for the showcase scene: contrast mode, appearance, direction and motion.
    ///
    /// High contrast always resolves to the high-contrast palette. Increased contrast in dark or
    /// light appearance applies a deterministic palette boost derived from the same tokens so text
    /// pairs clear the 7:1 threshold.
    pub fn for_scene(
        mode: ContrastMode,
        appearance: Appearance,
        rtl: bool,
        reduced_motion: bool,
    ) -> Self {
        let resolved = if mode == ContrastMode::High || appearance == Appearance::HighContrast {
            Appearance::HighContrast
        } else {
            appearance
        };
        let mode = if resolved == Appearance::HighContrast {
            ContrastMode::High
        } else {
            mode
        };
        let base = resolved.palette();
        let palette = if mode == ContrastMode::Increased && !resolved.is_high_contrast() {
            boosted_palette(base, resolved)
        } else {
            base
        };
        let ink = InkTheme::new(
            resolved,
            if rtl { Direction::Rtl } else { Direction::Ltr },
            Scale::default(),
            reduced_motion,
        );
        Self {
            mode,
            appearance: resolved,
            color: ColorTokens::from_palette(palette, resolved),
            font: font_tokens(&ink),
            space: space_tokens(&ink),
            radius: radius_tokens(&ink),
            ink,
            palette,
        }
    }

    /// Active semantic palette (including the increased-contrast boost when active).
    pub const fn palette(&self) -> Palette {
        self.palette
    }

    /// Resolve an Ink & Lumen component style, keeping protected prompts on active tokens.
    pub fn resolve(&self, role: ComponentRole, state: StyleState) -> ComponentStyle {
        let style = self.ink.resolve(role, state);
        if role != ComponentRole::ProtectedPrompt {
            return style;
        }
        ComponentStyle {
            background: Paint::Solid(self.palette.protected_background),
            foreground: self.palette.protected_foreground,
            border_color: self.palette.protected_border,
            focus_ring: self.focus_ring(),
            ..style
        }
    }

    pub fn protected_style(&self) -> ComponentStyle {
        self.resolve(ComponentRole::ProtectedPrompt, StyleState::Rest)
    }

    pub fn typography(&self, role: TextRole) -> TypeToken {
        self.ink.typography(role)
    }

    /// Letter-spacing in tenths of a pixel for a typography role (for SVG `letter-spacing`).
    pub fn tracking_tenths(&self, role: TextRole) -> i32 {
        let token = self.typography(role);
        let product = i32::from(token.size_px) * i32::from(token.tracking_milli_em);
        let rounded_tenths = (product.abs() + 50) / 100;
        if product < 0 {
            -rounded_tenths
        } else {
            rounded_tenths
        }
    }

    pub fn motion(&self, role: MotionRole) -> ResolvedMotion {
        self.ink.motion(role)
    }

    pub fn elevation_shadow(&self, elevation: Elevation) -> Shadow {
        self.ink.elevation_shadow(elevation)
    }

    pub fn focus_ring(&self) -> FocusRing {
        let ring = self.ink.focus_ring();
        FocusRing {
            color: self.palette.focus_ring,
            ..ring
        }
    }

    /// Blend a semantic accent toward the terminal foreground until it clears the active contrast
    /// threshold against the terminal surface (light appearance keeps its dark terminal readable).
    pub fn readable_on_terminal(&self, color: Rgb) -> Rgb {
        let background = self.palette.terminal_background;
        let source = color.to_theme();
        let minimum = self.mode.minimum_ratio_x100();
        if contrast_ratio_x100(source, background) >= minimum {
            return color;
        }
        let target = self.palette.terminal_foreground;
        for step in 1..=20 {
            let mixed = source.mix(target, percent_q16(step * 5));
            if contrast_ratio_x100(mixed, background) >= minimum {
                return Rgb::from_theme(mixed);
            }
        }
        Rgb::from_theme(target)
    }

    /// Overlay scrim color (with alpha from the active Ink & Lumen palette).
    pub const fn scrim(&self) -> Color {
        self.palette.scrim
    }

    /// Foreground/background pairs that must satisfy the active contrast threshold.
    pub fn contrast_pairs(&self) -> [ContrastPair; 13] {
        let c = self.color;
        [
            pair("text_primary on bg_deep", c.text_primary, c.bg_deep),
            pair("text_primary on surface_1", c.text_primary, c.surface_1),
            pair("text_primary on surface_2", c.text_primary, c.surface_2),
            pair("text_primary on surface_3", c.text_primary, c.surface_3),
            pair("text_secondary on surface_1", c.text_secondary, c.surface_1),
            pair("text_secondary on surface_2", c.text_secondary, c.surface_2),
            pair("text_secondary on surface_3", c.text_secondary, c.surface_3),
            pair("text_muted on surface_1", c.text_muted, c.surface_1),
            pair("text_muted on surface_3", c.text_muted, c.surface_3),
            pair("indigo_bright on surface_1", c.indigo_bright, c.surface_1),
            pair("teal on surface_1", c.teal, c.surface_1),
            pair("on_accent on indigo_deep", c.on_accent, c.indigo_deep),
            pair("amber_ink on amber", c.amber_ink, c.amber),
        ]
    }

    /// True when every text/accent pair clears the mode's minimum ratio (4.5/7/15:1).
    pub fn meets_contrast(&self) -> bool {
        let minimum = self.mode.minimum_ratio_x100();
        self.contrast_pairs().iter().all(|pair| {
            accessibility_contrast_x100(
                pair.foreground.to_accessibility(),
                pair.background.to_accessibility(),
            ) >= minimum
        })
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::for_contrast(ContrastMode::Normal)
    }
}

fn pair(label: &'static str, foreground: Rgb, background: Rgb) -> ContrastPair {
    ContrastPair {
        label,
        foreground,
        background,
    }
}

fn percent_q16(percent: u32) -> u32 {
    percent.min(100) * 65_536 / 100
}

fn font_tokens(ink: &InkTheme) -> FontTokens {
    let display = ink.typography(TextRole::Heading);
    let heading = ink.typography(TextRole::Subheading);
    let title = ink.typography(TextRole::BodyStrong);
    let body = ink.typography(TextRole::Body);
    let small = ink.typography(TextRole::Label);
    let caption = ink.typography(TextRole::Caption);
    let overline = ink.typography(TextRole::Overline);
    let mono = ink.typography(TextRole::Code);
    FontTokens {
        sans: FontFamily::Sans.stack(),
        mono: FontFamily::Mono.stack(),
        display: i32::from(display.size_px),
        heading: i32::from(heading.size_px),
        title: i32::from(title.size_px),
        body: i32::from(body.size_px),
        small: i32::from(small.size_px),
        caption: i32::from(caption.size_px),
        micro: i32::from(overline.size_px),
        mono_size: i32::from(mono.size_px),
        mono_small: i32::from(caption.size_px),
        weight_regular: body.weight,
        weight_medium: caption.weight,
        weight_semibold: small.weight,
        weight_bold: overline.weight,
    }
}

fn space_tokens(ink: &InkTheme) -> SpaceTokens {
    SpaceTokens {
        xs: ink.space(Spacing::Xs),
        sm: ink.space(Spacing::Sm),
        md: ink.space(Spacing::Md),
        lg: ink.space(Spacing::Lg),
        xl: ink.space(Spacing::Xl),
        xxl: ink.space(Spacing::X2l),
        section: ink.space(Spacing::X3l),
    }
}

fn radius_tokens(ink: &InkTheme) -> RadiusTokens {
    RadiusTokens {
        xs: i32::from(ink.radius(Radius::Xs)),
        sm: i32::from(ink.radius(Radius::Sm)),
        md: i32::from(ink.radius(Radius::Md)),
        lg: i32::from(ink.radius(Radius::Lg)),
        xl: i32::from(ink.radius(Radius::Xl)),
        pill: i32::from(ink.radius(Radius::Full)),
    }
}

/// Deterministic increased-contrast palette derived only from Ink & Lumen tokens: surfaces move
/// toward the canvas extreme and foreground/semantic roles move toward the text extreme.
fn boosted_palette(base: Palette, appearance: Appearance) -> Palette {
    if appearance.is_high_contrast() {
        return base;
    }
    let dark = appearance == Appearance::Dark;
    let text_extreme = if dark {
        HIGH_CONTRAST.text_primary
    } else {
        HIGH_CONTRAST.canvas
    };
    let surface_extreme = if dark {
        HIGH_CONTRAST.canvas
    } else {
        HIGH_CONTRAST.text_primary
    };
    let white = HIGH_CONTRAST.text_primary;
    let black = HIGH_CONTRAST.canvas;
    let toward_text = |color: Color, percent: u32| color.mix(text_extreme, percent_q16(percent));
    let toward_surface =
        |color: Color, percent: u32| color.mix(surface_extreme, percent_q16(percent));
    Palette {
        canvas: toward_surface(base.canvas, 20),
        surface: toward_surface(base.surface, 15),
        surface_raised: toward_surface(base.surface_raised, 12),
        surface_overlay: toward_surface(base.surface_overlay, 12),
        surface_sunken: toward_surface(base.surface_sunken, 22),
        surface_hover: toward_surface(base.surface_hover, 35),
        surface_active: toward_surface(base.surface_active, 35),
        surface_selected: toward_surface(base.surface_selected, 30),
        selection: toward_surface(base.selection, 25),
        border_subtle: toward_text(base.border_subtle, 30),
        border: toward_text(base.border, 40),
        border_strong: toward_text(base.border_strong, 35),
        text_primary: toward_text(base.text_primary, 55),
        text_secondary: toward_text(base.text_secondary, 35),
        text_muted: toward_text(base.text_muted, 42),
        text_disabled: toward_text(base.text_disabled, 25),
        accent: toward_text(base.accent, 12),
        accent_hover: toward_text(base.accent_hover, 15),
        accent_pressed: toward_text(base.accent_pressed, 15),
        accent_subtle: toward_surface(base.accent_subtle, 20),
        on_accent: base.on_accent,
        teal: toward_text(base.teal, 25),
        teal_subtle: toward_surface(base.teal_subtle, 20),
        on_teal: base.on_teal,
        highlight: base.highlight.mix(white, percent_q16(10)),
        highlight_subtle: toward_surface(base.highlight_subtle, 20),
        on_highlight: base.on_highlight.mix(black, percent_q16(20)),
        success: toward_text(base.success, 22),
        success_subtle: toward_surface(base.success_subtle, 20),
        warning: toward_text(base.warning, 22),
        warning_subtle: toward_surface(base.warning_subtle, 20),
        danger: toward_text(base.danger, 22),
        danger_subtle: toward_surface(base.danger_subtle, 20),
        info: toward_text(base.info, 22),
        info_subtle: toward_surface(base.info_subtle, 20),
        editor_background: toward_surface(base.editor_background, 15),
        editor_foreground: toward_text(base.editor_foreground, 40),
        terminal_background: base.terminal_background.mix(black, percent_q16(10)),
        terminal_foreground: base.terminal_foreground.mix(white, percent_q16(35)),
        syntax_keyword: toward_text(base.syntax_keyword, 15),
        syntax_string: toward_text(base.syntax_string, 15),
        syntax_number: toward_text(base.syntax_number, 15),
        syntax_comment: toward_text(base.syntax_comment, 15),
        syntax_function: toward_text(base.syntax_function, 15),
        focus_ring: toward_text(base.focus_ring, 15),
        protected_background: toward_surface(base.protected_background, 20),
        protected_foreground: toward_text(base.protected_foreground, 40),
        protected_border: toward_text(base.protected_border, 20),
        scrim: base.scrim,
    }
}
