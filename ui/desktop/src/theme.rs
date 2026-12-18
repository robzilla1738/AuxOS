//! Design tokens for the AuxOS desktop showcase: deep slate/ink surfaces, luminous indigo and
//! teal accents, warm amber highlights, restrained radii and contrast-validated palettes.
//!
//! Every palette is checked against the same WCAG contrast math used by `auxos-accessibility`
//! (`ContrastMode::{Normal, Increased, High}` require 4.5:1, 7:1 and 15:1 foreground ratios).

use auxos_accessibility::contrast::{Color, ContrastMode, contrast_ratio_x100};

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

    /// Uppercase `#RRGGBB` value suitable for deterministic SVG attributes.
    pub fn hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn to_accessibility(self) -> Color {
        Color::new(self.r, self.g, self.b)
    }
}

/// One semantic foreground/background token pair checked for contrast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContrastPair {
    pub label: &'static str,
    pub foreground: Rgb,
    pub background: Rgb,
}

/// Surface, border, text and accent colors for one contrast mode.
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
    pub teal_bright: Rgb,
    pub amber: Rgb,
    pub amber_bright: Rgb,
    pub amber_ink: Rgb,
    pub rose: Rgb,
    pub green: Rgb,
    pub selection: Rgb,
    pub accent_soft: Rgb,
    pub teal_soft: Rgb,
    pub amber_soft: Rgb,
    pub white: Rgb,
    pub black: Rgb,
}

/// Font stacks and type scale (SVG user units at the 1440x900 preview size).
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
}

/// Spacing scale in preview units (4-point rhythm).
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

/// Corner radii in preview units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadiusTokens {
    pub sm: i32,
    pub md: i32,
    pub lg: i32,
    pub xl: i32,
    pub pill: i32,
}

/// Complete design-token theme for one contrast mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub mode: ContrastMode,
    pub color: ColorTokens,
    pub font: FontTokens,
    pub space: SpaceTokens,
    pub radius: RadiusTokens,
}

impl Theme {
    /// Resolve the AuxOS desktop theme for an accessibility contrast mode.
    pub const fn for_contrast(mode: ContrastMode) -> Self {
        let color = match mode {
            ContrastMode::Normal => normal_colors(),
            ContrastMode::Increased => increased_colors(),
            ContrastMode::High => high_colors(),
        };
        Self {
            mode,
            color,
            font: FONTS,
            space: SPACE,
            radius: RADIUS,
        }
    }

    /// Foreground/background pairs that must satisfy the active contrast threshold.
    pub fn contrast_pairs(&self) -> [ContrastPair; 13] {
        let c = self.color;
        [
            ContrastPair {
                label: "text_primary on bg_deep",
                foreground: c.text_primary,
                background: c.bg_deep,
            },
            ContrastPair {
                label: "text_primary on surface_1",
                foreground: c.text_primary,
                background: c.surface_1,
            },
            ContrastPair {
                label: "text_primary on surface_2",
                foreground: c.text_primary,
                background: c.surface_2,
            },
            ContrastPair {
                label: "text_primary on surface_3",
                foreground: c.text_primary,
                background: c.surface_3,
            },
            ContrastPair {
                label: "text_secondary on surface_1",
                foreground: c.text_secondary,
                background: c.surface_1,
            },
            ContrastPair {
                label: "text_secondary on surface_2",
                foreground: c.text_secondary,
                background: c.surface_2,
            },
            ContrastPair {
                label: "text_secondary on surface_3",
                foreground: c.text_secondary,
                background: c.surface_3,
            },
            ContrastPair {
                label: "text_muted on surface_1",
                foreground: c.text_muted,
                background: c.surface_1,
            },
            ContrastPair {
                label: "text_muted on surface_3",
                foreground: c.text_muted,
                background: c.surface_3,
            },
            ContrastPair {
                label: "indigo_bright on surface_1",
                foreground: c.indigo_bright,
                background: c.surface_1,
            },
            ContrastPair {
                label: "teal on surface_1",
                foreground: c.teal,
                background: c.surface_1,
            },
            ContrastPair {
                label: "on_accent on indigo_deep",
                foreground: c.on_accent,
                background: c.indigo_deep,
            },
            ContrastPair {
                label: "amber_ink on amber",
                foreground: c.amber_ink,
                background: c.amber,
            },
        ]
    }

    /// True when every text/accent pair clears the mode's minimum ratio (4.5/7/15:1).
    pub fn meets_contrast(&self) -> bool {
        let minimum = self.mode.minimum_ratio_x100();
        self.contrast_pairs().iter().all(|pair| {
            contrast_ratio_x100(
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

const fn rgb(r: u8, g: u8, b: u8) -> Rgb {
    Rgb::new(r, g, b)
}

const FONTS: FontTokens = FontTokens {
    sans: "Inter, 'SF Pro Display', 'Segoe UI', system-ui, -apple-system, sans-serif",
    mono: "'JetBrains Mono', 'SF Mono', 'Cascadia Code', ui-monospace, monospace",
    display: 20,
    heading: 17,
    title: 14,
    body: 12,
    small: 11,
    caption: 10,
    micro: 9,
    mono_size: 11,
    mono_small: 10,
};

const SPACE: SpaceTokens = SpaceTokens {
    xs: 4,
    sm: 8,
    md: 12,
    lg: 16,
    xl: 20,
    xxl: 24,
    section: 32,
};

const RADIUS: RadiusTokens = RadiusTokens {
    sm: 8,
    md: 12,
    lg: 16,
    xl: 20,
    pill: 999,
};

const fn normal_colors() -> ColorTokens {
    ColorTokens {
        bg_deep: rgb(6, 9, 19),
        bg_base: rgb(8, 13, 24),
        surface_1: rgb(15, 23, 41),
        surface_2: rgb(19, 29, 51),
        surface_3: rgb(26, 39, 66),
        sidebar_bg: rgb(12, 20, 36),
        editor_bg: rgb(10, 16, 32),
        terminal_bg: rgb(7, 11, 20),
        input_bg: rgb(10, 17, 32),
        border: rgb(36, 50, 79),
        border_soft: rgb(27, 39, 64),
        border_strong: rgb(62, 82, 122),
        border_focus: rgb(199, 208, 255),
        text_primary: rgb(242, 246, 255),
        text_secondary: rgb(183, 196, 221),
        text_muted: rgb(140, 155, 184),
        indigo: rgb(91, 104, 232),
        indigo_bright: rgb(163, 173, 255),
        indigo_deep: rgb(59, 70, 201),
        on_accent: rgb(255, 255, 255),
        teal: rgb(94, 234, 212),
        teal_bright: rgb(123, 242, 227),
        amber: rgb(244, 184, 96),
        amber_bright: rgb(255, 208, 138),
        amber_ink: rgb(26, 18, 5),
        rose: rgb(242, 124, 142),
        green: rgb(88, 214, 141),
        selection: rgb(24, 38, 72),
        accent_soft: rgb(30, 42, 82),
        teal_soft: rgb(18, 48, 54),
        amber_soft: rgb(54, 42, 24),
        white: rgb(255, 255, 255),
        black: rgb(0, 0, 0),
    }
}

const fn increased_colors() -> ColorTokens {
    ColorTokens {
        bg_deep: rgb(4, 6, 12),
        bg_base: rgb(6, 9, 16),
        surface_1: rgb(11, 18, 32),
        surface_2: rgb(16, 26, 46),
        surface_3: rgb(22, 36, 66),
        sidebar_bg: rgb(9, 15, 28),
        editor_bg: rgb(8, 13, 26),
        terminal_bg: rgb(5, 8, 16),
        input_bg: rgb(9, 15, 30),
        border: rgb(104, 126, 168),
        border_soft: rgb(68, 88, 128),
        border_strong: rgb(158, 176, 214),
        border_focus: rgb(255, 224, 176),
        text_primary: rgb(255, 255, 255),
        text_secondary: rgb(220, 230, 247),
        text_muted: rgb(184, 197, 220),
        indigo: rgb(124, 138, 255),
        indigo_bright: rgb(185, 193, 255),
        indigo_deep: rgb(185, 193, 255),
        on_accent: rgb(0, 0, 0),
        teal: rgb(143, 245, 232),
        teal_bright: rgb(170, 250, 240),
        amber: rgb(255, 224, 176),
        amber_bright: rgb(255, 232, 196),
        amber_ink: rgb(0, 0, 0),
        rose: rgb(255, 170, 182),
        green: rgb(139, 240, 174),
        selection: rgb(34, 52, 92),
        accent_soft: rgb(38, 52, 96),
        teal_soft: rgb(20, 62, 68),
        amber_soft: rgb(64, 50, 28),
        white: rgb(255, 255, 255),
        black: rgb(0, 0, 0),
    }
}

const fn high_colors() -> ColorTokens {
    ColorTokens {
        bg_deep: rgb(0, 0, 0),
        bg_base: rgb(0, 0, 0),
        surface_1: rgb(0, 0, 0),
        surface_2: rgb(0, 0, 0),
        surface_3: rgb(10, 10, 10),
        sidebar_bg: rgb(0, 0, 0),
        editor_bg: rgb(0, 0, 0),
        terminal_bg: rgb(0, 0, 0),
        input_bg: rgb(0, 0, 0),
        border: rgb(255, 255, 255),
        border_soft: rgb(255, 255, 255),
        border_strong: rgb(255, 255, 255),
        border_focus: rgb(0, 255, 255),
        text_primary: rgb(255, 255, 255),
        text_secondary: rgb(255, 255, 255),
        text_muted: rgb(242, 242, 242),
        indigo: rgb(255, 255, 0),
        indigo_bright: rgb(255, 255, 0),
        indigo_deep: rgb(255, 255, 0),
        on_accent: rgb(0, 0, 0),
        teal: rgb(0, 255, 255),
        teal_bright: rgb(0, 255, 255),
        amber: rgb(255, 255, 0),
        amber_bright: rgb(255, 255, 0),
        amber_ink: rgb(0, 0, 0),
        rose: rgb(255, 255, 255),
        green: rgb(0, 255, 255),
        selection: rgb(26, 26, 26),
        accent_soft: rgb(26, 26, 0),
        teal_soft: rgb(0, 26, 26),
        amber_soft: rgb(26, 26, 0),
        white: rgb(255, 255, 255),
        black: rgb(0, 0, 0),
    }
}
