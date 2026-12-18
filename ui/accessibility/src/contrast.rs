//! Adjustable contrast palettes and deterministic WCAG contrast ratio math.

pub const Q30: u64 = 1 << 30;
/// 0.05 in Q30 fixed point.
pub const LUMINANCE_OFFSET_Q30: u64 = 53_687_091;
pub const CONTRAST_RATIO_SCALE: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContrastMode {
    #[default]
    Normal,
    Increased,
    High,
}

impl ContrastMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Increased => "Increased",
            Self::High => "High",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Normal => Self::Increased,
            Self::Increased => Self::High,
            Self::High => Self::Normal,
        }
    }

    pub const fn previous(self) -> Self {
        match self {
            Self::Normal => Self::High,
            Self::Increased => Self::Normal,
            Self::High => Self::Increased,
        }
    }

    /// Minimum required foreground-to-background ratio in hundredths.
    pub const fn minimum_ratio_x100(self) -> u32 {
        match self {
            Self::Normal => 450,
            Self::Increased => 700,
            Self::High => 1500,
        }
    }

    pub const fn palette(self) -> Palette {
        match self {
            Self::Normal => Palette {
                background: Color::new(255, 255, 255),
                foreground: Color::new(68, 68, 68),
                muted: Color::new(110, 110, 110),
                accent: Color::new(0, 82, 155),
                focus_ring: Color::new(0, 90, 190),
                protected_background: Color::new(255, 247, 224),
                protected_foreground: Color::new(32, 32, 32),
            },
            Self::Increased => Palette {
                background: Color::new(255, 255, 255),
                foreground: Color::new(51, 51, 51),
                muted: Color::new(78, 78, 78),
                accent: Color::new(0, 60, 120),
                focus_ring: Color::new(0, 0, 153),
                protected_background: Color::new(255, 255, 255),
                protected_foreground: Color::new(0, 0, 0),
            },
            Self::High => Palette {
                background: Color::new(0, 0, 0),
                foreground: Color::new(255, 255, 255),
                muted: Color::new(235, 235, 235),
                accent: Color::new(255, 255, 0),
                focus_ring: Color::new(0, 255, 255),
                protected_background: Color::new(0, 0, 0),
                protected_foreground: Color::new(255, 255, 0),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub background: Color,
    pub foreground: Color,
    pub muted: Color,
    pub accent: Color,
    pub focus_ring: Color,
    pub protected_background: Color,
    pub protected_foreground: Color,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContrastSettings {
    mode: ContrastMode,
}

impl ContrastSettings {
    pub const fn new(mode: ContrastMode) -> Self {
        Self { mode }
    }

    pub const fn mode(self) -> ContrastMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: ContrastMode) {
        self.mode = mode;
    }

    pub const fn next(&mut self) -> ContrastMode {
        self.mode = self.mode.next();
        self.mode
    }

    pub const fn previous(&mut self) -> ContrastMode {
        self.mode = self.mode.previous();
        self.mode
    }

    pub const fn palette(self) -> Palette {
        self.mode.palette()
    }
}

fn linear_channel_q30(channel: u8) -> u32 {
    // sRGB threshold 0.03928 corresponds to channel <= 10.
    if channel <= 10 {
        // (channel / 255) / 12.92 = channel * 5 / 16473.
        let value = ((u64::from(channel) << 30) * 5) / 16_473;
        return u32::try_from(value).unwrap_or(u32::MAX);
    }
    // t = ((channel / 255) + 0.055) / 1.055 = (channel + 14.025) / 269.025.
    let numerator = (u64::from(channel) * 1_000_000 + 14_025_000) << 30;
    let t_q30 = numerator / 269_025_000;
    let t_squared_q30 = (t_q30 * t_q30) >> 30;
    let root_q30 = fifth_root_q30(t_squared_q30);
    // t^2.4 = t^2 * t^0.4 = t^2 * (t^2)^(1/5).
    let result = (t_squared_q30 * root_q30) >> 30;
    u32::try_from(result).unwrap_or(u32::MAX)
}

fn pow_q30(base_q30: u64, exponent: u8) -> u64 {
    let mut result: u64 = Q30;
    let mut step: u8 = 0;
    while step < exponent {
        result = (result * base_q30) >> 30;
        step = step.saturating_add(1);
    }
    result
}

fn fifth_root_q30(value_q30: u64) -> u64 {
    let mut low: u64 = 0;
    let mut high: u64 = Q30;
    while low < high {
        let mid = (low + high).div_ceil(2);
        if pow_q30(mid, 5) <= value_q30 {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// Relative luminance in Q30 fixed point, deterministic across platforms.
pub fn relative_luminance_q30(color: Color) -> u32 {
    let r = u64::from(linear_channel_q30(color.r));
    let g = u64::from(linear_channel_q30(color.g));
    let b = u64::from(linear_channel_q30(color.b));
    let mixed = (2126 * r + 7152 * g + 722 * b) / 10000;
    u32::try_from(mixed).unwrap_or(u32::MAX)
}

/// WCAG contrast ratio multiplied by 100, rounded to nearest hundredth.
pub fn contrast_ratio_x100(a: Color, b: Color) -> u32 {
    let luminance_a = u64::from(relative_luminance_q30(a));
    let luminance_b = u64::from(relative_luminance_q30(b));
    let (lighter, darker) = if luminance_a >= luminance_b {
        (luminance_a, luminance_b)
    } else {
        (luminance_b, luminance_a)
    };
    let numerator = lighter + LUMINANCE_OFFSET_Q30;
    let denominator = darker + LUMINANCE_OFFSET_Q30;
    let ratio = (numerator * 100 + denominator / 2) / denominator;
    u32::try_from(ratio).unwrap_or(u32::MAX)
}

pub fn meets_contrast(fg: Color, bg: Color, minimum_ratio_x100: u32) -> bool {
    contrast_ratio_x100(fg, bg) >= minimum_ratio_x100
}
