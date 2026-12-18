//! Deterministic sRGB colors, alpha compositing, and WCAG contrast math.

pub const Q30: u64 = 1 << 30;
pub const LUMINANCE_OFFSET_Q30: u64 = 53_687_091;
pub const CONTRAST_RATIO_SCALE: u32 = 100;

/// WCAG 2.x AA minimum contrast for normal-size text, in hundredths.
pub const WCAG_AA_NORMAL_X100: u32 = 450;
/// WCAG 2.x AA minimum contrast for large text and non-text UI, in hundredths.
pub const WCAG_AA_LARGE_X100: u32 = 300;
/// WCAG 2.x AAA minimum contrast for normal-size text, in hundredths.
pub const WCAG_AAA_NORMAL_X100: u32 = 700;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    pub const fn is_opaque(self) -> bool {
        self.a == 255
    }

    /// Linear interpolation in sRGB space. `weight_q16` is the share of `other`,
    /// clamped to `0..=65_536`; channels round to nearest.
    pub fn mix(self, other: Self, weight_q16: u32) -> Self {
        let weight = weight_q16.min(1 << 16);
        let inverse = (1 << 16) - weight;
        let channel = |from: u8, to: u8| -> u8 {
            let mixed = (u32::from(from) * inverse + u32::from(to) * weight + 32_768) >> 16;
            u8::try_from(mixed).unwrap_or(u8::MAX)
        };
        Self {
            r: channel(self.r, other.r),
            g: channel(self.g, other.g),
            b: channel(self.b, other.b),
            a: channel(self.a, other.a),
        }
    }

    /// Source-over compositing with straight alpha and deterministic integer rounding.
    pub fn composite_over(self, backdrop: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return backdrop;
        }
        let source_alpha = u32::from(self.a);
        let backdrop_alpha = u32::from(backdrop.a);
        let inverse = 255 - source_alpha;
        let backdrop_alpha_scaled = (backdrop_alpha * inverse + 127) / 255;
        let out_alpha = source_alpha + backdrop_alpha_scaled;
        let channel = |source: u8, base: u8| -> u8 {
            let backdrop_contribution = (u32::from(base) * backdrop_alpha * inverse + 127) / 255;
            let numerator = u32::from(source) * source_alpha + backdrop_contribution;
            u8::try_from((numerator + out_alpha / 2) / out_alpha).unwrap_or(u8::MAX)
        };
        Self {
            r: channel(self.r, backdrop.r),
            g: channel(self.g, backdrop.g),
            b: channel(self.b, backdrop.b),
            a: u8::try_from(out_alpha).unwrap_or(u8::MAX),
        }
    }

    pub fn relative_luminance_q30(self) -> u32 {
        relative_luminance_q30(self)
    }

    pub fn contrast_ratio_x100(self, other: Self) -> u32 {
        contrast_ratio_x100(self, other)
    }

    pub fn meets_contrast(self, other: Self, minimum_ratio_x100: u32) -> bool {
        contrast_ratio_x100(self, other) >= minimum_ratio_x100
    }
}

fn linear_channel_q30(channel: u8) -> u32 {
    // sRGB threshold 0.03928 corresponds to channel <= 10.
    if channel <= 10 {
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

/// WCAG relative luminance in Q30 fixed point, independent of alpha.
pub fn relative_luminance_q30(color: Color) -> u32 {
    let red = u64::from(linear_channel_q30(color.r));
    let green = u64::from(linear_channel_q30(color.g));
    let blue = u64::from(linear_channel_q30(color.b));
    let mixed = (2126 * red + 7152 * green + 722 * blue) / 10_000;
    u32::try_from(mixed).unwrap_or(u32::MAX)
}

/// WCAG contrast ratio multiplied by 100, rounded to the nearest hundredth.
pub fn contrast_ratio_x100(first: Color, second: Color) -> u32 {
    let luminance_first = u64::from(relative_luminance_q30(first));
    let luminance_second = u64::from(relative_luminance_q30(second));
    let (lighter, darker) = if luminance_first >= luminance_second {
        (luminance_first, luminance_second)
    } else {
        (luminance_second, luminance_first)
    };
    let numerator = lighter + LUMINANCE_OFFSET_Q30;
    let denominator = darker + LUMINANCE_OFFSET_Q30;
    let ratio = (numerator * u64::from(CONTRAST_RATIO_SCALE) + denominator / 2) / denominator;
    u32::try_from(ratio).unwrap_or(u32::MAX)
}

pub fn meets_contrast(foreground: Color, background: Color, minimum_ratio_x100: u32) -> bool {
    contrast_ratio_x100(foreground, background) >= minimum_ratio_x100
}
