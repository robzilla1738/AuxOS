//! Spacing, radius, border, metric, and elevation tokens.

use crate::color::Color;
use crate::layout::Scale;
use crate::palette::Appearance;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Spacing {
    None,
    Xxs,
    Xs,
    Sm,
    Md,
    Lg,
    Xl,
    X2l,
    X3l,
    X4l,
}

impl Spacing {
    pub const ALL: [Spacing; 10] = [
        Self::None,
        Self::Xxs,
        Self::Xs,
        Self::Sm,
        Self::Md,
        Self::Lg,
        Self::Xl,
        Self::X2l,
        Self::X3l,
        Self::X4l,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Xxs => "xxs",
            Self::Xs => "xs",
            Self::Sm => "sm",
            Self::Md => "md",
            Self::Lg => "lg",
            Self::Xl => "xl",
            Self::X2l => "x2l",
            Self::X3l => "x3l",
            Self::X4l => "x4l",
        }
    }

    pub const fn px(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Xxs => 2,
            Self::Xs => 4,
            Self::Sm => 8,
            Self::Md => 12,
            Self::Lg => 16,
            Self::Xl => 24,
            Self::X2l => 32,
            Self::X3l => 48,
            Self::X4l => 64,
        }
    }

    pub fn resolved(self, scale: Scale) -> i32 {
        scale.apply_i32(i32::from(self.px()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Radius {
    None,
    Xs,
    Sm,
    Md,
    Lg,
    Xl,
    Full,
}

impl Radius {
    pub const ALL: [Radius; 7] = [
        Self::None,
        Self::Xs,
        Self::Sm,
        Self::Md,
        Self::Lg,
        Self::Xl,
        Self::Full,
    ];

    /// Pill sentinel; never scaled.
    pub const FULL_PX: u16 = 999;

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Xs => "xs",
            Self::Sm => "sm",
            Self::Md => "md",
            Self::Lg => "lg",
            Self::Xl => "xl",
            Self::Full => "full",
        }
    }

    pub const fn px(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Xs => 4,
            Self::Sm => 6,
            Self::Md => 8,
            Self::Lg => 12,
            Self::Xl => 16,
            Self::Full => Self::FULL_PX,
        }
    }

    pub fn resolved(self, scale: Scale) -> u16 {
        match self {
            Self::Full => Self::FULL_PX,
            _ => scale.apply_u16(self.px()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BorderWidth {
    None,
    Hairline,
    Regular,
    Strong,
}

impl BorderWidth {
    pub const ALL: [BorderWidth; 4] = [Self::None, Self::Hairline, Self::Regular, Self::Strong];

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hairline => "hairline",
            Self::Regular => "regular",
            Self::Strong => "strong",
        }
    }

    pub const fn px(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Hairline => 1,
            Self::Regular => 2,
            Self::Strong => 3,
        }
    }

    pub fn resolved(self, scale: Scale) -> u16 {
        scale.apply_u16(self.px())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Metric {
    TitlebarHeight,
    StatusbarHeight,
    SidebarWidth,
    SidebarItemHeight,
    CommandPaletteWidth,
    CommandPaletteRowHeight,
    ControlHeightSmall,
    ControlHeightMedium,
    ControlHeightLarge,
    BadgeHeight,
    IconSmall,
    IconMedium,
    IconLarge,
}

impl Metric {
    pub const ALL: [Metric; 13] = [
        Self::TitlebarHeight,
        Self::StatusbarHeight,
        Self::SidebarWidth,
        Self::SidebarItemHeight,
        Self::CommandPaletteWidth,
        Self::CommandPaletteRowHeight,
        Self::ControlHeightSmall,
        Self::ControlHeightMedium,
        Self::ControlHeightLarge,
        Self::BadgeHeight,
        Self::IconSmall,
        Self::IconMedium,
        Self::IconLarge,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::TitlebarHeight => "titlebar_height",
            Self::StatusbarHeight => "statusbar_height",
            Self::SidebarWidth => "sidebar_width",
            Self::SidebarItemHeight => "sidebar_item_height",
            Self::CommandPaletteWidth => "command_palette_width",
            Self::CommandPaletteRowHeight => "command_palette_row_height",
            Self::ControlHeightSmall => "control_height_small",
            Self::ControlHeightMedium => "control_height_medium",
            Self::ControlHeightLarge => "control_height_large",
            Self::BadgeHeight => "badge_height",
            Self::IconSmall => "icon_small",
            Self::IconMedium => "icon_medium",
            Self::IconLarge => "icon_large",
        }
    }

    pub const fn px(self) -> u16 {
        match self {
            Self::TitlebarHeight => 44,
            Self::StatusbarHeight => 28,
            Self::SidebarWidth => 248,
            Self::SidebarItemHeight => 36,
            Self::CommandPaletteWidth => 560,
            Self::CommandPaletteRowHeight => 42,
            Self::ControlHeightSmall => 28,
            Self::ControlHeightMedium => 36,
            Self::ControlHeightLarge => 44,
            Self::BadgeHeight => 22,
            Self::IconSmall => 14,
            Self::IconMedium => 18,
            Self::IconLarge => 24,
        }
    }

    pub fn resolved(self, scale: Scale) -> i32 {
        scale.apply_i32(i32::from(self.px()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Elevation {
    Flat,
    Low,
    Medium,
    High,
    Overlay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shadow {
    pub offset_x: i16,
    pub offset_y: i16,
    pub blur: u16,
    pub spread: i16,
    pub color: Color,
}

impl Elevation {
    pub const ALL: [Elevation; 5] = [
        Self::Flat,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Overlay,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Overlay => "overlay",
        }
    }

    pub fn resolved_shadow(self, appearance: Appearance, scale: Scale) -> Shadow {
        if appearance.is_high_contrast() {
            return Shadow {
                offset_x: 0,
                offset_y: 0,
                blur: 0,
                spread: 0,
                color: Color::rgba(0, 0, 0, 0),
            };
        }
        let (offset_y, blur, spread, alpha) = match self {
            Self::Flat => (0, 0, 0, 0),
            Self::Low => (2, 6, -1, shadow_alpha(appearance, 82, 20)),
            Self::Medium => (6, 16, -2, shadow_alpha(appearance, 115, 31)),
            Self::High => (12, 28, -4, shadow_alpha(appearance, 140, 41)),
            Self::Overlay => (20, 48, -6, shadow_alpha(appearance, 166, 51)),
        };
        let clamp_shadow = |value: i32| -> i16 {
            i16::try_from(value.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(i16::MAX)
        };
        Shadow {
            offset_x: 0,
            offset_y: clamp_shadow(scale.apply_i32(offset_y)),
            blur: scale.apply_u16(blur),
            spread: clamp_shadow(scale.apply_i32(spread)),
            color: Color::rgba(0, 0, 0, alpha),
        }
    }
}

fn shadow_alpha(appearance: Appearance, dark_alpha: u8, light_alpha: u8) -> u8 {
    if appearance == Appearance::Dark {
        dark_alpha
    } else {
        light_alpha
    }
}
