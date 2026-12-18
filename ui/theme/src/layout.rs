//! Deterministic logical-to-physical layout mapping for scale and RTL.

use crate::error::ThemeError;

pub const MIN_SCALE_PERCENT: u16 = 50;
pub const MAX_SCALE_PERCENT: u16 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scale(u16);

impl Scale {
    pub const fn new(percent: u16) -> Result<Self, ThemeError> {
        if percent < MIN_SCALE_PERCENT || percent > MAX_SCALE_PERCENT {
            return Err(ThemeError::ScaleOutOfRange(percent));
        }
        Ok(Self(percent))
    }

    pub const fn percent(self) -> u16 {
        self.0
    }

    /// Scales a signed logical coordinate, rounding halves away from zero.
    pub fn apply_i32(self, value: i32) -> i32 {
        let product = value.saturating_mul(i32::from(self.0));
        let adjustment = if product >= 0 { 50 } else { -50 };
        (product + adjustment) / 100
    }

    /// Scales an unsigned token, rounding halves away from zero and saturating at `u16::MAX`.
    pub fn apply_u16(self, value: u16) -> u16 {
        let scaled = self.apply_i32(i32::from(value));
        u16::try_from(scaled).unwrap_or(u16::MAX)
    }
}

impl Default for Scale {
    fn default() -> Self {
        Self(100)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    #[default]
    Ltr,
    Rtl,
}

impl Direction {
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Rtl)
    }

    pub const fn mirror(self) -> Self {
        match self {
            Self::Ltr => Self::Rtl,
            Self::Rtl => Self::Ltr,
        }
    }
}

/// Padding or inset in logical writing order: `start` is left under LTR and right under RTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogicalInsets {
    pub top: i32,
    pub start: i32,
    pub bottom: i32,
    pub end: i32,
}

impl LogicalInsets {
    pub const fn new(top: i32, start: i32, bottom: i32, end: i32) -> Self {
        Self {
            top,
            start,
            bottom,
            end,
        }
    }

    pub const fn all(px: i32) -> Self {
        Self::new(px, px, px, px)
    }

    pub const fn symmetric(vertical: i32, horizontal: i32) -> Self {
        Self::new(vertical, horizontal, vertical, horizontal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhysicalInsets {
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub left: i32,
}

/// Rect in logical coordinates; `x` is the inline-start offset in the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogicalRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl LogicalRect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhysicalRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutContext {
    pub direction: Direction,
    pub scale: Scale,
    pub viewport_width: i32,
    pub viewport_height: i32,
}

impl LayoutContext {
    pub const fn new(
        direction: Direction,
        scale: Scale,
        viewport_width: i32,
        viewport_height: i32,
    ) -> Self {
        Self {
            direction,
            scale,
            viewport_width,
            viewport_height,
        }
    }

    pub fn scaled_viewport(&self) -> (i32, i32) {
        (
            self.scale.apply_i32(self.viewport_width),
            self.scale.apply_i32(self.viewport_height),
        )
    }

    pub fn map_rect(&self, rect: LogicalRect) -> PhysicalRect {
        let width = self.scale.apply_i32(rect.width);
        let height = self.scale.apply_i32(rect.height);
        let scaled_x = self.scale.apply_i32(rect.x);
        let x = match self.direction {
            Direction::Ltr => scaled_x,
            Direction::Rtl => self.scale.apply_i32(self.viewport_width) - scaled_x - width,
        };
        PhysicalRect {
            x,
            y: self.scale.apply_i32(rect.y),
            width,
            height,
        }
    }

    pub fn map_insets(&self, insets: LogicalInsets) -> PhysicalInsets {
        let start = self.scale.apply_i32(insets.start);
        let end = self.scale.apply_i32(insets.end);
        let (left, right) = match self.direction {
            Direction::Ltr => (start, end),
            Direction::Rtl => (end, start),
        };
        PhysicalInsets {
            top: self.scale.apply_i32(insets.top),
            right,
            bottom: self.scale.apply_i32(insets.bottom),
            left,
        }
    }
}
