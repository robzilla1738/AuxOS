//! Deterministic layout geometry for the 1440x900 showcase canvas.
//!
//! The visual canvas is an exact 2.25x projection of the 640x400 logical AuxOS surface, so the
//! canonical protected approval band `[0, 320, 640, 80]` maps onto `[0, 720, 1440, 180]` at the
//! bottom of the preview. Untrusted windows stay above that band. RTL mirrors every horizontal
//! coordinate with `x' = 1440 - x - width`; scaling percentages are applied by the accessibility
//! session / shell while this module provides the logical-to-design projection.

use auxos_accessibility::geometry::{LOGICAL_VIEWPORT_HEIGHT, LOGICAL_VIEWPORT_WIDTH, Rect};

pub const DESIGN_WIDTH: i32 = 1440;
pub const DESIGN_HEIGHT: i32 = 900;
pub const LOGICAL_WIDTH: i32 = LOGICAL_VIEWPORT_WIDTH;
pub const LOGICAL_HEIGHT: i32 = LOGICAL_VIEWPORT_HEIGHT;

pub const TOP_BAR_Y: i32 = 16;
pub const TOP_BAR_HEIGHT: i32 = 52;
pub const TOP_BAR_MARGIN: i32 = 24;

/// Integer rectangle in 1440x900 preview units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesignRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl DesignRect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn right(self) -> i32 {
        self.x + self.width
    }

    pub const fn bottom(self) -> i32 {
        self.y + self.height
    }

    pub const fn center_x(self) -> i32 {
        self.x + self.width / 2
    }

    pub const fn center_y(self) -> i32 {
        self.y + self.height / 2
    }

    /// Exact horizontal mirror inside the 1440-unit canvas.
    pub const fn mirrored(self) -> Self {
        Self {
            x: DESIGN_WIDTH - self.x - self.width,
            y: self.y,
            width: self.width,
            height: self.height,
        }
    }

    pub fn inset(self, padding: i32) -> Self {
        Self {
            x: self.x + padding,
            y: self.y + padding,
            width: (self.width - padding * 2).max(0),
            height: (self.height - padding * 2).max(0),
        }
    }

    pub const fn overlaps(self, other: Self) -> bool {
        let overlap_x = self.x < other.right() && other.x < self.right();
        let overlap_y = self.y < other.bottom() && other.y < self.bottom();
        overlap_x && overlap_y
    }

    pub const fn contains_point(self, x: i32, y: i32) -> bool {
        x >= self.x && y >= self.y && x < self.right() && y < self.bottom()
    }
}

/// Showcase window identities (mapped onto `auxos-shell` window kinds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowId {
    FilesEditor,
    Terminal,
    Notes,
    Monitor,
}

impl WindowId {
    pub const ALL: [Self; 4] = [
        Self::FilesEditor,
        Self::Terminal,
        Self::Notes,
        Self::Monitor,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Self::FilesEditor => "files-editor",
            Self::Terminal => "terminal",
            Self::Notes => "notes",
            Self::Monitor => "monitor",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::FilesEditor => "Files & Editor",
            Self::Terminal => "Terminal",
            Self::Notes => "Notes & Assistant",
            Self::Monitor => "System Monitor",
        }
    }

    pub const fn base_rect(self) -> DesignRect {
        match self {
            Self::FilesEditor => DesignRect::new(24, 84, 590, 624),
            Self::Terminal => DesignRect::new(630, 84, 390, 294),
            Self::Notes => DesignRect::new(630, 392, 390, 316),
            Self::Monitor => DesignRect::new(1036, 84, 380, 294),
        }
    }

    pub const fn rect(self, rtl: bool) -> DesignRect {
        if rtl {
            self.base_rect().mirrored()
        } else {
            self.base_rect()
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::FilesEditor => 0,
            Self::Terminal => 1,
            Self::Notes => 2,
            Self::Monitor => 3,
        }
    }
}

pub const PROTECTED_BAND: DesignRect = DesignRect::new(0, 720, 1440, 180);

pub const PALETTE_X: i32 = 420;
pub const PALETTE_Y: i32 = 84;
pub const PALETTE_WIDTH: i32 = 600;
pub const PALETTE_ROW_HEIGHT: i32 = 40;
pub const PALETTE_HEADER_HEIGHT: i32 = 54;
pub const PALETTE_FOOTER_HEIGHT: i32 = 34;

pub fn top_bar_rect() -> DesignRect {
    DesignRect::new(
        TOP_BAR_MARGIN,
        TOP_BAR_Y,
        DESIGN_WIDTH - TOP_BAR_MARGIN * 2,
        TOP_BAR_HEIGHT,
    )
}

pub fn control_center_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(1036, 392, 380, 316);
    if rtl { base.mirrored() } else { base }
}

/// Height follows the number of visible palette rows so the preview never clips its own menu.
pub const fn palette_rect(item_count: usize) -> DesignRect {
    let body = if item_count == 0 {
        PALETTE_ROW_HEIGHT + 16
    } else {
        item_count as i32 * PALETTE_ROW_HEIGHT
    };
    DesignRect::new(
        PALETTE_X,
        PALETTE_Y,
        PALETTE_WIDTH,
        PALETTE_HEADER_HEIGHT + body + PALETTE_FOOTER_HEIGHT,
    )
}

pub const TITLE_BAR_HEIGHT: i32 = 40;
const TOP_BAR_ITEM_Y: i32 = 25;
const TOP_BAR_ITEM_SIZE: i32 = 34;

pub fn top_bar_workspace_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(140, 27, 154, 30);
    if rtl { base.mirrored() } else { base }
}

pub fn top_bar_command_rect() -> DesignRect {
    DesignRect::new(510, 26, 420, 32)
}

pub fn top_bar_notifications_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(1326, TOP_BAR_ITEM_Y, TOP_BAR_ITEM_SIZE, TOP_BAR_ITEM_SIZE);
    if rtl { base.mirrored() } else { base }
}

pub fn top_bar_control_center_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(1368, TOP_BAR_ITEM_Y, TOP_BAR_ITEM_SIZE, TOP_BAR_ITEM_SIZE);
    if rtl { base.mirrored() } else { base }
}

pub fn editor_sidebar_rect(window: DesignRect, rtl: bool) -> DesignRect {
    let width = 168;
    let x = if rtl {
        window.right() - width
    } else {
        window.x
    };
    DesignRect::new(
        x,
        window.y + TITLE_BAR_HEIGHT,
        width,
        window.height - TITLE_BAR_HEIGHT,
    )
}

pub fn editor_main_rect(window: DesignRect, rtl: bool) -> DesignRect {
    let sidebar = editor_sidebar_rect(window, rtl);
    let width = window.width - sidebar.width;
    let x = if rtl { window.x } else { sidebar.right() };
    DesignRect::new(
        x,
        window.y + TITLE_BAR_HEIGHT,
        width,
        window.height - TITLE_BAR_HEIGHT,
    )
}

pub fn editor_file_row_rect(window: DesignRect, index: usize, rtl: bool) -> DesignRect {
    let sidebar = editor_sidebar_rect(window, rtl);
    DesignRect::new(
        sidebar.x + 10,
        sidebar.y + 44 + index as i32 * 36,
        sidebar.width - 20,
        32,
    )
}

pub fn terminal_input_rect(window: DesignRect) -> DesignRect {
    DesignRect::new(
        window.x + 14,
        window.bottom() - 14 - 24,
        window.width - 28,
        24,
    )
}

pub fn control_center_toggle_rect(window: DesignRect, index: usize, rtl: bool) -> DesignRect {
    let col = index % 2;
    let row = index / 2;
    let card_width = 172;
    let x = if rtl {
        if col == 0 {
            window.right() - 14 - card_width
        } else {
            window.right() - 14 - card_width - 180
        }
    } else {
        window.x + 14 + col as i32 * 180
    };
    DesignRect::new(x, window.y + 52 + row as i32 * 46, card_width, 40)
}

pub fn monitor_live_rect(window: DesignRect, rtl: bool) -> DesignRect {
    let x = if rtl {
        window.x + 14
    } else {
        window.right() - 14 - 64
    };
    DesignRect::new(x, window.y + 8, 64, 24)
}

pub const PROTECTED_CARD: DesignRect = DesignRect::new(24, 736, 1392, 144);

pub fn protected_cancel_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(1020, 784, 110, 48);
    if rtl { base.mirrored() } else { base }
}

pub fn protected_confirm_rect(rtl: bool) -> DesignRect {
    let base = DesignRect::new(1142, 784, 250, 48);
    if rtl { base.mirrored() } else { base }
}

pub fn palette_input_rect() -> DesignRect {
    DesignRect::new(PALETTE_X + 16, PALETTE_Y + 12, PALETTE_WIDTH - 32, 30)
}

pub fn palette_item_rect(index: usize) -> DesignRect {
    DesignRect::new(
        PALETTE_X + 10,
        PALETTE_Y + PALETTE_HEADER_HEIGHT + 1 + index as i32 * PALETTE_ROW_HEIGHT + 4,
        PALETTE_WIDTH - 20,
        PALETTE_ROW_HEIGHT - 8,
    )
}

/// Layout rect of the generated view box inside the Notes & Assistant window body.
pub fn assistant_content_box(window: DesignRect) -> DesignRect {
    DesignRect::new(
        window.x + 14,
        window.y + 40 + 34,
        window.width - 28,
        window.height - 40 - 34 - 14,
    )
}

/// Map a node rectangle authored against the generated-ui 640x320 view onto the assistant box.
pub fn map_generated_rect(view: DesignRect, target: DesignRect) -> DesignRect {
    let scale_x = |value: i32| -> i32 {
        ((i64::from(value) * i64::from(target.width) + 320) / 640)
            .try_into()
            .unwrap_or(0)
    };
    let scale_y = |value: i32| -> i32 {
        ((i64::from(value) * i64::from(target.height) + 160) / 320)
            .try_into()
            .unwrap_or(0)
    };
    DesignRect::new(
        target.x + scale_x(view.x),
        target.y + scale_y(view.y),
        scale_x(view.width).max(1),
        scale_y(view.height).max(1),
    )
}

/// Project a preview rectangle into the 640x400 logical surface using nearest rounding.
pub fn to_logical_rect(rect: DesignRect) -> Rect {
    let scale = |value: i32, numerator: i32, denominator: i32| -> i32 {
        let scaled = (i64::from(value) * i64::from(numerator) + i64::from(denominator) / 2)
            / i64::from(denominator);
        i32::try_from(scaled).unwrap_or(i32::MAX)
    };
    let x = scale(rect.x, LOGICAL_WIDTH, DESIGN_WIDTH).clamp(0, LOGICAL_WIDTH - 1);
    let y = scale(rect.y, LOGICAL_HEIGHT, DESIGN_HEIGHT).clamp(0, LOGICAL_HEIGHT - 1);
    let width = scale(rect.width, LOGICAL_WIDTH, DESIGN_WIDTH).max(1);
    let height = scale(rect.height, LOGICAL_HEIGHT, DESIGN_HEIGHT).max(1);
    let width = width.min(LOGICAL_WIDTH - x);
    let height = height.min(LOGICAL_HEIGHT - y);
    Rect::new(x, y, width, height)
}

/// Project a preview rectangle into logical float coordinates (used by graphics validation).
pub fn to_logical_float_rect(rect: DesignRect) -> [f32; 4] {
    let factor = f32::from(LOGICAL_WIDTH as i16) / DESIGN_WIDTH as f32;
    [
        rect.x as f32 * factor,
        rect.y as f32 * factor,
        rect.width as f32 * factor,
        rect.height as f32 * factor,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_band_matches_logical_contract() {
        let logical = to_logical_rect(PROTECTED_BAND);
        assert_eq!(logical, Rect::new(0, 320, 640, 80));
    }
}
