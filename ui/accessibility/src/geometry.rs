//! Deterministic integer layout geometry for scaling, RTL mirroring and focus bounds.

pub const LOGICAL_VIEWPORT_WIDTH: i32 = 640;
pub const LOGICAL_VIEWPORT_HEIGHT: i32 = 400;
pub const MIN_SCALE_PERCENT: u32 = 50;
pub const MAX_SCALE_PERCENT: u32 = 300;
pub const SCALE_STEPS: [u32; 4] = [100, 125, 150, 200];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutDirection {
    Ltr,
    Rtl,
}

impl LayoutDirection {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ltr => "left-to-right",
            Self::Rtl => "right-to-left",
        }
    }

    pub const fn toggled(self) -> Self {
        match self {
            Self::Ltr => Self::Rtl,
            Self::Rtl => Self::Ltr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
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

    pub const fn center(self) -> Point {
        Point::new(self.center_x(), self.center_y())
    }

    pub fn is_valid_logical(self) -> bool {
        if self.x < 0 || self.y < 0 || self.width <= 0 || self.height <= 0 {
            return false;
        }
        let right = i64::from(self.x) + i64::from(self.width);
        let bottom = i64::from(self.y) + i64::from(self.height);
        right <= i64::from(LOGICAL_VIEWPORT_WIDTH) && bottom <= i64::from(LOGICAL_VIEWPORT_HEIGHT)
    }

    pub const fn contains(self, point: Point) -> bool {
        point.x >= self.x
            && point.y >= self.y
            && point.x < self.x + self.width
            && point.y < self.y + self.height
    }
}

pub const fn is_valid_scale(scale_percent: u32) -> bool {
    scale_percent >= MIN_SCALE_PERCENT && scale_percent <= MAX_SCALE_PERCENT
}

/// Scales a logical coordinate or dimension with deterministic nearest rounding.
pub fn scale_value(value: i32, scale_percent: u32) -> i32 {
    let scaled = i64::from(value) * i64::from(scale_percent);
    let rounded = if scaled >= 0 {
        (scaled + 50) / 100
    } else {
        (scaled - 50) / 100
    };
    match i32::try_from(rounded) {
        Ok(value) => value,
        Err(_) if rounded < 0 => i32::MIN,
        Err(_) => i32::MAX,
    }
}

/// Physical surface size at a given UI scale.
pub fn scaled_viewport(scale_percent: u32) -> (i32, i32) {
    (
        scale_value(LOGICAL_VIEWPORT_WIDTH, scale_percent),
        scale_value(LOGICAL_VIEWPORT_HEIGHT, scale_percent),
    )
}

/// Maps a logical 100% LTR rectangle into physical coordinates, mirroring horizontally
/// for RTL while preserving width, height and y. The mirroring identity is exact:
/// `rtl.x == scaled_viewport_width - ltr.x - scaled_width`.
pub fn transform_rect(logical: Rect, scale_percent: u32, direction: LayoutDirection) -> Rect {
    let x = scale_value(logical.x, scale_percent);
    let y = scale_value(logical.y, scale_percent);
    let width = scale_value(logical.width, scale_percent);
    let height = scale_value(logical.height, scale_percent);
    let surface_width = scale_value(LOGICAL_VIEWPORT_WIDTH, scale_percent);
    let x = match direction {
        LayoutDirection::Ltr => x,
        LayoutDirection::Rtl => surface_width - x - width,
    };
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// Mirrors a point horizontally inside a container of `container_width`.
pub fn mirror_point(point: Point, container_width: i32) -> Point {
    Point::new(container_width - point.x, point.y)
}
