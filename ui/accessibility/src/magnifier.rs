//! Focus-following magnification viewport with deterministic pan, zoom and reduced-motion rules.

use crate::error::AccessError;
use crate::geometry::{Point, Rect, scaled_viewport};

pub const DEFAULT_MAGNIFIER_ZOOM_PERCENT: u32 = 200;
pub const MIN_MAGNIFIER_ZOOM_PERCENT: u32 = 150;
pub const MAX_MAGNIFIER_ZOOM_PERCENT: u32 = 400;
pub const MAGNIFIER_ZOOM_STEPS: [u32; 4] = [150, 200, 300, 400];
pub const MOTION_DURATION_MS: u32 = 120;

pub const fn is_valid_zoom(zoom_percent: u32) -> bool {
    zoom_percent >= MIN_MAGNIFIER_ZOOM_PERCENT && zoom_percent <= MAX_MAGNIFIER_ZOOM_PERCENT
}

pub fn next_zoom_in(current: u32) -> u32 {
    for step in MAGNIFIER_ZOOM_STEPS {
        if step > current {
            return step;
        }
    }
    MAX_MAGNIFIER_ZOOM_PERCENT
}

pub fn next_zoom_out(current: u32) -> u32 {
    let mut result = MIN_MAGNIFIER_ZOOM_PERCENT;
    for step in MAGNIFIER_ZOOM_STEPS {
        if step < current {
            result = step;
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnifier {
    enabled: bool,
    zoom_percent: u32,
    surface: Rect,
    current_origin: Point,
    target_origin: Point,
    from_origin: Point,
    elapsed_ms: u32,
    duration_ms: u32,
}

impl Default for Magnifier {
    fn default() -> Self {
        Self::new()
    }
}

impl Magnifier {
    pub fn new() -> Self {
        let (width, height) = scaled_viewport(100);
        Self {
            enabled: false,
            zoom_percent: DEFAULT_MAGNIFIER_ZOOM_PERCENT,
            surface: Rect::new(0, 0, width, height),
            current_origin: Point::new(0, 0),
            target_origin: Point::new(0, 0),
            from_origin: Point::new(0, 0),
            elapsed_ms: 0,
            duration_ms: 0,
        }
    }

    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    pub const fn zoom_percent(&self) -> u32 {
        self.zoom_percent
    }

    pub const fn surface(&self) -> Rect {
        self.surface
    }

    pub fn source_size(&self) -> (i32, i32) {
        let width = (i64::from(self.surface.width) * 100) / i64::from(self.zoom_percent);
        let height = (i64::from(self.surface.height) * 100) / i64::from(self.zoom_percent);
        let width = i32::try_from(width)
            .unwrap_or(1)
            .clamp(1, self.surface.width.max(1));
        let height = i32::try_from(height)
            .unwrap_or(1)
            .clamp(1, self.surface.height.max(1));
        (width, height)
    }

    pub fn source_rect(&self) -> Rect {
        let (width, height) = self.source_size();
        Rect::new(self.current_origin.x, self.current_origin.y, width, height)
    }

    pub fn target_source_rect(&self) -> Rect {
        let (width, height) = self.source_size();
        Rect::new(self.target_origin.x, self.target_origin.y, width, height)
    }

    pub const fn is_animating(&self) -> bool {
        self.current_origin.x != self.target_origin.x
            || self.current_origin.y != self.target_origin.y
    }

    fn clamp_origin(&self, origin: Point) -> Point {
        let (width, height) = self.source_size();
        let max_x = (self.surface.width - width).max(0);
        let max_y = (self.surface.height - height).max(0);
        Point::new(origin.x.clamp(0, max_x), origin.y.clamp(0, max_y))
    }

    fn ensure_rect_visible(&self, origin: Point, rect: Rect) -> Point {
        let (width, height) = self.source_size();
        let clamped = self.clamp_origin(origin);
        let mut x = clamped.x;
        let mut y = clamped.y;
        if rect.width >= width || rect.x < x {
            x = rect.x;
        } else if rect.right() > x + width {
            x = rect.right() - width;
        }
        if rect.height >= height || rect.y < y {
            y = rect.y;
        } else if rect.bottom() > y + height {
            y = rect.bottom() - height;
        }
        self.clamp_origin(Point::new(x, y))
    }

    fn snap_to_target(&mut self) {
        self.current_origin = self.target_origin;
        self.from_origin = self.target_origin;
        self.elapsed_ms = 0;
        self.duration_ms = 0;
    }

    fn retarget(&mut self, new_target: Point, reduced_motion: bool) {
        let clamped = self.clamp_origin(new_target);
        if clamped == self.target_origin {
            if reduced_motion {
                self.snap_to_target();
            }
            return;
        }
        self.target_origin = clamped;
        if reduced_motion || !self.enabled || clamped == self.current_origin {
            self.snap_to_target();
        } else {
            self.from_origin = self.current_origin;
            self.elapsed_ms = 0;
            self.duration_ms = MOTION_DURATION_MS;
        }
    }

    pub fn set_surface(&mut self, surface: Rect, reduced_motion: bool) {
        if surface.width <= 0 || surface.height <= 0 {
            return;
        }
        self.surface = surface;
        let target = self.clamp_origin(self.target_origin);
        let current = self.clamp_origin(self.current_origin);
        self.target_origin = target;
        self.current_origin = current;
        if reduced_motion || !self.enabled || current == target {
            self.snap_to_target();
        } else {
            // Restart from the clamped position so a stale pre-resize origin can never
            // interpolate outside the new surface bounds.
            self.from_origin = current;
            self.elapsed_ms = 0;
            self.duration_ms = MOTION_DURATION_MS;
        }
    }

    pub fn set_enabled(&mut self, enabled: bool, focus: Option<Rect>, reduced_motion: bool) {
        if self.enabled == enabled {
            if enabled && let Some(rect) = focus {
                self.follow_focus(rect, reduced_motion);
            }
            return;
        }
        self.enabled = enabled;
        if enabled {
            if let Some(rect) = focus {
                let (width, height) = self.source_size();
                let centered =
                    Point::new(rect.center_x() - width / 2, rect.center_y() - height / 2);
                let target = self.ensure_rect_visible(centered, rect);
                self.retarget(target, reduced_motion);
            }
        } else {
            self.snap_to_target();
        }
    }

    pub fn follow_focus(&mut self, focus: Rect, reduced_motion: bool) {
        if !self.enabled {
            return;
        }
        let target = self.ensure_rect_visible(self.target_origin, focus);
        self.retarget(target, reduced_motion);
    }

    pub fn pan_by(&mut self, dx: i32, dy: i32, reduced_motion: bool) {
        if !self.enabled {
            return;
        }
        let target = Point::new(
            self.target_origin.x.saturating_add(dx),
            self.target_origin.y.saturating_add(dy),
        );
        self.retarget(target, reduced_motion);
    }

    pub fn set_zoom_percent(
        &mut self,
        zoom_percent: u32,
        focus: Option<Rect>,
        reduced_motion: bool,
    ) -> Result<(), AccessError> {
        if !is_valid_zoom(zoom_percent) {
            return Err(AccessError::InvalidZoom);
        }
        if zoom_percent == self.zoom_percent {
            return Ok(());
        }
        let anchor = match focus {
            Some(rect) => rect.center(),
            None => self.target_source_rect().center(),
        };
        self.zoom_percent = zoom_percent;
        let (width, height) = self.source_size();
        let desired = Point::new(anchor.x - width / 2, anchor.y - height / 2);
        let mut target = self.clamp_origin(desired);
        if let Some(rect) = focus {
            target = self.ensure_rect_visible(target, rect);
        }
        if !self.enabled {
            self.target_origin = target;
            self.snap_to_target();
            return Ok(());
        }
        let current = self.clamp_origin(self.current_origin);
        self.target_origin = target;
        self.current_origin = current;
        if reduced_motion || current == target {
            self.snap_to_target();
        } else {
            self.from_origin = current;
            self.elapsed_ms = 0;
            self.duration_ms = MOTION_DURATION_MS;
        }
        Ok(())
    }

    pub fn advance_motion(&mut self, elapsed_ms: u32, reduced_motion: bool) {
        if reduced_motion {
            self.snap_to_target();
            return;
        }
        if self.current_origin == self.target_origin {
            return;
        }
        if self.duration_ms == 0 {
            self.snap_to_target();
            return;
        }
        self.elapsed_ms = self.elapsed_ms.saturating_add(elapsed_ms);
        if self.elapsed_ms >= self.duration_ms {
            self.snap_to_target();
            return;
        }
        let x = interpolate_i32(
            self.from_origin.x,
            self.target_origin.x,
            self.elapsed_ms,
            self.duration_ms,
        );
        let y = interpolate_i32(
            self.from_origin.y,
            self.target_origin.y,
            self.elapsed_ms,
            self.duration_ms,
        );
        self.current_origin = Point::new(x, y);
    }

    pub fn complete_motion(&mut self) {
        self.snap_to_target();
    }

    /// Maps a physical document point into the magnified output viewport, if visible in the
    /// current magnification source rectangle.
    pub fn output_point(&self, point: Point) -> Option<Point> {
        let source = self.source_rect();
        if !source.contains(point) {
            return None;
        }
        let x = (i64::from(point.x - source.x) * i64::from(self.zoom_percent)) / 100;
        let y = (i64::from(point.y - source.y) * i64::from(self.zoom_percent)) / 100;
        let x = i32::try_from(x).ok()?;
        let y = i32::try_from(y).ok()?;
        if x >= 0 && y >= 0 && x < self.surface.width && y < self.surface.height {
            Some(Point::new(x, y))
        } else {
            None
        }
    }
}

fn interpolate_i32(from: i32, to: i32, elapsed: u32, duration: u32) -> i32 {
    if duration == 0 {
        return to;
    }
    let delta = (i64::from(to) - i64::from(from)) * i64::from(elapsed) / i64::from(duration);
    let value = i64::from(from) + delta;
    match i32::try_from(value) {
        Ok(value) => value,
        Err(_) => to,
    }
}
