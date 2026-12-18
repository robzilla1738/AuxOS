//! Resolved theme configuration and deterministic token access.

use crate::layout::{Direction, LayoutContext, Scale};
use crate::motion::{MotionRole, ResolvedMotion};
use crate::palette::{Appearance, Palette};
use crate::style::FocusRing;
use crate::tokens::{BorderWidth, Elevation, Metric, Radius, Shadow, Spacing};
use crate::typography::{TextRole, TypeToken};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    appearance: Appearance,
    direction: Direction,
    scale: Scale,
    reduced_motion: bool,
}

impl Theme {
    pub const fn new(
        appearance: Appearance,
        direction: Direction,
        scale: Scale,
        reduced_motion: bool,
    ) -> Self {
        Self {
            appearance,
            direction,
            scale,
            reduced_motion,
        }
    }

    pub const fn appearance(&self) -> Appearance {
        self.appearance
    }

    pub const fn direction(&self) -> Direction {
        self.direction
    }

    pub const fn scale(&self) -> Scale {
        self.scale
    }

    pub const fn is_reduced_motion(&self) -> bool {
        self.reduced_motion
    }

    pub const fn palette(&self) -> Palette {
        self.appearance.palette()
    }

    pub fn layout(&self, viewport_width: i32, viewport_height: i32) -> LayoutContext {
        LayoutContext::new(self.direction, self.scale, viewport_width, viewport_height)
    }

    pub fn typography(&self, role: TextRole) -> TypeToken {
        role.resolved(self.scale)
    }

    pub fn space(&self, token: Spacing) -> i32 {
        token.resolved(self.scale)
    }

    pub fn radius(&self, token: Radius) -> u16 {
        token.resolved(self.scale)
    }

    pub fn border_width(&self, token: BorderWidth) -> u16 {
        token.resolved(self.scale)
    }

    pub fn metric(&self, token: Metric) -> i32 {
        token.resolved(self.scale)
    }

    pub fn elevation_shadow(&self, elevation: Elevation) -> Shadow {
        elevation.resolved_shadow(self.appearance, self.scale)
    }

    pub fn focus_ring(&self) -> FocusRing {
        let width = if self.appearance.is_high_contrast() {
            BorderWidth::Strong
        } else {
            BorderWidth::Regular
        };
        FocusRing {
            width_px: self.border_width(width),
            offset_px: self.scale.apply_u16(Spacing::Xxs.px()),
            color: self.palette().focus_ring,
        }
    }

    pub fn motion(&self, role: MotionRole) -> ResolvedMotion {
        role.resolve(self.reduced_motion)
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::new(Appearance::Dark, Direction::Ltr, Scale::default(), false)
    }
}
