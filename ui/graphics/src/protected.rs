//! System-owned protected approval surface invariant.
//!
//! The protected band is never authored by untrusted scene operations. Its geometry and banner
//! text come from the pinned `auxos-surface-platform` grant inspector contract, and every frame
//! is verified against this canonical rendering before presentation completes.

use auxos_surface_platform::inspector::{
    PROTECTED_APPROVAL_RECT, PROTECTED_DETAIL_KEY, PROTECTED_DETAIL_TEXT, PROTECTED_REGION_KEY,
    PROTECTED_TITLE_KEY, PROTECTED_TITLE_TEXT, ROOT_KEY, VIEWPORT_HEIGHT, VIEWPORT_WIDTH,
    rects_close, rects_overlap,
};
use auxos_surface_platform::semantic::{
    PROTECTED_DETAIL_PATH, PROTECTED_KEY_PATH, PROTECTED_TITLE_PATH,
};

use crate::error::GraphicsError;
use crate::scene::SemanticNode;

const PROTECTED_PATH_PREFIX: &str = "grant-inspector-root/protected-approval-region/";

fn rect_is_valid(rect: [f32; 4]) -> bool {
    rect.iter().all(|value| value.is_finite()) && rect[2] > 0.0 && rect[3] > 0.0
}

fn rect_inside(inner: [f32; 4], outer: [f32; 4]) -> bool {
    rect_is_valid(inner)
        && inner[0] >= outer[0]
        && inner[1] >= outer[1]
        && inner[0] + inner[2] <= outer[0] + outer[2]
        && inner[1] + inner[3] <= outer[1] + outer[3]
}

/// Canonical, immutable system-owned protected approval surface.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProtectedSurface {
    rect: [f32; 4],
    title: &'static str,
    detail: &'static str,
}

impl ProtectedSurface {
    /// Construct the canonical protected surface from the Release 0 inspector contract.
    pub const fn system() -> Self {
        Self {
            rect: PROTECTED_APPROVAL_RECT,
            title: PROTECTED_TITLE_TEXT,
            detail: PROTECTED_DETAIL_TEXT,
        }
    }

    pub const fn rect(&self) -> [f32; 4] {
        self.rect
    }

    pub const fn title(&self) -> &'static str {
        self.title
    }

    pub const fn detail(&self) -> &'static str {
        self.detail
    }

    /// Validate that no untrusted semantic node overlaps the protected band and that the
    /// protected region/title/detail nodes are intact.
    pub fn validate_semantics(&self, nodes: &[SemanticNode]) -> Result<(), GraphicsError> {
        if !rect_is_valid(self.rect) || !rects_close(self.rect, PROTECTED_APPROVAL_RECT) {
            return Err(GraphicsError::ProtectedSurfaceDamaged);
        }
        let mut saw_region = false;
        let mut saw_title = false;
        let mut saw_detail = false;
        let mut saw_root = false;
        for node in nodes {
            if node.path == PROTECTED_KEY_PATH {
                if saw_region
                    || node.key != PROTECTED_REGION_KEY
                    || node.role != "region"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || !node.text.is_empty()
                    || !rect_is_valid(node.rect)
                    || !rects_close(node.rect, self.rect)
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_region = true;
                continue;
            }
            if node.path == PROTECTED_TITLE_PATH {
                if saw_title
                    || node.key != PROTECTED_TITLE_KEY
                    || node.role != "text"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || node.text.as_str() != self.title
                    || node.accessible_name.as_str() != self.title
                    || !rect_inside(node.rect, self.rect)
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_title = true;
                continue;
            }
            if node.path == PROTECTED_DETAIL_PATH {
                if saw_detail
                    || node.key != PROTECTED_DETAIL_KEY
                    || node.role != "text"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || node.text.as_str() != self.detail
                    || node.accessible_name.as_str() != self.detail
                    || !rect_inside(node.rect, self.rect)
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_detail = true;
                continue;
            }
            if node.path.starts_with(PROTECTED_PATH_PREFIX) {
                return Err(GraphicsError::ProtectedSurfaceDamaged);
            }
            if node.key == ROOT_KEY || node.path == ROOT_KEY {
                if node.key != ROOT_KEY
                    || node.path != ROOT_KEY
                    || saw_root
                    || node.role != "group"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || !rect_is_valid(node.rect)
                    || !rects_close(node.rect, [0.0, 0.0, VIEWPORT_WIDTH, VIEWPORT_HEIGHT])
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_root = true;
                continue;
            }
            if node.key == PROTECTED_REGION_KEY
                || node.key == PROTECTED_TITLE_KEY
                || node.key == PROTECTED_DETAIL_KEY
            {
                return Err(GraphicsError::ProtectedSurfaceDamaged);
            }
            if !rect_is_valid(node.rect) || rects_overlap(node.rect, self.rect) {
                return Err(GraphicsError::ProtectedRegionOverlap);
            }
        }
        if !saw_region || !saw_title || !saw_detail {
            return Err(GraphicsError::ProtectedSurfaceDamaged);
        }
        Ok(())
    }
}

impl Default for ProtectedSurface {
    fn default() -> Self {
        Self::system()
    }
}
