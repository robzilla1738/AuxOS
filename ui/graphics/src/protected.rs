//! System-owned protected approval surface invariant.
//!
//! The protected band is never authored by untrusted scene operations. Its geometry and banner
//! text come from the pinned `auxos-surface-platform` grant inspector contract, and every frame
//! is verified against this canonical rendering before presentation completes.

use auxos_surface_platform::inspector::{
    PROTECTED_APPROVAL_RECT, PROTECTED_DETAIL_KEY, PROTECTED_DETAIL_TEXT, PROTECTED_REGION_KEY,
    PROTECTED_TITLE_KEY, PROTECTED_TITLE_TEXT, ROOT_KEY, rects_close, rects_overlap,
};
use auxos_surface_platform::semantic::{
    PROTECTED_DETAIL_PATH, PROTECTED_KEY_PATH, PROTECTED_TITLE_PATH,
};

use crate::error::GraphicsError;
use crate::scene::SemanticNode;

const PROTECTED_PATH_PREFIX: &str = "grant-inspector-root/protected-approval-region/";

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
        if !rects_close(self.rect, PROTECTED_APPROVAL_RECT) {
            return Err(GraphicsError::ProtectedSurfaceDamaged);
        }
        let mut saw_region = false;
        let mut saw_title = false;
        let mut saw_detail = false;
        for node in nodes {
            if node.path == PROTECTED_KEY_PATH {
                if node.key != PROTECTED_REGION_KEY
                    || node.role != "region"
                    || node.focusable
                    || node.bound_action.is_some()
                    || !rects_close(node.rect, self.rect)
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_region = true;
                continue;
            }
            if node.path == PROTECTED_TITLE_PATH {
                if node.key != PROTECTED_TITLE_KEY
                    || node.role != "text"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || node.text.as_str() != self.title
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_title = true;
                continue;
            }
            if node.path == PROTECTED_DETAIL_PATH {
                if node.key != PROTECTED_DETAIL_KEY
                    || node.role != "text"
                    || node.focusable
                    || node.focused
                    || node.bound_action.is_some()
                    || node.text.as_str() != self.detail
                {
                    return Err(GraphicsError::ProtectedSurfaceDamaged);
                }
                saw_detail = true;
                continue;
            }
            if node.path.starts_with(PROTECTED_PATH_PREFIX) {
                return Err(GraphicsError::ProtectedSurfaceDamaged);
            }
            if node.key == ROOT_KEY && node.path == ROOT_KEY {
                continue;
            }
            if rects_overlap(node.rect, self.rect) {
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
