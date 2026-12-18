//! Semantic, text and image tolerance comparison between CPU and accelerated renders.

use crate::protected::ProtectedSurface;
use crate::raster::{RenderArtifact, TextRun, rect_bounds, render_protected_reference};
use crate::{FRAME_BYTES, PIXEL_COUNT, RASTER_WIDTH};

/// Tolerance policy for comparing a candidate render against the CPU reference render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TolerancePolicy {
    pub text_max_channel_delta: u8,
    pub text_max_mismatch_permille: u32,
    pub text_max_coverage_delta_permille: u32,
    pub text_max_origin_delta_px: u32,
    pub image_max_channel_delta: u8,
    pub image_max_mismatch_permille: u32,
}

impl TolerancePolicy {
    pub const DEFAULT: Self = Self {
        text_max_channel_delta: 2,
        text_max_mismatch_permille: 10,
        text_max_coverage_delta_permille: 20,
        text_max_origin_delta_px: 1,
        image_max_channel_delta: 4,
        image_max_mismatch_permille: 20,
    };
}

impl Default for TolerancePolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Deterministic comparison report across every acceptance dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToleranceReport {
    /// True only when frame identity, pixel geometry and mask lengths match and every pixel outside
    /// the declared text/image layers and the protected band matches the CPU reference exactly.
    pub frames_compatible: bool,
    pub semantic_exact: bool,
    pub text_runs_match: bool,
    pub text_max_coverage_delta_permille: u32,
    pub text_max_channel_delta: u8,
    pub text_mismatch_permille: u32,
    pub text_ok: bool,
    pub image_max_channel_delta: u8,
    pub image_mismatch_permille: u32,
    pub image_ok: bool,
    pub protected_exact: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Copy)]
struct LayerDelta {
    max_channel_delta: u8,
    mismatch_permille: u32,
}

/// Compare candidate rendering against the CPU reference rendering. Protected pixels,
/// uncovered non-layer pixels and semantic output must be exact; text and image layers use the
/// supplied tolerance policy.
pub fn compare_rendering(
    cpu: &RenderArtifact,
    candidate: &RenderArtifact,
    protected: &ProtectedSurface,
    policy: TolerancePolicy,
) -> ToleranceReport {
    let geometry_compatible = cpu.frame_id == candidate.frame_id
        && cpu.pixels.is_canonical_size()
        && candidate.pixels.is_canonical_size()
        && cpu.pixels.byte_len() == FRAME_BYTES
        && candidate.pixels.byte_len() == FRAME_BYTES
        && cpu.text_mask.len() == PIXEL_COUNT
        && candidate.text_mask.len() == PIXEL_COUNT
        && cpu.image_mask.len() == PIXEL_COUNT
        && candidate.image_mask.len() == PIXEL_COUNT;
    if !geometry_compatible {
        return ToleranceReport {
            frames_compatible: false,
            semantic_exact: false,
            text_runs_match: false,
            text_max_coverage_delta_permille: 0,
            text_max_channel_delta: u8::MAX,
            text_mismatch_permille: 1000,
            text_ok: false,
            image_max_channel_delta: u8::MAX,
            image_mismatch_permille: 1000,
            image_ok: false,
            protected_exact: false,
            passed: false,
        };
    }
    let frames_compatible = uncovered_pixels_exact(cpu, candidate, protected);
    let semantic_exact = cpu.semantics == candidate.semantics;
    let text_runs_match = compare_text_runs(&cpu.text_runs, &candidate.text_runs, policy);
    let coverage_delta =
        permille_delta(count_mask(&cpu.text_mask), count_mask(&candidate.text_mask));
    let text_delta = compare_masked_layer(cpu, candidate, &cpu.text_mask, &candidate.text_mask);
    let text_ok = text_runs_match
        && coverage_delta <= policy.text_max_coverage_delta_permille
        && text_delta.max_channel_delta <= policy.text_max_channel_delta
        && text_delta.mismatch_permille <= policy.text_max_mismatch_permille;
    let image_delta = compare_masked_layer(cpu, candidate, &cpu.image_mask, &candidate.image_mask);
    let image_ok = image_delta.max_channel_delta <= policy.image_max_channel_delta
        && image_delta.mismatch_permille <= policy.image_max_mismatch_permille;
    let canonical = render_protected_reference(protected);
    let canonical_band = canonical.crop_bgra(protected.rect());
    let cpu_band = cpu.pixels.crop_bgra(protected.rect());
    let candidate_band = candidate.pixels.crop_bgra(protected.rect());
    let protected_exact = !canonical_band.is_empty()
        && cpu_band == canonical_band
        && candidate_band == canonical_band;
    let passed = frames_compatible && semantic_exact && text_ok && image_ok && protected_exact;
    ToleranceReport {
        frames_compatible,
        semantic_exact,
        text_runs_match,
        text_max_coverage_delta_permille: coverage_delta,
        text_max_channel_delta: text_delta.max_channel_delta,
        text_mismatch_permille: text_delta.mismatch_permille,
        text_ok,
        image_max_channel_delta: image_delta.max_channel_delta,
        image_mismatch_permille: image_delta.mismatch_permille,
        image_ok,
        protected_exact,
        passed,
    }
}

/// Pixels outside both declared text/image layers and the system protected band have no
/// tolerance layer; they must match the CPU reference exactly.
fn uncovered_pixels_exact(
    cpu: &RenderArtifact,
    candidate: &RenderArtifact,
    protected: &ProtectedSurface,
) -> bool {
    let protected_bounds = rect_bounds(protected.rect());
    let cpu_bytes = cpu.pixels.pixels();
    let candidate_bytes = candidate.pixels.pixels();
    let width = RASTER_WIDTH as usize;
    let mut index = 0usize;
    while index < PIXEL_COUNT {
        let in_layer = cpu.text_mask[index] != 0
            || candidate.text_mask[index] != 0
            || cpu.image_mask[index] != 0
            || candidate.image_mask[index] != 0;
        if !in_layer {
            let x = (index % width) as i32;
            let y = (index / width) as i32;
            let in_protected = match protected_bounds {
                Some((x0, y0, x1, y1)) => x >= x0 && x < x1 && y >= y0 && y < y1,
                None => false,
            };
            if !in_protected {
                let base = index * 4;
                let mut channel = 0usize;
                while channel < 4 {
                    if cpu_bytes[base + channel] != candidate_bytes[base + channel] {
                        return false;
                    }
                    channel += 1;
                }
            }
        }
        index += 1;
    }
    true
}

fn compare_text_runs(cpu: &[TextRun], candidate: &[TextRun], policy: TolerancePolicy) -> bool {
    if cpu.len() != candidate.len() {
        return false;
    }
    let mut index = 0usize;
    while index < cpu.len() {
        let left = &cpu[index];
        let right = &candidate[index];
        if left.text != right.text {
            return false;
        }
        if abs_diff_u32(left.origin[0], right.origin[0]) > policy.text_max_origin_delta_px
            || abs_diff_u32(left.origin[1], right.origin[1]) > policy.text_max_origin_delta_px
        {
            return false;
        }
        if permille_delta(left.coverage_pixels, right.coverage_pixels)
            > policy.text_max_coverage_delta_permille
        {
            return false;
        }
        index += 1;
    }
    true
}

fn count_mask(mask: &[u8]) -> u32 {
    let mut count = 0u32;
    let mut index = 0usize;
    while index < mask.len() {
        if mask[index] != 0 {
            count = count.saturating_add(1);
        }
        index += 1;
    }
    count
}

fn permille_delta(left: u32, right: u32) -> u32 {
    let max = if left >= right { left } else { right };
    if max == 0 {
        return 0;
    }
    let diff = u64::from(left.abs_diff(right));
    let value = diff.saturating_mul(1000) / u64::from(max);
    if value > u64::from(u32::MAX) {
        u32::MAX
    } else {
        value as u32
    }
}

fn abs_diff_u32(left: i32, right: i32) -> u32 {
    left.abs_diff(right)
}

fn compare_masked_layer(
    cpu: &RenderArtifact,
    candidate: &RenderArtifact,
    cpu_mask: &[u8],
    candidate_mask: &[u8],
) -> LayerDelta {
    let cpu_bytes = cpu.pixels.pixels();
    let candidate_bytes = candidate.pixels.pixels();
    let mut union_pixels = 0u64;
    let mut mismatch_pixels = 0u64;
    let mut max_channel_delta = 0u8;
    let mut index = 0usize;
    while index < PIXEL_COUNT {
        let included = cpu_mask[index] != 0 || candidate_mask[index] != 0;
        if included {
            union_pixels += 1;
            let base = index * 4;
            let mut channel = 0usize;
            let mut pixel_differs = false;
            while channel < 4 {
                let left = cpu_bytes[base + channel];
                let right = candidate_bytes[base + channel];
                let delta = left.abs_diff(right);
                if delta > max_channel_delta {
                    max_channel_delta = delta;
                }
                if delta != 0 {
                    pixel_differs = true;
                }
                channel += 1;
            }
            if pixel_differs {
                mismatch_pixels += 1;
            }
        }
        index += 1;
    }
    let value = mismatch_pixels.saturating_mul(1000) / union_pixels.max(1);
    let mismatch_permille = if value > u64::from(u32::MAX) {
        u32::MAX
    } else {
        value as u32
    };
    LayerDelta {
        max_channel_delta,
        mismatch_permille,
    }
}
