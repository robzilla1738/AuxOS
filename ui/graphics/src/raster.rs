//! Deterministic software reference rasterizer shared by the CPU recovery path and the
//! software-simulated accelerated device fixture.
//!
//! Pixels are BGRA8 to match the `auxos-surface-platform` display handoff. Untrusted operations
//! are clipped away from the protected approval band, which is painted last from the immutable
//! `ProtectedSurface`. Text uses a compact deterministic 3x5 bitmap font, and image operations
//! mark an image mask so tolerance comparison can evaluate text and image layers separately.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use auxos_surface_platform::semantic::TinyText;

use crate::error::GraphicsError;
use crate::protected::ProtectedSurface;
use crate::scene::{RuneFrame, SemanticOutput};
use crate::{FRAME_BYTES, PIXEL_COUNT, RASTER_HEIGHT, RASTER_WIDTH};

const BACKGROUND_COLOR: Color = Color::rgb(18, 20, 26);
const PROTECTED_BAND_COLOR: Color = Color::rgb(28, 44, 78);
const PROTECTED_ACCENT_COLOR: Color = Color::rgb(206, 168, 72);
const PROTECTED_TEXT_COLOR: Color = Color::rgb(244, 246, 250);
const PROTECTED_BORDER_COLOR: Color = Color::rgb(120, 138, 170);

/// BGRA8 color used by the deterministic rasterizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }
}

/// Image layer pattern used to exercise image tolerance comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImagePattern {
    GrantBadge,
}

/// Bounded untrusted paint operations in a Rune frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PaintOp {
    Fill {
        rect: [f32; 4],
        color: Color,
    },
    Border {
        rect: [f32; 4],
        color: Color,
        thickness: u8,
    },
    Image {
        rect: [f32; 4],
        pattern: ImagePattern,
    },
    Text {
        origin: [f32; 2],
        text: TinyText,
        color: Color,
    },
}

/// Scanout surface matching the Rune display viewport geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuffer {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl FrameBuffer {
    pub fn new() -> Self {
        Self {
            width: RASTER_WIDTH,
            height: RASTER_HEIGHT,
            pixels: vec![0u8; FRAME_BYTES],
        }
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub fn byte_len(&self) -> usize {
        self.pixels.len()
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Mutable view used by tolerance fixture perturbation tests and recovery tests.
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    pub fn is_canonical_size(&self) -> bool {
        self.width == RASTER_WIDTH
            && self.height == RASTER_HEIGHT
            && self.pixels.len() == FRAME_BYTES
    }

    pub fn clear(&mut self, color: Color) {
        let bgra = [color.b, color.g, color.r, color.a];
        let mut offset = 0usize;
        while offset + 4 <= self.pixels.len() {
            self.pixels[offset] = bgra[0];
            self.pixels[offset + 1] = bgra[1];
            self.pixels[offset + 2] = bgra[2];
            self.pixels[offset + 3] = bgra[3];
            offset += 4;
        }
    }

    pub fn copy_from(&mut self, source: &FrameBuffer) -> Result<(), GraphicsError> {
        if !self.is_canonical_size()
            || !source.is_canonical_size()
            || self.pixels.len() != source.pixels.len()
        {
            return Err(GraphicsError::BufferSizeMismatch);
        }
        self.pixels.copy_from_slice(&source.pixels);
        Ok(())
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let index = (y as usize)
            .checked_mul(self.width as usize)?
            .checked_add(x as usize)?
            .checked_mul(4)?;
        let end = index.checked_add(4)?;
        let slice = self.pixels.get(index..end)?;
        Some([slice[0], slice[1], slice[2], slice[3]])
    }

    /// Copy a rectangular region to a fresh row-major BGRA buffer.
    pub fn crop_bgra(&self, rect: [f32; 4]) -> Vec<u8> {
        let Some((x0, y0, x1, y1)) = rect_bounds(rect) else {
            return Vec::new();
        };
        let width = self.width as i32;
        let height = self.height as i32;
        let x0 = x0.clamp(0, width);
        let x1 = x1.clamp(0, width);
        let y0 = y0.clamp(0, height);
        let y1 = y1.clamp(0, height);
        if x1 <= x0 || y1 <= y0 {
            return Vec::new();
        }
        let row_bytes = (x1 - x0) as usize * 4;
        let mut bytes = Vec::with_capacity(row_bytes * (y1 - y0) as usize);
        let mut y = y0;
        while y < y1 {
            let start = (y as usize * self.width as usize + x0 as usize) * 4;
            let end = start + row_bytes;
            if let Some(row) = self.pixels.get(start..end) {
                bytes.extend_from_slice(row);
            }
            y += 1;
        }
        bytes
    }

    pub fn fnv1a64(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut index = 0usize;
        while index < self.pixels.len() {
            hash ^= u64::from(self.pixels[index]);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            index += 1;
        }
        hash
    }
}

impl Default for FrameBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Glyph rasterization metadata for text tolerance comparison and edit-preservation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextRun {
    pub text: String,
    pub origin: [i32; 2],
    pub bounds: [i32; 4],
    pub coverage_pixels: u32,
}

/// Fully presented frame artifact: pixels, layer masks, text runs and semantic output.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderArtifact {
    pub frame_id: u64,
    pub pixels: FrameBuffer,
    pub text_mask: Vec<u8>,
    pub image_mask: Vec<u8>,
    pub text_runs: Vec<TextRun>,
    pub semantics: SemanticOutput,
}

/// Rasterize one Rune frame deterministically.
pub fn rasterize_frame(frame: &RuneFrame) -> Result<RenderArtifact, GraphicsError> {
    frame.validate()?;
    let protected_bounds = match rect_bounds(frame.protected().rect()) {
        Some(bounds) => bounds,
        None => return Err(GraphicsError::ProtectedSurfaceDamaged),
    };
    let mut pixels = FrameBuffer::new();
    pixels.clear(BACKGROUND_COLOR);
    let mut text_mask = vec![0u8; PIXEL_COUNT];
    let mut image_mask = vec![0u8; PIXEL_COUNT];
    let mut text_runs = Vec::new();
    let mut op_index = 0usize;
    while op_index < frame.ops().len() {
        let op = frame.ops()[op_index];
        match op {
            PaintOp::Fill { rect, color } => {
                fill_rect(&mut pixels, rect, color, false, protected_bounds);
            }
            PaintOp::Border {
                rect,
                color,
                thickness,
            } => {
                border_rect(&mut pixels, rect, color, thickness, false, protected_bounds);
            }
            PaintOp::Image { rect, pattern } => {
                draw_image(
                    &mut pixels,
                    &mut image_mask,
                    rect,
                    pattern,
                    protected_bounds,
                );
            }
            PaintOp::Text {
                origin,
                text,
                color,
            } => {
                if !text.is_empty() {
                    let _ = draw_text(
                        &mut pixels,
                        Some((&mut text_mask, &mut text_runs)),
                        origin,
                        text.as_str(),
                        color,
                        false,
                        protected_bounds,
                    );
                }
            }
        }
        op_index += 1;
    }
    paint_protected_pixels(
        &mut pixels,
        frame.protected(),
        Some((&mut text_mask, &mut text_runs)),
    );
    Ok(RenderArtifact {
        frame_id: frame.id(),
        pixels,
        text_mask,
        image_mask,
        text_runs,
        semantics: frame.semantics().clone(),
    })
}

/// Render the canonical protected band alone on a zeroed viewport, used as the reference for
/// protected-surface exactness checks.
pub fn render_protected_reference(protected: &ProtectedSurface) -> FrameBuffer {
    let mut buffer = FrameBuffer::new();
    paint_protected_pixels(&mut buffer, protected, None);
    buffer
}

fn paint_protected_pixels(
    pixels: &mut FrameBuffer,
    protected: &ProtectedSurface,
    mut output: Option<(&mut [u8], &mut Vec<TextRun>)>,
) {
    let rect = protected.rect();
    let Some(bounds) = rect_bounds(rect) else {
        return;
    };
    fill_rect(pixels, rect, PROTECTED_BAND_COLOR, true, bounds);
    border_rect(pixels, rect, PROTECTED_BORDER_COLOR, 1, true, bounds);
    let accent = [rect[0], rect[1], rect[2], 3.0];
    fill_rect(pixels, accent, PROTECTED_ACCENT_COLOR, true, bounds);
    let _ = draw_text(
        pixels,
        reborrow_output(&mut output),
        [rect[0] + 14.0, rect[1] + 14.0],
        protected.title(),
        PROTECTED_TEXT_COLOR,
        true,
        bounds,
    );
    let _ = draw_text(
        pixels,
        reborrow_output(&mut output),
        [rect[0] + 14.0, rect[1] + 34.0],
        protected.detail(),
        PROTECTED_TEXT_COLOR,
        true,
        bounds,
    );
}

fn clamp_floor(value: f32, max: u32) -> i32 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else if value >= max as f32 {
        max as i32
    } else {
        value as i32
    }
}

fn clamp_ceil(value: f32, max: u32) -> i32 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else if value >= max as f32 {
        max as i32
    } else {
        let base = value as i32;
        if (base as f32) < value && base < max as i32 {
            base + 1
        } else {
            base
        }
    }
}

pub(crate) fn rect_bounds(rect: [f32; 4]) -> Option<(i32, i32, i32, i32)> {
    if !rect[0].is_finite()
        || !rect[1].is_finite()
        || !rect[2].is_finite()
        || !rect[3].is_finite()
        || rect[2] <= 0.0
        || rect[3] <= 0.0
    {
        return None;
    }
    let x0 = clamp_floor(rect[0], RASTER_WIDTH);
    let y0 = clamp_floor(rect[1], RASTER_HEIGHT);
    let x1 = clamp_ceil(rect[0] + rect[2], RASTER_WIDTH);
    let y1 = clamp_ceil(rect[1] + rect[3], RASTER_HEIGHT);
    if x1 <= x0 || y1 <= y0 {
        None
    } else {
        Some((x0, y0, x1, y1))
    }
}

fn in_rect(x: i32, y: i32, bounds: (i32, i32, i32, i32)) -> bool {
    x >= bounds.0 && x < bounds.2 && y >= bounds.1 && y < bounds.3
}

fn fill_rect(
    pixels: &mut FrameBuffer,
    rect: [f32; 4],
    color: Color,
    allow_protected: bool,
    protected_bounds: (i32, i32, i32, i32),
) {
    let Some((x0, y0, x1, y1)) = rect_bounds(rect) else {
        return;
    };
    let width = pixels.width as i32;
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            if allow_protected || !in_rect(x, y, protected_bounds) {
                write_pixel(pixels, x, y, width, color);
            }
            x += 1;
        }
        y += 1;
    }
}

fn border_rect(
    pixels: &mut FrameBuffer,
    rect: [f32; 4],
    color: Color,
    thickness: u8,
    allow_protected: bool,
    protected_bounds: (i32, i32, i32, i32),
) {
    let Some((x0, y0, x1, y1)) = rect_bounds(rect) else {
        return;
    };
    let t = if thickness == 0 {
        1
    } else {
        i32::from(thickness)
    };
    let width = pixels.width as i32;
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            let edge = x < x0 + t || x >= x1 - t || y < y0 + t || y >= y1 - t;
            if edge && (allow_protected || !in_rect(x, y, protected_bounds)) {
                write_pixel(pixels, x, y, width, color);
            }
            x += 1;
        }
        y += 1;
    }
}

fn image_color(pattern: ImagePattern, local_x: i32, local_y: i32) -> Color {
    match pattern {
        ImagePattern::GrantBadge => {
            let checker = ((local_x / 4) + (local_y / 4)) % 2 == 0;
            if checker {
                Color::rgb(58, 110, 88)
            } else {
                Color::rgb(44, 86, 70)
            }
        }
    }
}

fn draw_image(
    pixels: &mut FrameBuffer,
    image_mask: &mut [u8],
    rect: [f32; 4],
    pattern: ImagePattern,
    protected_bounds: (i32, i32, i32, i32),
) {
    let Some((x0, y0, x1, y1)) = rect_bounds(rect) else {
        return;
    };
    let width = pixels.width as i32;
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            if !in_rect(x, y, protected_bounds) {
                let color = image_color(pattern, x - x0, y - y0);
                write_pixel(pixels, x, y, width, color);
                let index = y as usize * pixels.width as usize + x as usize;
                if let Some(mask) = image_mask.get_mut(index) {
                    *mask = 1;
                }
            }
            x += 1;
        }
        y += 1;
    }
}

fn reborrow_output<'a>(
    output: &'a mut Option<(&mut [u8], &mut Vec<TextRun>)>,
) -> Option<(&'a mut [u8], &'a mut Vec<TextRun>)> {
    match output {
        Some((mask, runs)) => Some((&mut **mask, &mut **runs)),
        None => None,
    }
}

fn draw_text(
    pixels: &mut FrameBuffer,
    mut output: Option<(&mut [u8], &mut Vec<TextRun>)>,
    origin: [f32; 2],
    text: &str,
    color: Color,
    allow_protected: bool,
    protected_bounds: (i32, i32, i32, i32),
) -> u32 {
    let origin_x = clamp_signed(origin[0]);
    let origin_y = clamp_signed(origin[1]);
    let pixel_width = pixels.width as i32;
    let width = i64::from(pixel_width);
    let height = i64::from(pixels.height);
    let mut cursor_x = i64::from(origin_x);
    let mut coverage = 0u32;
    let mut glyph_count = 0i32;
    for ch in text.chars() {
        let rows = glyph_rows(ch);
        let mut row_index = 0usize;
        while row_index < 5 {
            let row = rows[row_index];
            let mut column = 0usize;
            while column < 3 {
                let bit = (row >> (2 - column)) & 1;
                if bit != 0 {
                    let x = cursor_x + column as i64;
                    let y = i64::from(origin_y) + row_index as i64;
                    if x >= 0
                        && x < width
                        && y >= 0
                        && y < height
                        && (allow_protected || !in_rect(x as i32, y as i32, protected_bounds))
                    {
                        let x = x as i32;
                        let y = y as i32;
                        write_pixel(pixels, x, y, pixel_width, color);
                        if let Some((mask, _)) = output.as_mut() {
                            let index = y as usize * pixels.width as usize + x as usize;
                            if let Some(slot) = (*mask).get_mut(index) {
                                *slot = 1;
                            }
                        }
                        coverage = coverage.saturating_add(1);
                    }
                }
                column += 1;
            }
            row_index += 1;
        }
        cursor_x += 4;
        glyph_count += 1;
    }
    if let Some((_, runs)) = output.as_mut() {
        let run_width = if glyph_count == 0 {
            0
        } else {
            glyph_count * 4 - 1
        };
        runs.push(TextRun {
            text: String::from(text),
            origin: [origin_x, origin_y],
            bounds: [origin_x, origin_y, run_width, 5],
            coverage_pixels: coverage,
        });
    }
    coverage
}

fn clamp_signed(value: f32) -> i32 {
    if !value.is_finite() {
        0
    } else if value <= i32::MIN as f32 {
        i32::MIN
    } else if value >= i32::MAX as f32 {
        i32::MAX
    } else {
        value as i32
    }
}

fn write_pixel(pixels: &mut FrameBuffer, x: i32, y: i32, width: i32, color: Color) {
    if x < 0 || y < 0 || x >= width || y >= pixels.height as i32 {
        return;
    }
    let index = (y as usize * pixels.width as usize + x as usize) * 4;
    if index + 4 <= pixels.pixels.len() {
        pixels.pixels[index] = color.b;
        pixels.pixels[index + 1] = color.g;
        pixels.pixels[index + 2] = color.r;
        pixels.pixels[index + 3] = color.a;
    }
}

fn glyph_rows(raw: char) -> [u8; 5] {
    let ch = raw.to_ascii_uppercase();
    match ch {
        'A' => [0b010, 0b101, 0b111, 0b101, 0b101],
        'B' => [0b110, 0b101, 0b110, 0b101, 0b110],
        'C' => [0b011, 0b100, 0b100, 0b100, 0b011],
        'D' => [0b110, 0b101, 0b101, 0b101, 0b110],
        'E' => [0b111, 0b100, 0b110, 0b100, 0b111],
        'F' => [0b111, 0b100, 0b110, 0b100, 0b100],
        'G' => [0b011, 0b100, 0b101, 0b101, 0b011],
        'H' => [0b101, 0b101, 0b111, 0b101, 0b101],
        'I' => [0b111, 0b010, 0b010, 0b010, 0b111],
        'J' => [0b001, 0b001, 0b001, 0b101, 0b010],
        'K' => [0b101, 0b101, 0b110, 0b101, 0b101],
        'L' => [0b100, 0b100, 0b100, 0b100, 0b111],
        'M' => [0b101, 0b111, 0b101, 0b101, 0b101],
        'N' => [0b101, 0b111, 0b111, 0b101, 0b101],
        'O' => [0b010, 0b101, 0b101, 0b101, 0b010],
        'P' => [0b110, 0b101, 0b110, 0b100, 0b100],
        'Q' => [0b010, 0b101, 0b101, 0b111, 0b011],
        'R' => [0b110, 0b101, 0b110, 0b101, 0b101],
        'S' => [0b011, 0b100, 0b010, 0b001, 0b110],
        'T' => [0b111, 0b010, 0b010, 0b010, 0b010],
        'U' => [0b101, 0b101, 0b101, 0b101, 0b111],
        'V' => [0b101, 0b101, 0b101, 0b101, 0b010],
        'W' => [0b101, 0b101, 0b101, 0b111, 0b101],
        'X' => [0b101, 0b101, 0b010, 0b101, 0b101],
        'Y' => [0b101, 0b101, 0b010, 0b010, 0b010],
        'Z' => [0b111, 0b001, 0b010, 0b100, 0b111],
        '0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        '1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        '2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        '3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        '4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        '5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        '6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        '7' => [0b111, 0b001, 0b010, 0b010, 0b010],
        '8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        '9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        ':' => [0b000, 0b010, 0b000, 0b010, 0b000],
        '.' => [0b000, 0b000, 0b000, 0b000, 0b010],
        ',' => [0b000, 0b000, 0b000, 0b010, 0b100],
        '-' => [0b000, 0b000, 0b111, 0b000, 0b000],
        '_' => [0b000, 0b000, 0b000, 0b000, 0b111],
        '/' => [0b001, 0b001, 0b010, 0b100, 0b100],
        '|' => [0b010, 0b010, 0b010, 0b010, 0b010],
        '!' => [0b010, 0b010, 0b010, 0b000, 0b010],
        '?' => [0b111, 0b001, 0b010, 0b000, 0b010],
        '(' => [0b001, 0b010, 0b010, 0b010, 0b001],
        ')' => [0b100, 0b010, 0b010, 0b010, 0b100],
        '\'' => [0b010, 0b010, 0b000, 0b000, 0b000],
        '"' => [0b101, 0b101, 0b000, 0b000, 0b000],
        '=' => [0b000, 0b111, 0b000, 0b111, 0b000],
        '+' => [0b000, 0b010, 0b111, 0b010, 0b000],
        ' ' => [0b000, 0b000, 0b000, 0b000, 0b000],
        _ => [0b111, 0b101, 0b101, 0b101, 0b111],
    }
}
