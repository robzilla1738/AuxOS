use core::fmt;

use rune::Runtime;
use rune::render::cpu_boot::{CpuPainter, NeedsGpu, Scene, Target, attach_text};
use rune_text::{FontConfig, FontSmoothing, TextSystem};

use crate::inspector::MAX_PAINT_INSTANCES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuSurfaceFrame {
    pub width: u32,
    pub height: u32,
    pub rgba8: Vec<u8>,
    pub instance_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RasterError {
    InvalidDimensions { width: u32, height: u32 },
    PaintLimitExceeded { count: usize, limit: usize },
    RequiresGpu(&'static str),
    PngEncode(String),
}

impl fmt::Display for RasterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid CPU surface dimensions {width}x{height}")
            }
            Self::PaintLimitExceeded { count, limit } => {
                write!(f, "paint list length {count} exceeded bound {limit}")
            }
            Self::RequiresGpu(reason) => {
                write!(f, "CPU rasterization refused GPU-only feature: {reason}")
            }
            Self::PngEncode(msg) => write!(f, "PNG encode failed: {msg}"),
        }
    }
}

impl std::error::Error for RasterError {}

pub fn build_isolated_text_system() -> TextSystem {
    TextSystem::with_config(
        FontConfig::new()
            .families("Inter", "Inter")
            .bundled_fonts(true)
            .system_fonts(false),
    )
}

pub fn rasterize_runtime_cpu<S: 'static>(
    rt: &mut Runtime<S>,
    painter: &mut CpuPainter,
) -> Result<CpuSurfaceFrame, RasterError> {
    let (logical_w, logical_h) = rt.viewport();
    let scale = rt.window_scale();
    let width = (logical_w * scale).round().max(0.0) as u32;
    let height = (logical_h * scale).round().max(0.0) as u32;
    let byte_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .filter(|&len| len > 0)
        .ok_or(RasterError::InvalidDimensions { width, height })?;

    let clear = rt.clear_color();
    let bufs = rt.paint_buffers_mut();
    let instance_count = bufs.instances.len();
    if instance_count > MAX_PAINT_INSTANCES {
        return Err(RasterError::PaintLimitExceeded {
            count: instance_count,
            limit: MAX_PAINT_INSTANCES,
        });
    }

    attach_text(bufs.atlas);
    if bufs.atlas.has_pending_fills() {
        let _fill_report = painter.fill_masks(bufs.atlas);
    }

    let scene = Scene::new(
        bufs.instances,
        bufs.atlas,
        bufs.images,
        (width, height),
        clear,
    )
    .lcd(false)
    .srgb_blend(true)
    .font_smoothing(FontSmoothing::Windfoil);

    let mut bgra = vec![0u8; byte_len];
    painter.forget();
    let _painted = painter
        .paint(&scene, &mut Target::new(&mut bgra, width, height))
        .map_err(|why: NeedsGpu| RasterError::RequiresGpu(why.name()))?;

    let rgba8 = premul_bgra_to_straight_rgba(&bgra);
    Ok(CpuSurfaceFrame {
        width,
        height,
        rgba8,
        instance_count,
    })
}

pub fn encode_ppm(width: u32, height: u32, rgba8: &[u8]) -> Result<Vec<u8>, RasterError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(RasterError::InvalidDimensions { width, height })?;
    if rgba8.len() != expected {
        return Err(RasterError::InvalidDimensions { width, height });
    }

    let header = format!("P6\n{width} {height}\n255\n");
    let mut out = Vec::with_capacity(header.len() + (width as usize * height as usize * 3));
    out.extend_from_slice(header.as_bytes());
    for &[r, g, b, _] in rgba8.as_chunks::<4>().0 {
        out.extend_from_slice(&[r, g, b]);
    }
    Ok(out)
}

pub fn encode_png(width: u32, height: u32, rgba8: &[u8]) -> Result<Vec<u8>, RasterError> {
    rune::encode_png_rgba8(width, height, rgba8)
        .map_err(|err| RasterError::PngEncode(err.to_string()))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    rune_sha::sha256(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn premul_bgra_to_straight_rgba(bgra: &[u8]) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(bgra.len());
    for &[b, g, r, a] in bgra.as_chunks::<4>().0 {
        if a == 0 {
            rgba.extend_from_slice(&[0, 0, 0, 0]);
        } else if a == 255 {
            rgba.extend_from_slice(&[r, g, b, 255]);
        } else {
            let unpremul = |c: u8| -> u8 {
                let scaled = (u32::from(c) * 255 + u32::from(a) / 2) / u32::from(a);
                scaled.min(255) as u8
            };
            rgba.extend_from_slice(&[unpremul(r), unpremul(g), unpremul(b), a]);
        }
    }
    rgba
}
