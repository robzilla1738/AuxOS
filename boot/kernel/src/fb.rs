//! Read-only UEFI GOP linear framebuffer presentation for the VM desktop preview.
//!
//! The kernel owns the framebuffer; unprivileged userspace submits a bounded contiguous
//! contiguous BGRA8 frame through `SYS_PRESENT`, and the kernel scales/copies it into the
//! UEFI-provided linear framebuffer. No physical architected display driver is claimed.

use auxos_boot_handoff::{FramebufferInfo, PixelFormat};

use crate::memory;
use crate::process::SysError;
use crate::sync::SpinLock;
use crate::uaccess;

const MAX_SOURCE_WIDTH: u32 = 1024;
const MAX_SOURCE_HEIGHT: u32 = 768;
const MAX_ROW_BYTES: usize = (MAX_SOURCE_WIDTH as usize) * 4;

#[derive(Debug, Clone, Copy)]
struct FbState {
    base_phys: u64,
    width: u32,
    height: u32,
    stride_pixels: u32,
    format: Option<PixelFormat>,
    active: bool,
}

static FB: SpinLock<FbState> = SpinLock::new(FbState {
    base_phys: 0,
    width: 0,
    height: 0,
    stride_pixels: 0,
    format: None,
    active: false,
});

fn pack_pixel(format: PixelFormat, b: u8, g: u8, r: u8) -> u32 {
    match format {
        PixelFormat::Bgr888 => u32::from_le_bytes([b, g, r, 0xFF]),
        PixelFormat::Rgb888 => u32::from_le_bytes([r, g, b, 0xFF]),
        PixelFormat::None => 0,
    }
}

/// Validate and record the UEFI GOP framebuffer descriptor from the boot handoff.
pub(crate) fn init(info: FramebufferInfo) -> Result<(), &'static str> {
    let format = info.pixel_format().map_err(|_| "fb_format")?;
    if format == PixelFormat::None || info.base == 0 || info.width == 0 || info.height == 0 {
        return Err("fb_invalid_desc");
    }
    if info.base & 3 != 0 {
        return Err("fb_unaligned");
    }
    if info.stride_pixels < info.width {
        return Err("fb_invalid_stride");
    }
    let required = (info.stride_pixels as u64)
        .checked_mul(info.height as u64)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or("fb_overflow")?;
    if info.size < required {
        return Err("fb_size_small");
    }
    let end = info.base.checked_add(required).ok_or("fb_overflow")?;
    // The kernel's 4 GiB direct map covers this range; larger BARs need a dedicated mapping
    // and are rejected rather than guessed at.
    if info.base >= memory::MAX_PHYS_BYTES || end > memory::MAX_PHYS_BYTES {
        return Err("fb_above_direct_map");
    }
    let mut state = FB.lock();
    *state = FbState {
        base_phys: info.base,
        width: info.width,
        height: info.height,
        stride_pixels: info.stride_pixels,
        format: Some(format),
        active: true,
    };
    Ok(())
}

/// Fill the whole framebuffer with the VM preview dark background color.
pub(crate) fn clear() -> Result<(), &'static str> {
    let state = *FB.lock();
    let Some(format) = state.format else {
        return Err("fb_uninitialized");
    };
    if !state.active {
        return Err("fb_uninitialized");
    }
    let pixel = pack_pixel(format, 0x14, 0x0B, 0x10);
    let base = memory::phys_to_virt(state.base_phys) as *mut u32;
    let total = (state.stride_pixels as usize)
        .checked_mul(state.height as usize)
        .ok_or("fb_overflow")?;
    for index in 0..total {
        // SAFETY: `base` is the direct-map alias of the validated linear framebuffer and
        // `index < stride_pixels * height`, inside the required-byte range checked in `init`.
        unsafe {
            core::ptr::write_volatile(base.add(index), pixel);
        }
    }
    Ok(())
}

/// Scale-fit and present a contiguous BGRA8 source frame into the UEFI framebuffer.
pub(crate) fn present_bgra(
    pml4: u64,
    source_ptr: u64,
    source_width: u32,
    source_height: u32,
) -> Result<(), SysError> {
    if source_ptr == 0
        || source_width == 0
        || source_height == 0
        || source_width > MAX_SOURCE_WIDTH
        || source_height > MAX_SOURCE_HEIGHT
    {
        return Err(SysError::InvalidArgument);
    }
    let state = *FB.lock();
    let Some(format) = state.format else {
        return Err(SysError::InvalidArgument);
    };
    if !state.active {
        return Err(SysError::InvalidArgument);
    }

    let fb_w = state.width as u64;
    let fb_h = state.height as u64;
    let src_w = source_width as u64;
    let src_h = source_height as u64;
    let (draw_w, draw_h) = if fb_w * src_h <= fb_h * src_w {
        (fb_w, (fb_w * src_h) / src_w)
    } else {
        ((fb_h * src_w) / src_h, fb_h)
    };
    if draw_w == 0 || draw_h == 0 {
        return Err(SysError::InvalidArgument);
    }
    let offset_x = (fb_w - draw_w) / 2;
    let offset_y = (fb_h - draw_h) / 2;
    let base = memory::phys_to_virt(state.base_phys) as *mut u32;
    let row_bytes = (source_width as usize) * 4;
    let mut row = [0u8; MAX_ROW_BYTES];
    let src_row_stride = (source_width as u64)
        .checked_mul(4)
        .ok_or(SysError::InvalidArgument)?;

    let mut sy = 0u32;
    while sy < source_height {
        let row_offset = (sy as u64)
            .checked_mul(src_row_stride)
            .ok_or(SysError::InvalidArgument)?;
        let src = source_ptr
            .checked_add(row_offset)
            .ok_or(SysError::BadPointer)?;
        uaccess::copy_from_user(pml4, &mut row[..row_bytes], src)?;

        let dy_start = offset_y + ((sy as u64) * draw_h) / src_h;
        let dy_end = offset_y + (((sy as u64) + 1) * draw_h) / src_h;
        let mut dy = dy_start;
        while dy < dy_end {
            let mut dx = 0u64;
            while dx < draw_w {
                let sx = ((dx * src_w) / draw_w) as usize;
                let px = sx * 4;
                let pixel = pack_pixel(format, row[px], row[px + 1], row[px + 2]);
                let dest_index = ((dy as usize) * (state.stride_pixels as usize))
                    + (offset_x as usize)
                    + (dx as usize);
                // SAFETY: `dest_index` stays below `stride_pixels * height` because
                // `dy < offset_y + draw_h <= height` and `dx < draw_w <= width - offset_x`.
                unsafe {
                    core::ptr::write_volatile(base.add(dest_index), pixel);
                }
                dx += 1;
            }
            dy += 1;
        }
        sy += 1;
    }
    Ok(())
}
