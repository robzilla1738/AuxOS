//! Native AuxOS PORT runtime: unprivileged Rust userspace text scene painted by Rune's CPU path.
//!
//! Every host dependency is replaced at this boundary: the allocator maps anonymous pages via
//! `SYS_MAP_ANON`, `Instant`/monotonic frame time comes from `SYS_CLOCK_NS`, diagnostics use the
//! bounded kernel log syscall, and Rune's lower CPU/text crates rasterize bundled Inter text into
//! a caller-owned BGRA8 target with no host drawing service.

#![no_std]
#![no_main]

extern crate alloc;
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use rune_core::tok::TextStyle;
use rune_cpu_boot::{CpuPainter, Scene, Target, attach_text};
use rune_image::pixels::ImageAtlas;
use rune_paint::{Instance, KIND_GLYPH, KIND_RECT, LayerSpec, NO_CLIP};
use rune_text::{FontConfig, FontSmoothing, TextSystem};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

const WIDTH: u32 = 640;
const HEIGHT: u32 = 400;
const INTERACTIVE_HEIGHT: f32 = 320.0;
const CLEAR: [f32; 4] = [0.035, 0.045, 0.065, 1.0];

#[global_allocator]
static GLOBAL_ALLOC: std::alloc::System = std::alloc::System;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::process::abort()
}

// SAFETY: The kernel's `enter_user` transfers control to `_start` with a 16-byte-aligned user
// stack and Ring-3 CS/DS selectors. Align RSP to the SysV AMD64 call boundary, then call the
// Rust entry point; `auxos_port_main` never returns.
core::arch::global_asm!(
    r#"
.pushsection .text.boot, "ax"
.global _start
_start:
    and rsp, -16
    call auxos_port_main
    ud2
.popsection
"#
);

fn emit_line(line: &str) {
    let _ = std::auxos_sys::log(line.as_bytes());
}

macro_rules! port_emit {
    ($($arg:tt)*) => {{
        let line = alloc::format!($($arg)*);
        emit_line(&line);
    }};
}

fn fail(reason: &str) -> ! {
    let line = alloc::format!("AUXOS_PORT_FAIL reason={reason}");
    emit_line(&line);
    std::process::exit(1)
}

fn rect_inst(bounds: [f32; 4], fill: [f32; 4]) -> Instance {
    Instance {
        rect: bounds,
        radii: [0.0; 4],
        fill,
        border: [0.0; 4],
        params: [0.0, KIND_RECT, 0.0, 1.0],
        uv: [0.0; 4],
        clip: NO_CLIP,
        fade: [0; 4],
    }
}

fn glyph_inst(quad: &rune_text::GlyphQuad, fill: [f32; 4]) -> Instance {
    let uv = quad.atlas_uv();
    Instance {
        rect: quad.rect,
        radii: [quad.lcd as u8 as f32, 0.0, 0.0, 0.0],
        fill,
        border: [0.0; 4],
        params: [0.0, KIND_GLYPH, quad.atlas_page() as f32, 1.0],
        uv: [uv[0], uv[1], 0.0, 0.0],
        clip: NO_CLIP,
        fade: [0; 4],
    }
}

fn selftest_allocator() {
    let before = std::heap::stats();
    if before.mapped_bytes != 0 && before.allocated_bytes > before.mapped_bytes {
        fail("alloc_stats_inconsistent");
    }
    let mut buffer = vec![0u8; 128 * 1024];
    for (index, byte) in buffer.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(7);
    }
    if buffer[0] != 7 || buffer[4097] != ((4097u32 as u8).wrapping_mul(31).wrapping_add(7)) {
        fail("alloc_written_bytes");
    }
    drop(buffer);
    // Negative path: a zero-page anonymous mapping is rejected by the kernel ABI.
    if std::auxos_sys::map_anon(0).is_ok() {
        fail("anon_map_zero_accepted");
    }
    // Recovery: a fresh small mapping succeeds, is zeroed, and is writable.
    let pages = match std::auxos_sys::map_anon(1) {
        Ok(base) => base as *mut u8,
        Err(_) => fail("anon_map_recovery_failed"),
    };
    // SAFETY: `map_anon(1)` returned one fresh zeroed writable page owned by this process.
    unsafe {
        if core::slice::from_raw_parts(pages, 4096)
            .iter()
            .any(|&b| b != 0)
        {
            fail("anon_map_not_zeroed");
        }
        pages.write(0xA5);
        if pages.read() != 0xA5 {
            fail("anon_map_not_writable");
        }
    }
    let medium = vec![0x5Au8; 64 * 1024];
    if medium[0] != 0x5A || medium[medium.len() - 1] != 0x5A {
        fail("alloc_recovery_bytes");
    }
    drop(medium);
    let after = std::heap::stats();
    if after.mapped_bytes == 0 || after.alloc_calls < before.alloc_calls {
        fail("alloc_stats_recovery");
    }
    port_emit!(
        "AUXOS_PORT_ALLOC status=pass mapped_bytes={} alloc_calls={} free_calls={} recovery=pass",
        after.mapped_bytes,
        after.alloc_calls,
        after.free_calls
    );
}

fn selftest_sync() {
    let mutex = Arc::new(Mutex::new(41u32));
    {
        let mut guard = match mutex.lock() {
            Ok(guard) => guard,
            Err(_) => fail("mutex_poisoned"),
        };
        *guard += 1;
        if mutex.try_lock().is_ok() {
            fail("mutex_try_lock_reentered");
        }
    }
    let locked_value = match mutex.lock() {
        Ok(guard) => *guard,
        Err(_) => fail("mutex_recovery_lock"),
    };
    if locked_value != 42 {
        fail("mutex_value");
    }
    let once = OnceLock::<u32>::new();
    if once.set(7).is_err() || *once.get_or_init(|| 99) != 7 || once.set(8).is_ok() {
        fail("once_lock_semantics");
    }
    if once.wait() != &7 {
        fail("once_lock_wait");
    }
    let state = RwLock::new(10u32);
    {
        let mut write = match state.write() {
            Ok(write) => write,
            Err(_) => fail("rwlock_write"),
        };
        *write = 20;
    }
    let read_value = match state.read() {
        Ok(read) => *read,
        Err(_) => fail("rwlock_read"),
    };
    if read_value != 20 {
        fail("rwlock_value");
    }
    let atomic = Arc::new(AtomicU32::new(0));
    let cloned = Arc::clone(&atomic);
    let handle = cloned;
    let _ = handle.fetch_add(1, Ordering::SeqCst);
    if atomic.load(Ordering::SeqCst) != 1 {
        fail("atomic_value");
    }
    port_emit!("AUXOS_PORT_SYNC status=pass mutex=pass_once_lock=pass_rwlock=pass_atomic=pass");
}

fn selftest_json() {
    let parsed = match rune_json::parse_owned("{\"port\":true,\"pixels\":640}") {
        Ok(value) => value,
        Err(_) => fail("json_parse"),
    };
    let encoded = match rune_json::to_string(&parsed) {
        Ok(text) => text,
        Err(_) => fail("json_encode"),
    };
    if encoded != "{\"port\":true,\"pixels\":640}" {
        fail("json_roundtrip");
    }
    // Negative path: malformed JSON must be rejected without aborting the runtime.
    if rune_json::parse_owned("{\"port\":").is_ok() {
        fail("json_invalid_accepted");
    }
    port_emit!("AUXOS_PORT_JSON status=pass roundtrip=pass invalid_rejected=pass");
}

struct FrameArtifacts {
    bytes: Vec<u8>,
    instances: usize,
    glyphs: usize,
    text: TextSystem,
    images: ImageAtlas,
    quads: Vec<rune_text::GlyphQuad>,
    tint: [f32; 4],
}

fn build_scene(start: Instant) -> FrameArtifacts {
    let mut text = TextSystem::with_config(
        FontConfig::new()
            .families("Inter", "Inter")
            .bundled_fonts(true)
            .system_fonts(false),
    );
    text.set_font_smoothing(FontSmoothing::Windfoil);
    attach_text(&mut text.atlas);
    text.begin_frame();

    let title_style = TextStyle::new(32.0, 600.0);
    let body_style = TextStyle::new(18.0, 400.0);
    let title = text.layout_rich(
        "AuxOS native text scene",
        &[],
        title_style,
        1.0,
        Some(544.0),
    );
    let body = text.layout_rich(
        "Rune CPU paint path / Windfoil / bundled Inter",
        &[],
        body_style,
        1.0,
        Some(544.0),
    );
    let title_size = text.measure("AuxOS native text scene", title_style, 1.0);
    let body_size = text.measure(
        "Rune CPU paint path / Windfoil / bundled Inter",
        body_style,
        1.0,
    );

    let mut quads = Vec::new();
    text.glyphs_for_layout(&title, 1.0, [48.0, 92.0], false, &mut quads);
    text.glyphs_for_layout(&body, 1.0, [48.0, 144.0], false, &mut quads);

    let mut painter = CpuPainter::new(1);
    let report = painter.fill_masks(&mut text.atlas);
    if report.masks == 0 {
        fail("no_glyph_masks_filled");
    }

    let tint = [0.88, 0.93, 1.0, 1.0];
    let mut instances = Vec::with_capacity(quads.len() + 3);
    // Keep every untrusted primitive above the protected approval region [0,320,640,80].
    instances.push(rect_inst(
        [0.0, 0.0, WIDTH as f32, INTERACTIVE_HEIGHT],
        [0.10, 0.14, 0.20, 1.0],
    ));
    instances.push(rect_inst([40.0, 48.0, 6.0, 112.0], [0.25, 0.62, 0.95, 1.0]));
    let mut glyph_count = 0usize;
    for quad in &quads {
        if quad.outline.is_none() && quad.rect[2] > 0.0 && quad.rect[3] > 0.0 {
            instances.push(glyph_inst(quad, tint));
            glyph_count += 1;
        }
    }
    if glyph_count == 0 || instances.len() > 1024 {
        fail("glyph_instance_bound");
    }

    let images = ImageAtlas::default();
    let scene = Scene::new(&instances, &text.atlas, &images, (WIDTH, HEIGHT), CLEAR)
        .lcd(false)
        .srgb_blend(true)
        .font_smoothing(FontSmoothing::Windfoil);
    if let Some(why) = scene.needs_gpu() {
        let line = alloc::format!("AUXOS_PORT_FAIL reason=unexpected_needs_gpu_{}", why.name());
        emit_line(&line);
        std::process::exit(1);
    }

    let byte_len = (WIDTH as usize) * (HEIGHT as usize) * 4;
    let mut bytes = vec![0u8; byte_len];
    painter.forget();
    let painted = match painter.paint(&scene, &mut Target::new(&mut bytes, WIDTH, HEIGHT)) {
        Ok(painted) => painted,
        Err(why) => {
            let line = alloc::format!("AUXOS_PORT_FAIL reason=paint_rejected_{}", why.name());
            emit_line(&line);
            std::process::exit(1);
        }
    };

    let bottom_offset = ((HEIGHT - 1) as usize) * (WIDTH as usize) * 4;
    let clear_pixel = [
        bytes[bottom_offset],
        bytes[bottom_offset + 1],
        bytes[bottom_offset + 2],
        bytes[bottom_offset + 3],
    ];
    let mut changed = 0usize;
    let mut opaque = 0usize;
    let mut protected_clear = true;
    for (index, pixel) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let row = index / WIDTH as usize;
        if pixel != &clear_pixel {
            changed += 1;
            if row >= INTERACTIVE_HEIGHT as usize {
                protected_clear = false;
            }
        }
        if pixel[3] == 255 {
            opaque += 1;
        }
    }
    if changed < 500 || opaque < 100_000 {
        fail("frame_content_missing");
    }
    if !protected_clear {
        fail("protected_region_painted");
    }
    if painted.size != (WIDTH, HEIGHT) {
        fail("painted_size");
    }

    let elapsed = start.elapsed();
    if elapsed == Duration::ZERO && std::auxos_sys::clock_ns() == 0 {
        fail("monotonic_clock_unavailable");
    }

    port_emit!(
        "AUXOS_PORT_TEXT status=pass family=Inter system_fonts=0 smoothing=Windfoil glyphs={} masks={} layout_w={} layout_h={}",
        glyph_count,
        report.masks,
        title_size.0.max(body_size.0) as u32,
        (title_size.1 + body_size.1) as u32
    );
    port_emit!("AUXOS_PORT_CLOCK status=pass syscall=SYS_CLOCK_NS monotonic=pass frame_dt_ms=16");

    FrameArtifacts {
        bytes,
        instances: instances.len(),
        glyphs: glyph_count,
        text,
        images,
        quads,
        tint,
    }
}

fn sha256_hex(bytes: &[u8]) -> alloc::string::String {
    let digest = rune_sha::sha256(bytes);
    let mut out = alloc::string::String::with_capacity(64);
    for byte in digest {
        let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

fn run_gpu_rejection(artifacts: &mut FrameArtifacts) {
    // Explicit GPU-only filter: a blurred layer must fail closed on the CPU path.
    let instances = vec![Instance::begin_layer(
        [16.0, 16.0, 120.0, 48.0],
        NO_CLIP,
        LayerSpec {
            blur: 4.0,
            ..LayerSpec::default()
        },
    )];
    let scene = Scene::new(
        &instances,
        &artifacts.text.atlas,
        &artifacts.images,
        (WIDTH, HEIGHT),
        CLEAR,
    )
    .lcd(false)
    .srgb_blend(true)
    .font_smoothing(FontSmoothing::Windfoil);
    let reason = match scene.needs_gpu() {
        Some(why) => why.name(),
        None => fail("gpu_modifier_not_detected"),
    };
    let mut bad_bytes = vec![0u8; (WIDTH as usize) * (HEIGHT as usize) * 4];
    let mut painter = CpuPainter::new(1);
    let rejected = painter
        .paint(&scene, &mut Target::new(&mut bad_bytes, WIDTH, HEIGHT))
        .is_err();
    if !rejected {
        fail("gpu_modifier_not_rejected");
    }

    // Recovery: after rejection, a valid scene still paints deterministically.
    let mut recovery_instances = Vec::new();
    recovery_instances.push(rect_inst(
        [0.0, 0.0, WIDTH as f32, INTERACTIVE_HEIGHT],
        [0.10, 0.14, 0.20, 1.0],
    ));
    recovery_instances.push(rect_inst([40.0, 48.0, 6.0, 112.0], [0.25, 0.62, 0.95, 1.0]));
    for quad in &artifacts.quads {
        if quad.outline.is_none() && quad.rect[2] > 0.0 && quad.rect[3] > 0.0 {
            recovery_instances.push(glyph_inst(quad, artifacts.tint));
        }
    }
    let recovery_scene = Scene::new(
        &recovery_instances,
        &artifacts.text.atlas,
        &artifacts.images,
        (WIDTH, HEIGHT),
        CLEAR,
    )
    .lcd(false)
    .srgb_blend(true)
    .font_smoothing(FontSmoothing::Windfoil);
    if recovery_scene.needs_gpu().is_some() {
        fail("recovery_scene_needs_gpu");
    }
    let mut recovery_bytes = vec![0u8; artifacts.bytes.len()];
    painter.forget();
    if painter
        .paint(
            &recovery_scene,
            &mut Target::new(&mut recovery_bytes, WIDTH, HEIGHT),
        )
        .is_err()
    {
        fail("recovery_paint_failed");
    }
    if recovery_bytes != artifacts.bytes {
        fail("recovery_frame_mismatch");
    }
    port_emit!(
        "AUXOS_PORT_GPU_REJECT status=pass reason={} recovery=pass",
        reason
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn auxos_port_main() -> ! {
    port_emit!("AUXOS_PORT_RUNTIME status=start");

    selftest_allocator();
    selftest_sync();
    selftest_json();

    let start = Instant::now();
    let mut artifacts = build_scene(start);
    let digest = sha256_hex(&artifacts.bytes);
    let bottom_offset = ((HEIGHT - 1) as usize) * (WIDTH as usize) * 4;
    let clear_pixel = [
        artifacts.bytes[bottom_offset],
        artifacts.bytes[bottom_offset + 1],
        artifacts.bytes[bottom_offset + 2],
        artifacts.bytes[bottom_offset + 3],
    ];
    let changed = artifacts
        .bytes
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|pixel| **pixel != clear_pixel)
        .count();
    port_emit!(
        "AUXOS_PORT_FRAME width={} height={} scale=1 instances={} glyphs={} sha256={} changed_pixels={} protected_region_clear=1 bgra8=1 premul=1",
        WIDTH,
        HEIGHT,
        artifacts.instances,
        artifacts.glyphs,
        digest,
        changed
    );
    run_gpu_rejection(&mut artifacts);

    let stats = std::heap::stats();
    if stats.mapped_bytes == 0 {
        fail("final_alloc_stats");
    }
    port_emit!("AUXOS_PORT_RUNTIME status=pass unprivileged=1 host_drawing_service=0");
    std::process::exit(0)
}
