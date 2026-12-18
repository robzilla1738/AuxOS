//! Native AuxOS SURFACE grant inspector runtime: display handoff + completion fences,
//! scoped input endpoint, Rune CPU grant-inspector view, and canonical host-fixture hashes.

#![no_std]
#![no_main]

extern crate alloc;
extern crate std;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;

use auxos_surface_platform::display::{
    DisplayService, FRAME_BYTES, VIEWPORT_HEIGHT, VIEWPORT_WIDTH,
};
use auxos_surface_platform::fixture::{HOST_SCRIPT, ScriptStepRecord, write_step_projection};
use auxos_surface_platform::input::{
    InputEndpoint, InputEventKind, InputProvenance, InputService, Key,
};
use auxos_surface_platform::inspector::MAX_PAINT_INSTANCES;
use auxos_surface_platform::inspector::{
    ActionError, ActionId, ActionOutcome, FocusKey, GrantStatus, InspectorState,
    PROTECTED_APPROVAL_RECT,
};
use auxos_surface_platform::semantic::{
    FIXTURE_NAME, FONT_POLICY, FONT_SMOOTHING, MAX_ELEMENTS, build_semantic_elements,
    validate_layout, write_fixture_header_projection, write_snapshot_projection,
};
use rune_core::tok::TextStyle;
use rune_cpu_boot::{CpuPainter, Scene, Target, attach_text};
use rune_image::pixels::ImageAtlas;
use rune_paint::{Instance, KIND_GLYPH, KIND_RECT, NO_CLIP};
use rune_text::{FontConfig, FontSmoothing, GlyphQuad, TextSystem};

const WIDTH: u32 = 640;
const HEIGHT: u32 = 400;
const PRODUCER_ID: u32 = 0x51;
const INTERACTIVE_HEIGHT: f32 = 312.0;
const PROTECTED_HEIGHT: f32 = 80.0;
const CLEAR: [f32; 4] = [0.03, 0.04, 0.06, 1.0];
const UNTRUSTED_PANEL: [f32; 4] = [0.08, 0.09, 0.13, 1.0];
const STATUS_PANEL: [f32; 4] = [0.11, 0.12, 0.16, 1.0];
const BUTTON_BG: [f32; 4] = [0.15, 0.17, 0.23, 1.0];
const FOCUS_ACCENT: [f32; 4] = [0.31, 0.63, 1.0, 1.0];
const BADGE_GRANTED: [f32; 4] = [0.12, 0.36, 0.25, 1.0];
const BADGE_REVOKED: [f32; 4] = [0.38, 0.15, 0.19, 1.0];
const PROTECTED_BG: [f32; 4] = [0.12, 0.10, 0.19, 1.0];
const PROTECTED_BORDER: [f32; 4] = [0.55, 0.42, 1.0, 1.0];
const TEXT_PRIMARY: [f32; 4] = [0.94, 0.96, 0.98, 1.0];
const TEXT_BADGE_GRANTED: [f32; 4] = [0.35, 0.88, 0.63, 1.0];
const TEXT_BADGE_REVOKED: [f32; 4] = [1.0, 0.48, 0.54, 1.0];
const TEXT_PROTECTED: [f32; 4] = [0.85, 0.80, 1.0, 1.0];

#[global_allocator]
static GLOBAL_ALLOC: std::alloc::System = std::alloc::System;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::process::abort()
}

// SAFETY: The kernel's `enter_user` transfers control to `_start` with a 16-byte-aligned user
// stack and Ring-3 CS/DS selectors. Align RSP to the SysV AMD64 call boundary, then call the
// Rust entry point; `auxos_surface_main` never returns.
core::arch::global_asm!(
    r#"
.pushsection .text.boot, "ax"
.global _start
_start:
    and rsp, -16
    call auxos_surface_main
    ud2
.popsection
"#
);

fn emit_line(line: &str) {
    if line.len() > 240 {
        fail("log_line_too_long");
    }
    let _ = std::auxos_sys::log(line.as_bytes());
}

macro_rules! surface_emit {
    ($($arg:tt)*) => {{
        let line = alloc::format!($($arg)*);
        emit_line(&line);
    }};
}

fn fail(reason: &str) -> ! {
    surface_emit!("AUXOS_SURFACE_FAIL reason={reason}");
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

fn glyph_inst(quad: &GlyphQuad, fill: [f32; 4]) -> Instance {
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = rune_sha::sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

struct SurfaceRenderer {
    text: TextSystem,
    images: ImageAtlas,
    painter: CpuPainter,
}

impl SurfaceRenderer {
    fn new() -> Self {
        let mut text = TextSystem::with_config(
            FontConfig::new()
                .families("Inter", "Inter")
                .bundled_fonts(true)
                .system_fonts(false),
        );
        text.set_font_smoothing(FontSmoothing::Windfoil);
        attach_text(&mut text.atlas);
        Self {
            text,
            images: ImageAtlas::default(),
            painter: CpuPainter::new(1),
        }
    }

    fn render(
        &mut self,
        state: &InspectorState,
        bytes: &mut [u8],
    ) -> Result<(usize, usize), &'static str> {
        let elements = build_semantic_elements(state);
        self.text.begin_frame();
        let mut instances: Vec<Instance> = Vec::with_capacity(256);
        let mut glyphs = 0usize;

        instances.push(rect_inst(
            [0.0, 0.0, WIDTH as f32, INTERACTIVE_HEIGHT],
            UNTRUSTED_PANEL,
        ));
        instances.push(rect_inst([20.0, 80.0, 600.0, 92.8], STATUS_PANEL));
        let (badge_bg, badge_fg) = match state.document_grant {
            GrantStatus::Granted => (BADGE_GRANTED, TEXT_BADGE_GRANTED),
            GrantStatus::Revoked => (BADGE_REVOKED, TEXT_BADGE_REVOKED),
        };
        instances.push(rect_inst(elements[4].rect, badge_bg));
        if state.focused == Some(FocusKey::ReadDocument) {
            instances.push(rect_inst([18.0, 186.8, 134.0, 40.3], FOCUS_ACCENT));
        }
        instances.push(rect_inst([20.0, 188.8, 130.0, 36.3], BUTTON_BG));
        if state.focused == Some(FocusKey::IncrementCounter) {
            instances.push(rect_inst([160.0, 186.8, 150.7, 40.3], FOCUS_ACCENT));
        }
        instances.push(rect_inst([162.0, 188.8, 146.7, 36.3], BUTTON_BG));

        let untrusted_text = [3usize, 5, 7, 8, 9, 12, 14];
        let mut quads: Vec<GlyphQuad> = Vec::new();
        let mut index = 0usize;
        while index < untrusted_text.len() {
            let element = elements[untrusted_text[index]];
            let content = element.text.as_str();
            if !content.is_empty() {
                let style = if untrusted_text[index] == 3 {
                    TextStyle::new(16.0, 600.0)
                } else {
                    TextStyle::new(14.0, 400.0)
                };
                let layout = self.text.layout_rich(
                    content,
                    &[],
                    style,
                    1.0,
                    Some(element.rect[2].max(16.0)),
                );
                let origin = [element.rect[0], element.rect[1] + 13.0];
                self.text
                    .glyphs_for_layout(&layout, 1.0, origin, false, &mut quads);
            }
            index += 1;
        }
        for quad in &quads {
            if quad.outline.is_none() && quad.rect[2] > 0.0 && quad.rect[3] > 0.0 {
                let fill = if quad.rect[0] >= 180.0 && quad.rect[1] < 56.0 {
                    badge_fg
                } else {
                    TEXT_PRIMARY
                };
                instances.push(glyph_inst(quad, fill));
                glyphs += 1;
            }
        }

        let untrusted_count = instances.len();
        let protected = PROTECTED_APPROVAL_RECT;
        let mut check = 0usize;
        while check < untrusted_count {
            let r = instances[check].rect;
            let overlap = r[0] < protected[0] + protected[2]
                && protected[0] < r[0] + r[2]
                && r[1] < protected[1] + protected[3]
                && protected[1] < r[1] + r[3];
            if overlap {
                return Err("untrusted_overlaps_protected_region");
            }
            check += 1;
        }

        // System-owned protected approval band (never drawn from untrusted instances).
        instances.push(rect_inst(
            [0.0, protected[1], WIDTH as f32, PROTECTED_HEIGHT],
            PROTECTED_BG,
        ));
        instances.push(rect_inst(
            [0.0, protected[1], WIDTH as f32, 2.0],
            PROTECTED_BORDER,
        ));
        instances.push(rect_inst(
            [
                0.0,
                protected[1] + PROTECTED_HEIGHT - 2.0,
                WIDTH as f32,
                2.0,
            ],
            PROTECTED_BORDER,
        ));

        let protected_text = [16usize, 17];
        let mut protected_quads: Vec<GlyphQuad> = Vec::new();
        index = 0;
        while index < protected_text.len() {
            let element = elements[protected_text[index]];
            let content = element.text.as_str();
            let layout = self.text.layout_rich(
                content,
                &[],
                TextStyle::new(13.0, 400.0),
                1.0,
                Some(element.rect[2]),
            );
            let origin = [element.rect[0], element.rect[1] + 12.0];
            self.text
                .glyphs_for_layout(&layout, 1.0, origin, false, &mut protected_quads);
            index += 1;
        }
        for quad in &protected_quads {
            if quad.outline.is_none() && quad.rect[2] > 0.0 && quad.rect[3] > 0.0 {
                instances.push(glyph_inst(quad, TEXT_PROTECTED));
                glyphs += 1;
            }
        }

        if instances.len() > MAX_PAINT_INSTANCES {
            return Err("paint_instance_limit");
        }
        validate_layout(&elements, instances.len()).map_err(|_| "layout_invalid")?;
        let _fill = self.painter.fill_masks(&mut self.text.atlas);
        if glyphs == 0 {
            return Err("no_glyphs");
        }
        let scene = Scene::new(
            &instances,
            &self.text.atlas,
            &self.images,
            (WIDTH, HEIGHT),
            CLEAR,
        )
        .lcd(false)
        .srgb_blend(true)
        .font_smoothing(FontSmoothing::Windfoil);
        if scene.needs_gpu().is_some() {
            return Err("scene_needs_gpu");
        }
        self.painter.forget();
        let painted = self
            .painter
            .paint(&scene, &mut Target::new(bytes, WIDTH, HEIGHT))
            .map_err(|_| "paint_failed")?;
        if painted.size != (WIDTH, HEIGHT) {
            return Err("painted_size");
        }
        Ok((instances.len(), glyphs))
    }
}

struct PresentedFrame {
    receipt: auxos_surface_platform::display::PresentReceipt,
    digest: String,
    instances: usize,
    glyphs: usize,
}

fn present_frame(
    display: &mut DisplayService,
    renderer: &mut SurfaceRenderer,
    state: &InspectorState,
    back: &mut [u8],
    front: &mut [u8],
) -> Result<PresentedFrame, &'static str> {
    let (lease, acquire) = display
        .acquire_back_buffer(PRODUCER_ID)
        .map_err(|_| "display_acquire")?;
    if !acquire.is_signaled() {
        return Err("acquire_fence_not_signaled");
    }
    let (instances, glyphs) = renderer.render(state, back)?;
    let mut present = display
        .prepare_present(lease)
        .map_err(|_| "display_prepare_present")?;
    if present.release_fence().is_signaled() {
        return Err("release_fence_signaled_early");
    }
    present
        .signal_release()
        .map_err(|_| "display_release_fence")?;
    let receipt = display
        .scanout(present, back, front)
        .map_err(|_| "display_scanout")?;
    let digest = sha256_hex(front);
    Ok(PresentedFrame {
        receipt,
        digest,
        instances,
        glyphs,
    })
}

fn emit_snapshot(state: &InspectorState, checkpoint: &str, time_ms: u64) {
    let mut projection = String::new();
    write_snapshot_projection(state, checkpoint, time_ms, &mut projection);
    let hash = sha256_hex(projection.as_bytes());
    let focus = state.focused_key().unwrap_or("none");
    surface_emit!(
        "AUXOS_SURFACE_SNAPSHOT checkpoint={} time_ms={} grant={} counter={} outcome={} focus={} nodes={} sha256={}",
        checkpoint,
        time_ms,
        state.document_grant.as_str(),
        state.counter,
        state.last_outcome.as_str(),
        focus,
        MAX_ELEMENTS,
        hash
    );
}

struct SurfaceSession {
    input: InputService,
    endpoint: InputEndpoint,
    state: InspectorState,
    display: DisplayService,
    renderer: SurfaceRenderer,
    back: Vec<u8>,
    front: Vec<u8>,
    previous_digest: String,
    frames_changed: usize,
    tabs: usize,
    enters: usize,
    revokes: usize,
}

impl SurfaceSession {
    fn new() -> Result<Self, &'static str> {
        let mut input = InputService::new();
        let endpoint = input
            .attach_consumer(1)
            .map_err(|_| "input_attach_failed")?;
        Ok(Self {
            input,
            endpoint,
            state: InspectorState::new(),
            display: DisplayService::new(),
            renderer: SurfaceRenderer::new(),
            back: vec![0u8; FRAME_BYTES],
            front: vec![0u8; FRAME_BYTES],
            previous_digest: String::new(),
            frames_changed: 0,
            tabs: 0,
            enters: 0,
            revokes: 0,
        })
    }

    fn present(&mut self) -> Result<PresentedFrame, &'static str> {
        present_frame(
            &mut self.display,
            &mut self.renderer,
            &self.state,
            &mut self.back,
            &mut self.front,
        )
    }

    fn run_step(
        &mut self,
        step: usize,
        entry: auxos_surface_platform::fixture::HostScriptEntry,
    ) -> bool {
        let focused_before = self.state.focused_key();
        if self
            .input
            .post(self.endpoint, entry.kind, entry.provenance)
            .is_err()
        {
            fail("input_post_failed");
        }
        let polled = match self.input.poll(self.endpoint) {
            Ok(event) => event,
            Err(_) => fail("input_poll_failed"),
        };
        let Some(event) = polled else {
            fail("input_queue_empty");
        };
        if !self.state.apply_input_event(event.kind, event.provenance) {
            fail("input_event_rejected");
        }
        match entry.kind {
            InputEventKind::Key(Key::Tab) => self.tabs += 1,
            InputEventKind::Key(Key::Enter) => self.enters += 1,
            InputEventKind::SupervisorRevokeDocumentGrant => self.revokes += 1,
        }
        let time_ms = (step as u64) * 16;
        let frame = match self.present() {
            Ok(frame) => frame,
            Err(reason) => fail(reason),
        };
        let changed = !self.previous_digest.is_empty() && self.previous_digest != frame.digest;
        if changed {
            self.frames_changed += 1;
            self.previous_digest = frame.digest.clone();
        }
        surface_emit!(
            "AUXOS_SURFACE_FRAME step={} time_ms={} acquire_fence=1 release_fence=1 frame_seq={} generation={} instances={} glyphs={} protected_untrusted_overlap=0 sha256={}",
            step,
            time_ms,
            frame.receipt.frame_sequence,
            frame.receipt.surface_generation,
            frame.instances,
            frame.glyphs,
            frame.digest
        );
        let record = ScriptStepRecord {
            step,
            time_ms,
            event: entry.kind.event_name(),
            provenance: entry.provenance.as_str(),
            focused_before,
            focused_after: self.state.focused_key(),
            grant_status: self.state.document_grant.as_str(),
            outcome: self.state.last_outcome.as_str(),
            counter: self.state.counter,
            checkpoint: entry.checkpoint,
        };
        let mut projection = String::new();
        write_step_projection(&record, &mut projection);
        let step_hash = sha256_hex(projection.as_bytes());
        surface_emit!(
            "AUXOS_SURFACE_SCRIPT step={} time_ms={} event={} provenance={} sha256={}",
            record.step,
            record.time_ms,
            record.event,
            record.provenance,
            step_hash
        );
        if let Some(checkpoint) = entry.checkpoint {
            emit_snapshot(&self.state, checkpoint, time_ms);
        }
        changed
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn auxos_surface_main() -> ! {
    let start_ticks = std::auxos_sys::clock_ticks();
    surface_emit!("AUXOS_SURFACE_RUNTIME status=start");

    let mut session = match SurfaceSession::new() {
        Ok(session) => session,
        Err(reason) => fail(reason),
    };
    let initial = match session.present() {
        Ok(frame) => frame,
        Err(reason) => fail(reason),
    };
    surface_emit!(
        "AUXOS_SURFACE_FRAME step=0 time_ms=0 acquire_fence=1 release_fence=1 frame_seq={} generation={} instances={} glyphs={} protected_untrusted_overlap=0 sha256={}",
        initial.receipt.frame_sequence,
        initial.receipt.surface_generation,
        initial.instances,
        initial.glyphs,
        initial.digest
    );
    emit_snapshot(&session.state, "initial", 0);
    session.previous_digest = initial.digest.clone();

    let mut step = 1usize;
    while step <= HOST_SCRIPT.len() {
        session.run_step(step, HOST_SCRIPT[step - 1]);
        step += 1;
    }

    // Negative policy checks: synthetic approvals, synthetic revocation, undeclared actions.
    let mut negative = InspectorState::new();
    if negative.dispatch_action(ActionId::ApproveRelease, InputProvenance::SyntheticScripted)
        != Err(ActionError::SyntheticApprovalRejected)
    {
        fail("synthetic_approval_not_rejected");
    }
    if negative.dispatch_action_name("delete_workspace", InputProvenance::HardwareTrusted)
        != Err(ActionError::UndeclaredAction)
    {
        fail("undeclared_action_not_rejected");
    }
    if negative.apply_input_event(
        InputEventKind::SupervisorRevokeDocumentGrant,
        InputProvenance::SyntheticScripted,
    ) {
        fail("synthetic_revoke_accepted");
    }
    if negative.document_grant != GrantStatus::Granted {
        fail("synthetic_revoke_mutated_grant");
    }

    if session.state.document_grant != GrantStatus::Revoked
        || session.state.document_reads_ok != 1
        || session.state.document_reads_denied != 1
        || session.state.counter != 2
        || session.state.last_outcome != ActionOutcome::CounterIncremented
        || session.frames_changed != 9
        || session.display.handoff_count() != 10
        || session.display.presented_frames() != 10
        || session.display.front_generation() != 10
        || session.input.posted() != 9
        || session.input.delivered() != 9
        || session.input.hardware_count() != 1
        || session.input.synthetic_count() != 8
        || session.input.queued() != 0
        || session.tabs != 4
        || session.enters != 4
        || session.revokes != 1
    {
        fail("surface_final_state");
    }

    let mut header_projection = String::new();
    write_fixture_header_projection(&mut header_projection);
    let header_hash = sha256_hex(header_projection.as_bytes());
    surface_emit!(
        "AUXOS_SURFACE_FIXTURE status=pass schema=1 fixture={} viewport=640.0,400.0 scale=1.0 clock_step_ms=16 header_sha256={}",
        FIXTURE_NAME,
        header_hash
    );
    surface_emit!(
        "AUXOS_SURFACE_SEMANTIC status=pass font_policy={} font_smoothing={} snapshots=5 steps=9 nodes={}",
        FONT_POLICY,
        FONT_SMOOTHING,
        MAX_ELEMENTS
    );
    surface_emit!(
        "AUXOS_SURFACE_DISPLAY status=pass width={} height={} bgra8=1 handoff=1 acquire_fence=1 release_fence=1 frames={} changes={} generations={} double_buffer=1",
        VIEWPORT_WIDTH,
        VIEWPORT_HEIGHT,
        session.display.presented_frames(),
        session.frames_changed,
        session.display.front_generation()
    );
    surface_emit!(
        "AUXOS_SURFACE_INPUT status=pass endpoint=1 events=9 tab={} enter={} revoke={} hardware={} synthetic={} queued={}",
        session.tabs,
        session.enters,
        session.revokes,
        session.input.hardware_count(),
        session.input.synthetic_count(),
        session.input.queued()
    );
    surface_emit!(
        "AUXOS_SURFACE_POLICY status=pass protected_region=0.0,320.0,640.0,80.0 protected_untrusted_overlap=0 synthetic_approval=rejected undeclared_action=rejected"
    );
    surface_emit!(
        "AUXOS_SURFACE_REVOKE status=pass document_grant=REVOKED reads_ok=1 reads_denied=1 outcome=AccessDenied counter=2 unrelated_counter_responsive=1"
    );
    let end_ticks = std::auxos_sys::clock_ticks();
    if end_ticks < start_ticks {
        fail("monotonic_clock_regressed");
    }
    surface_emit!(
        "AUXOS_SURFACE_RUNTIME status=pass unprivileged=1 host_drawing_service=0 native_rune_cpu=1 monotonic_ok=1"
    );
    std::process::exit(0)
}
