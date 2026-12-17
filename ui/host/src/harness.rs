use core::fmt;

use rune::render::cpu_boot::CpuPainter;
use rune::{ElementInfo, Env, Key, KeyEvent, Mods, RendererKind, Runtime};
use rune_json::{Value, json};
use rune_text::FontSmoothing;

use crate::inspector::{
    FRAME_STEP_MS, InputProvenance, InspectorState, LayoutViolation, MAX_PAINT_INSTANCES,
    MAX_TREE_NODES, PROTECTED_APPROVAL_RECT, PROTECTED_REGION_KEY, SCALE, VIEWPORT_HEIGHT,
    VIEWPORT_WIDTH, VirtualClock, bound_action_for_key, validate_layout_boundaries, view,
};
use crate::raster::{
    CpuSurfaceFrame, RasterError, build_isolated_text_system, encode_png, encode_ppm,
    rasterize_runtime_cpu, sha256_hex,
};

pub const RUNE_REPOSITORY: &str = "https://github.com/anomalyco/rune";
pub const RUNE_PINNED_REV: &str = "4c14c01bdb1f54414f6956e2702d1a62677fbc49";
pub const RUNE_PIN_MODE: &str = "pinned_upstream_rune_offline_cache";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptEvent {
    KeyTab,
    KeyReturn,
    SupervisorRevokeDocumentGrant,
}

impl ScriptEvent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyTab => "key_tab",
            Self::KeyReturn => "key_return",
            Self::SupervisorRevokeDocumentGrant => "supervisor_revoke_document_grant",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptStepRecord {
    pub step: usize,
    pub time_ms: u64,
    pub event: &'static str,
    pub provenance: &'static str,
    pub focused_before: Option<String>,
    pub focused_after: Option<String>,
    pub grant_status: &'static str,
    pub outcome: &'static str,
    pub counter: u64,
    pub paint_instances: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureBundle {
    pub semantic_tree_json: String,
    pub keyboard_script_json: String,
    pub frame_granted_ppm: Vec<u8>,
    pub frame_revoked_ppm: Vec<u8>,
    pub frame_granted_png: Vec<u8>,
    pub frame_revoked_png: Vec<u8>,
    pub fixture_manifest_json: String,
    pub steps: Vec<ScriptStepRecord>,
    pub granted_instance_count: usize,
    pub revoked_instance_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum HarnessError {
    Layout(LayoutViolation),
    Raster(RasterError),
    Json(String),
    MissingFrame(&'static str),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Layout(err) => write!(f, "layout boundary validation failed: {err}"),
            Self::Raster(err) => write!(f, "CPU rasterization failed: {err}"),
            Self::Json(msg) => write!(f, "JSON serialization failed: {msg}"),
            Self::MissingFrame(name) => write!(f, "missing captured frame: {name}"),
        }
    }
}

impl std::error::Error for HarnessError {}

impl From<LayoutViolation> for HarnessError {
    fn from(value: LayoutViolation) -> Self {
        Self::Layout(value)
    }
}

impl From<RasterError> for HarnessError {
    fn from(value: RasterError) -> Self {
        Self::Raster(value)
    }
}

pub fn new_inspector_runtime() -> Runtime<InspectorState> {
    let env = Env {
        system_dark: true,
        scale: SCALE,
    };
    let mut rt = Runtime::with_text(
        InspectorState::new(),
        view,
        (VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        env,
        build_isolated_text_system(),
    );
    rt.set_renderer_kind(RendererKind::Cpu);
    rt.set_font_smoothing(FontSmoothing::Windfoil);
    rt
}

#[derive(Clone, Copy)]
enum CaptureSlot {
    Granted,
    Revoked,
}

pub fn run_grant_inspector_fixture() -> Result<FixtureBundle, HarnessError> {
    let mut rt = new_inspector_runtime();
    let mut clock = VirtualClock::new();
    let mut painter = CpuPainter::new(1);

    let _needs_more_frames = rt.frame(0.0);
    let initial_elements = rt.elements();
    validate_layout_boundaries(&initial_elements, rt.instances().len())?;

    let mut snapshots = Vec::new();
    snapshots.push(capture_snapshot(
        "initial",
        clock.now_ms(),
        &rt,
        &initial_elements,
    ));

    let script = [
        (
            ScriptEvent::KeyTab,
            InputProvenance::SyntheticScripted,
            None,
            None,
        ),
        (
            ScriptEvent::KeyReturn,
            InputProvenance::SyntheticScripted,
            Some("post_read_granted"),
            Some(CaptureSlot::Granted),
        ),
        (
            ScriptEvent::KeyTab,
            InputProvenance::SyntheticScripted,
            None,
            None,
        ),
        (
            ScriptEvent::KeyReturn,
            InputProvenance::SyntheticScripted,
            Some("post_increment"),
            None,
        ),
        (
            ScriptEvent::SupervisorRevokeDocumentGrant,
            InputProvenance::HardwareTrusted,
            None,
            None,
        ),
        (
            ScriptEvent::KeyTab,
            InputProvenance::SyntheticScripted,
            None,
            None,
        ),
        (
            ScriptEvent::KeyReturn,
            InputProvenance::SyntheticScripted,
            Some("post_revoke_denied"),
            Some(CaptureSlot::Revoked),
        ),
        (
            ScriptEvent::KeyTab,
            InputProvenance::SyntheticScripted,
            None,
            None,
        ),
        (
            ScriptEvent::KeyReturn,
            InputProvenance::SyntheticScripted,
            Some("post_revoke_counter_responsive"),
            None,
        ),
    ];

    let mut steps = Vec::with_capacity(script.len());
    let mut frame_granted: Option<CpuSurfaceFrame> = None;
    let mut frame_revoked: Option<CpuSurfaceFrame> = None;

    for (idx, (event, provenance, snapshot_name, frame_slot)) in script.into_iter().enumerate() {
        let before_elements = rt.elements();
        let focused_before = focused_element_key(&before_elements);

        rt.state.active_provenance = provenance;
        match event {
            ScriptEvent::KeyTab => {
                rt.key(KeyEvent {
                    key: Key::Tab,
                    mods: Mods::default(),
                });
            }
            ScriptEvent::KeyReturn => {
                rt.key(KeyEvent {
                    key: Key::Enter,
                    mods: Mods::default(),
                });
            }
            ScriptEvent::SupervisorRevokeDocumentGrant => {
                rt.state.revoke_document_grant();
                rt.invalidate();
            }
        }

        let dt = clock.advance_frame();
        let _needs_more_frames = rt.frame(dt);

        let after_elements = rt.elements();
        let paint_instances = rt.instances().len();
        validate_layout_boundaries(&after_elements, paint_instances)?;

        let focused_after = focused_element_key(&after_elements);
        steps.push(ScriptStepRecord {
            step: idx + 1,
            time_ms: clock.now_ms(),
            event: event.as_str(),
            provenance: provenance.as_str(),
            focused_before,
            focused_after,
            grant_status: rt.state.document_grant.as_str(),
            outcome: rt.state.last_outcome.as_str(),
            counter: rt.state.counter,
            paint_instances,
        });

        if let Some(name) = snapshot_name {
            snapshots.push(capture_snapshot(name, clock.now_ms(), &rt, &after_elements));
        }

        if let Some(slot) = frame_slot {
            let rendered = rasterize_runtime_cpu(&mut rt, &mut painter)?;
            match slot {
                CaptureSlot::Granted => frame_granted = Some(rendered),
                CaptureSlot::Revoked => frame_revoked = Some(rendered),
            }
        }
    }

    let granted = frame_granted.ok_or(HarnessError::MissingFrame("frame_granted"))?;
    let revoked = frame_revoked.ok_or(HarnessError::MissingFrame("frame_revoked"))?;

    let frame_granted_ppm = encode_ppm(granted.width, granted.height, &granted.rgba8)?;
    let frame_revoked_ppm = encode_ppm(revoked.width, revoked.height, &revoked.rgba8)?;
    let frame_granted_png = encode_png(granted.width, granted.height, &granted.rgba8)?;
    let frame_revoked_png = encode_png(revoked.width, revoked.height, &revoked.rgba8)?;

    let semantic_tree_value = json!({
        "schema_version": 1,
        "fixture": "auxos_release0_grant_inspector",
        "viewport": [VIEWPORT_WIDTH, VIEWPORT_HEIGHT],
        "scale": SCALE,
        "clock_step_ms": FRAME_STEP_MS,
        "font_policy": "bundled_inter_only_no_system_fonts",
        "font_smoothing": "Windfoil",
        "snapshots": Value::Array(snapshots),
    });
    let semantic_tree_json = format_json_pretty(&semantic_tree_value)?;

    let step_values: Vec<Value> = steps
        .iter()
        .map(|s| {
            json!({
                "step": s.step as u64,
                "time_ms": s.time_ms,
                "event": s.event,
                "provenance": s.provenance,
                "focused_before": opt_str_value(s.focused_before.as_deref()),
                "focused_after": opt_str_value(s.focused_after.as_deref()),
                "grant_status": s.grant_status,
                "outcome": s.outcome,
                "counter": s.counter,
                "paint_instances": s.paint_instances as u64,
            })
        })
        .collect();
    let keyboard_script_value = json!({
        "schema_version": 1,
        "fixture": "auxos_release0_grant_inspector",
        "clock_step_ms": FRAME_STEP_MS,
        "steps": Value::Array(step_values),
    });
    let keyboard_script_json = format_json_pretty(&keyboard_script_value)?;

    let manifest_value = json!({
        "schema_version": 1,
        "fixture": "auxos_release0_grant_inspector",
        "rune_pin_status": {
            "mode": RUNE_PIN_MODE,
            "status": "pinned",
            "repository": RUNE_REPOSITORY,
            "rev": RUNE_PINNED_REV,
            "offline_verified": true,
        },
        "render_config": {
            "renderer": "rune_cpu_boot::CpuPainter",
            "threads": 1u64,
            "viewport_pt": [VIEWPORT_WIDTH, VIEWPORT_HEIGHT],
            "scale": SCALE,
            "pixel_size": [granted.width as u64, granted.height as u64],
            "font_family": "Inter",
            "system_fonts_enabled": false,
            "font_smoothing": "Windfoil",
            "clock_step_ms": FRAME_STEP_MS,
            "max_tree_nodes": MAX_TREE_NODES as u64,
            "max_paint_instances": MAX_PAINT_INSTANCES as u64,
            "granted_paint_instances": granted.instance_count as u64,
            "revoked_paint_instances": revoked.instance_count as u64,
        },
        "artifacts": {
            "semantic_tree.json": {
                "bytes": semantic_tree_json.len() as u64,
                "sha256": sha256_hex(semantic_tree_json.as_bytes()),
            },
            "keyboard_script.json": {
                "bytes": keyboard_script_json.len() as u64,
                "sha256": sha256_hex(keyboard_script_json.as_bytes()),
            },
            "frame_granted.ppm": {
                "bytes": frame_granted_ppm.len() as u64,
                "sha256": sha256_hex(&frame_granted_ppm),
            },
            "frame_revoked.ppm": {
                "bytes": frame_revoked_ppm.len() as u64,
                "sha256": sha256_hex(&frame_revoked_ppm),
            },
            "frame_granted.png": {
                "bytes": frame_granted_png.len() as u64,
                "sha256": sha256_hex(&frame_granted_png),
            },
            "frame_revoked.png": {
                "bytes": frame_revoked_png.len() as u64,
                "sha256": sha256_hex(&frame_revoked_png),
            },
        },
    });
    let fixture_manifest_json = format_json_pretty(&manifest_value)?;

    Ok(FixtureBundle {
        semantic_tree_json,
        keyboard_script_json,
        frame_granted_ppm,
        frame_revoked_ppm,
        frame_granted_png,
        frame_revoked_png,
        fixture_manifest_json,
        steps,
        granted_instance_count: granted.instance_count,
        revoked_instance_count: revoked.instance_count,
    })
}

pub fn focused_element_key(elements: &[ElementInfo]) -> Option<String> {
    elements
        .iter()
        .find(|el| el.focused)
        .and_then(|el| el.key.clone())
}

fn capture_snapshot(
    checkpoint: &str,
    time_ms: u64,
    rt: &Runtime<InspectorState>,
    elements: &[ElementInfo],
) -> Value {
    let focused_key = focused_element_key(elements);
    let declared_actions: Vec<Value> = rt
        .state
        .declared_actions
        .iter()
        .map(|a| Value::from(a.as_str()))
        .collect();
    let element_nodes: Vec<Value> = elements
        .iter()
        .map(|el| {
            let bound = bound_action_for_key(el.key.as_deref()).map(|a| a.as_str());
            json!({
                "key": opt_str_value(el.key.as_deref()),
                "path": el.path.as_str(),
                "role": el.role,
                "label": opt_str_value(el.label.as_deref()),
                "accessible_name": opt_str_value(el.accessible_name.as_deref()),
                "text": opt_str_value(el.text.as_deref()),
                "focusable": el.focusable,
                "focused": el.focused,
                "bound_action": opt_str_value(bound),
                "rect": [
                    round_tenths(el.rect[0]),
                    round_tenths(el.rect[1]),
                    round_tenths(el.rect[2]),
                    round_tenths(el.rect[3]),
                ],
            })
        })
        .collect();

    json!({
        "checkpoint": checkpoint,
        "time_ms": time_ms,
        "grant_status": rt.state.document_grant.as_str(),
        "counter": rt.state.counter,
        "last_outcome": rt.state.last_outcome.as_str(),
        "last_rejection": match &rt.state.last_rejection {
            Some(err) => Value::from(err.to_string()),
            None => Value::Null,
        },
        "focused_key": opt_str_value(focused_key.as_deref()),
        "declared_actions": Value::Array(declared_actions),
        "protected_region": {
            "key": PROTECTED_REGION_KEY,
            "rect": PROTECTED_APPROVAL_RECT,
            "synthetic_input_allowed": false,
            "untrusted_overlap_allowed": false,
        },
        "elements": Value::Array(element_nodes),
        "rune_accessibility_tree": rt.accessibility_json(),
    })
}

fn format_json_pretty(value: &Value) -> Result<String, HarnessError> {
    let mut s =
        rune_json::to_string_pretty(value).map_err(|err| HarnessError::Json(err.to_string()))?;
    s.push('\n');
    Ok(s)
}

fn opt_str_value(opt: Option<&str>) -> Value {
    match opt {
        Some(s) => Value::from(s),
        None => Value::Null,
    }
}

fn round_tenths(v: f32) -> f64 {
    (f64::from(v) * 10.0).round() / 10.0
}
