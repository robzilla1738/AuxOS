# ADR-0062: AuxOS Desktop Showcase — Integrated Headless Scene, Protected Band, Accessibility Variants, and Deterministic SVG Preview

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `DESKTOP` / integrated desktop preview (`ui/desktop`)
- **Owners**: Desktop Experience & UI Platform Engineering

## Problem

AuxOS needs a visually compelling, coherent desktop showcase that demonstrates the
existing shell, compositor, generated UI, accessibility, graphics, and surface-platform
crates working together as one integrated scene with keyboard interaction, protected
approval boundaries, and deterministic visual evidence. No live presentation pipeline,
native surfaces, GPU renderer, or physical input/display devices are wired, so the
showcase must be a headless deterministic state model with a checked-in SVG preview
and explicit display/rendering scope limits.

## Decision

1. **Integrated headless showcase crate (`ui/desktop/`)**:
   - Zero-external-crate, `#![forbid(unsafe_code)]`, root-workspace crate
     `auxos-desktop-showcase` composing `auxos-shell`, `auxos-compositor`,
     `auxos-generated-ui`, `auxos-accessibility`, `auxos-graphics`,
     `auxos-surface-platform`, and `auxos-theme`-style tokens into a 640×400 logical
     desktop scene projected 2.25× onto a 1440×900 preview canvas.
   - Scene composition includes a top bar (workspace switcher, palette trigger,
     mesh/battery pills, clock/date, notification badge, control-center button), Files
     & Editor, Terminal, Notes & Assistant with a live compiled/validated
     `auxos-generated-ui` view, System Monitor, Control Center, and the full-width
     system-owned protected approval band (`[0,320,640,80]` logical →
     `[0,720,1440,180]` preview; all untrusted panels end at y ≤ 708). The canonical
     `showcase()` seeds notifications, runs terminal commands (`ls`, `tasks`, `open
     release.md`, `open notes.md`), focuses the editor, and raises the protected prompt
     so the trust boundary is visible.
   - `DesktopState::handle_key(DesktopKey, InputProvenance)` is the single interaction
     entry: Tab/Shift+Tab/arrows/Home/End modal-aware focus order; Enter activation;
     Escape close/cancel; palette filtering/navigation; character/backspace editing;
     control center; workspace cycling; Save; CloseWindow; CycleScale
     (`100→125→150→100`); ToggleReducedMotion; ToggleDirection (LTR/RTL);
     CycleContrast (Normal/Increased/High); SecureAttention; DismissNotification;
     and 11 palette commands. Protected activation is keyboard/hardware-only:
     synthetic `Enter`/`Escape` returns `ProtectedInputDenied` and increments denials,
     hardware confirm/cancel yields `ProtectedApproved`/`ProtectedCancelled`, and
     global shortcuts return `ProtectedBlocked` while the prompt is armed.
2. **Trust, accessibility, and variant invariants**:
   - Every scene change rebuilds a validated `auxos-accessibility::AccessibleTree`
     (640×400 canonical bounds, unique keys/names/values) synced with an
     `AccessibilitySession` owning focus history, modal trapping (prompt traps to
     Cancel↔Confirm), screen-reader speech, live announcements, IME/preferences. While
     armed, a direct root `ProtectedConfirmation` modal/protected node holds Cancel and
     Confirm; compositor creates app surfaces for open windows and owns prompt
     visibility/focus, secure attention, and synthetic denial counters.
   - `validate_protected_layout()` maps the canonical graphics `ProtectedSurface` band
     to preview geometry and validates semantics through
     `ProtectedSurface::system().validate_semantics()`; tests run a `RunePresenter`
     frame verifying protected-band bytes against `render_protected_reference`.
   - Variants transform coherently: RTL mirrors every horizontal coordinate/content
     cluster (`x' = 1440 - x - width`) and accessibility physical rects while logical
     bounds stay stable; scale 100/125/150 syncs shell/session/scene metadata; reduced
     motion settles springs with zero velocity and omits SVG pulse animation; contrast
     cycles Normal/Increased/High using 4.5:1/7:1/15:1 checked tokens with high-contrast
     black/white/yellow/cyan and `data-contrast="High"`.
   - `render_svg(&DesktopScene) -> String` deterministically renders scene + tokens;
     `showcase_svg()` renders the canonical preview. CLI `auxos-desktop-render` supports
     `--write`, `--check` (byte comparison), `--stdout`, and optional `--out`, defaulting
     to the checked-in 1440×900 SVG `ui/desktop/fixtures/auxos_desktop.svg` (46,526
     bytes). No bundled fonts, images, randomness, or timestamps.
   - Contract drill marker:
     `DESKTOP_SHOWCASE_DRILL status=pass scene=1 focus_order=1 protected_prompt=1
     accessibility=1 rtl_scale_motion=1 keyboard=1 deterministic_render=1`.
3. **Explicit software/simulation/physical blockers and scope limits**:
   - **Software/display scope**: this is a deterministic host-side showcase, not a
     display server, GPU renderer, window manager, input stack, or production
     presentation pipeline. `HardwareTrusted` provenance is an explicit enum input, not
     hardware attestation; focus on protected controls is keyboard-only by design and
     pointer interaction is represented via compositor hit-testing semantics, not live
     pointer input. Generated Assistant nodes come from a bounded compiled
     `auxos-generated-ui` view, not real host-emitted Rune tree integration.
   - **Preview scope**: the SVG is a static, font-stack-dependent documentation preview
     with no bundled font files or PNG rasterizer; geometry and bytes are deterministic
     but glyph rendering depends on viewer-installed fonts, and the preview is not an
     OS framebuffer capture.
   - **Runtime/simulation**: scene construction uses scripted `DesktopKey` dispatch and
     seeded workspace/terminal/notification content over real crate models; live shell/
     compositor surfaces, input/IME services, generated Rune host adapter, and
     persistent session services are not wired.
   - **Physical**: no physical hardware, live screen reader/audio output, accelerated
     GPU rendering, real hardware input provenance, or deployment/visual qualification
     is performed; those remain out of scope/unverified and must not be claimed from
     the SVG or contract tests.

## Rejected Alternatives

- **Building a one-off static mockup disconnected from the semantic crates**: Rejected;
  the scene is driven by real shell/compositor/generated-ui/accessibility/graphics
  models, and keyboard flows, focus order, and protected semantics are exercised.
- **Using synthetic input to confirm the protected prompt or letting untrusted panels
  overlap the protected band**: Rejected; protected confirmation is hardware-provenance
  only, synthetic attempts are denied/counted, and geometry validation enforces the
  reserved band with all untrusted panels above it.
- **Skipping accessibility tree/session integration or baking variant logic into
  rendering only**: Rejected; every scene change rebuilds validated accessible nodes,
  focus/speech/live regions, and RTL/scale/contrast/reduced-motion propagate through the
  shared models with tested invariants.
- **Nondeterministic rendering, bundled fonts, or timestamped SVG output**: Rejected;
  rendering is byte-deterministic with no timestamps/randomness/external assets and the
  fixture is checked via `--check`.
- **Claiming a production display/GPU/input or hardware-attestation pass from the
  headless showcase**: Rejected; scope limits and physical blockers are explicit.

## Invariant

- The canonical scene, focus order, modal protected prompt semantics, and protected
  region geometry are deterministic; every untrusted panel stays outside the reserved
  band and `ProtectedSurface` semantics validate.
- Protected activation accepts only hardware provenance; synthetic confirmation/
  cancellation is denied and counted; focus stays trapped in the prompt modal and
  global shortcuts are blocked while armed.
- Accessibility tree/session nodes, names, live announcements, focus history, and
  physical rects remain valid across keyboard edits, palette, workspace/window changes,
  and RTL/scale/contrast/reduced-motion variants; SVG output is byte-identical to the
  checked-in preview.

## Verification Method

- From the repository root:
  - `cargo +stable fmt -p auxos-desktop-showcase --check`
  - `cargo +stable clippy -p auxos-desktop-showcase --all-targets --offline --locked -- -D warnings`
  - `cargo +stable test -p auxos-desktop-showcase --offline --locked -- --nocapture`
  - `cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline --locked -- --check`
  - `python3 -c "import xml.etree.ElementTree as ET; ET.parse('ui/desktop/fixtures/auxos_desktop.svg'); print('xml_ok')"`
- 12 contract tests plus a layout unit test cover scene semantics, deterministic focus
  order/modal trap, protected cover/synthetic denial/hardware approve/cancel, protected
  geometry/graphics/generated-ui boundaries, palette filtering/navigation/commands,
  keyboard editor/assistant/workspace/control-center/window close-reopen flows,
  terminal/notifications/secure-attention, accessibility labels/speech/live regions/
  synthetic session rejection, RTL/scale/reduced-motion/contrast variants, byte-
  deterministic SVG/fixture match, and CLI check/write/stdout/stale-fixture behavior.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-visual`
  (covering `ui/theme` and `ui/desktop`; names may be reconciled by the wave-2
  integrator).
- **Blocked/unverified**: live presentation/input/screen-reader/GPU/hardware and
  deployment qualification are not exercised; only headless software contracts pass.

## Migration Trigger

When native shell/compositor presentation, real input/IME services, and the host-emitted
Rune view adapter are wired: keep `Theme`/layout tokens, `render_svg` golden-fixture
check, accessible-tree wiring, protected-region validation, provenance gating, and
contract tests as permanent visual/regression coverage; replace `DesktopState`'s
scripted `DesktopKey` dispatch and seeded workspace/terminal/notification content with
live shell/compositor/input-service endpoints and real surfaces; replace the compiled
sample `ASSISTANT_VIEW_SOURCE` with host-emitted Rune tree integration preserving
`GeneratedUi` validation/edit/action boundaries; and replace `auxos-desktop-render`
with the production preview/presentation pipeline once native export exists, deleting
the temporary CLI and sample scene seeding. No persistent state/schema migration is
owned by this crate, so removing it is safe once its invariants are exercised against
native surfaces; physical hardware/display qualification must be independently verified
before any deployment claim.
