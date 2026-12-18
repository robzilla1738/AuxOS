# AuxOS Desktop Showcase (`ui/desktop`)

A polished, deterministic headless desktop for AuxOS built at `ui/desktop` (crate
`auxos-desktop-showcase`, using `auxos-theme` Ink & Lumen tokens directly, strict workspace lints).
It composes the existing semantic crates into one coherent desktop scene, drives it with keyboard
focus/navigation, and renders checked-in SVG previews from the same resolved theme and layout
tokens:

- Crate: `auxos-desktop-showcase` (`src/lib.rs`, `src/theme.rs`, `src/layout.rs`, `src/model.rs`,
  `src/state.rs`, `src/render.rs`, `src/bin/auxos_desktop_render.rs`).
- Shared theme: `auxos-theme = { path = "../theme" }`; the showcase owns no palette constants.
  `src/theme.rs` resolves `auxos_theme` palettes, `TextRole` typography, `Spacing`, `Radius`,
  `Elevation` shadows, `MotionRole` timing, `FocusRing`, and the `ProtectedPrompt` component
  style into desktop tokens (`ColorTokens`, `FontTokens`, `SpaceTokens`, `RadiusTokens`).
- Deterministic previews (1440x900, generated with `auxos-desktop-render --write`, verified with
  `auxos-desktop-render --check`):
  - dark (default): `ui/desktop/fixtures/auxos_desktop.svg`
  - light: `ui/desktop/fixtures/auxos_desktop_light.svg`
  - high contrast: `ui/desktop/fixtures/auxos_desktop_high_contrast.svg`
- Integration tests: `ui/desktop/tests/desktop_contract.rs` (16 contract tests + 1 layout unit
  test) covering token provenance, contrast, protected approval, accessibility, variants,
  keyboard flows, deterministic renders and CLI modes.

![AuxOS desktop showcase preview](fixtures/auxos_desktop.svg)

## Design vision

AuxOS feels calm, precise and trustworthy: the desktop recedes so content and human approval stay
clear. The showcase renders the Ink & Lumen design system rather than a local approximation:

- **Surfaces (Ink & Lumen `PaletteToken`s)**: dark appearance uses deep ink canvas `#070B14`,
  slate surfaces `#0E1524`/`#141E31`, hover `#1B2942` and sunken `#0A101C`; light appearance uses
  daylight canvas `#EDF1F8`, white surfaces `#FFFFFF`/`#F7F9FD`, hover `#EEF2FA` and sunken
  `#E8EDF6`; high contrast is pure black with white borders/type. A faint dot grid and restrained
  indigo/teal ambient glows add depth in dark/light; high contrast drops glows and all shadows.
- **Semantic accents**: `accent` (`#8AA8FF` / `#2947D8` / `#FFE600`) for primary actions and
  selection, `teal` (`#5EEAD4` / `#0F766E` / `#00F5D4`) for live/secure status and the focus ring
  (`focus_ring` is cyan in high contrast), `highlight`/`warning` (`#FFC56E` / `#F5A524` /
  `#FFB000`) for the protected approval prompt, edited chips and notification badges. Protected
  approval chrome resolves `ComponentRole::ProtectedPrompt` (`protected_background`,
  `protected_foreground`, `protected_border`, 3px border, 12px radius, overlay elevation).
- **Shape, depth and rhythm**: radii come from `Radius` tokens (`xs 4`, `sm 6`, `md 8`, `lg 12`,
  `xl 16`, `full 999`), windows are 16px rounded with 1px borders, and elevation shadows come from
  `Elevation::{High, Medium, Overlay}` resolved per appearance (flat/zero in high contrast).
  Spacing uses the `Spacing` scale (`4/8/12/16/24/32/48`).
- **Typography**: `FontTokens` maps `FontFamily::{Sans, Mono}` stacks and `TextRole` tokens
  (`Heading` 20 display, `Subheading` 16 heading, `BodyStrong` 14 title, `Body` 14 body, `Label`
  13 small, `Caption` 12 caption, `Overline` 11 micro/tracked labels, `Code` 13 mono) plus token
  weights. Renderer text sizes, weights and overline tracking are token-derived.
- **Motion and focus**: live-indicator CSS animation is derived from `MotionRole::OverlayOpen`
  (duration/easing/spring settle; disabled when the scene resolves reduced motion, which collapses
  every `MotionRole` to `0 ms`, linear, no animation). Focus rings use the resolved `FocusRing`
  width/offset/color (2px/2px normally, 3px in high contrast).
- **Composition** (1440x900 canvas = exact 2.25x projection of the 640x400 logical surface):
  - top bar (`24,16,1392,52`): logo/wordmark, workspace switcher (`Studio · 1/2`), command palette
    trigger, mesh/battery pills, clock/date, notifications button with amber unread badge and
    control-center button;
  - Files & Editor (`24,84,590,624`): workspace file tree with active selection, AUXFS storage
    card, shortcut hints, breadcrumb, saved/edited chip, syntax-coloured editor lines with cursor
    line/caret and Markdown/UTF-8/Ln-Col status bar;
  - Terminal (`630,84,390,294`): `auxos-shell` scrollback with prompt/output colors and a
    bottom command input;
  - Notes & Assistant (`630,392,390,316`): on-device assistant header plus the compiled
    `auxos-generated-ui` view rendered live (summary, editable release note, Summarize, Insert
    into notes, Pin to workspace, local-only status);
  - System Monitor (`1036,84,380,294`): CPU/Memory/Mesh tiles with deterministic bar graphs,
    process list with usage bars and a live/paused focusable chip;
  - Control Center (`1036,392,380,316`): 2x2 toggle grid (Wi-Fi, Focus, Night light, Sound),
    brightness/volume sliders and notification cards from `auxos-shell`;
  - the full-width **system owned protected approval band** (`0,720,1440,180`, the canonical
    `[0,320,640,80]` logical rect) with amber `protected_border` accent, shield badge,
    `ProtectedPrompt` background/foreground, canonical graphics title/detail, hardware-only request
    copy, Cancel and amber "Approve with hardware key" buttons.

The canonical preview (`DesktopState::showcase()`) seeds two notifications, runs terminal
commands (`ls`, `tasks`, `open release.md`, `open notes.md`), focuses the editor window and raises
the protected approval prompt so the trust boundary is visible in the hero image. The light and
high-contrast fixtures render the same scene through `showcase_with_appearance(...)`.

## API

```rust
pub use auxos_desktop_showcase::{
    Appearance, DesktopState, DesktopKey, DesktopEvent, DesktopError, DesktopScene, Theme,
    WindowId, render_svg, showcase_svg, showcase_svg_for, preview_fixture, PREVIEW_FIXTURE,
    PREVIEW_LIGHT_FIXTURE, PREVIEW_HIGH_CONTRAST_FIXTURE,
};
```

- `DesktopState::new() -> Result<Self, DesktopError>` builds the ready desktop (all four windows
  and the control center open, protected prompt hidden, focus on `topbar-workspace`).
- `DesktopState::showcase() -> Result<Self, DesktopError>` builds the preview scene (seeded
  notifications/terminal history + active protected prompt).
- `DesktopState::showcase_with_appearance(Appearance)` selects the dark, light or high-contrast
  palette; `DesktopState::set_appearance(Appearance)` switches at runtime (high contrast syncs the
  accessibility contrast mode to High, leaving high contrast returns it to Normal) and
  `DesktopState::appearance()` reads the selected appearance.
- `DesktopState::handle_key(&mut self, DesktopKey, InputProvenance) -> DesktopEvent` is the single
  interaction entry point. Provenance is `auxos_surface_platform::input::InputProvenance`
  (`HardwareTrusted`/`SyntheticScripted`), shared with `auxos-compositor`.
- `DesktopState::scene() -> DesktopScene` snapshots windows, editor, terminal, generated
  assistant nodes, monitor, control center, palette, protected prompt, theme and variant metadata.
- `DesktopState::focus_order() -> Vec<String>` returns the modal-aware accessibility focus order.
- Accessors: `shell()`, `compositor()`, `session()`, `generated_ui()`, `open_windows()`,
  `appearance()`, `status_message()`, `accessibility_error()`, `advance_motion(dt_seconds)`,
  `validate_protected_layout()`.
- `render_svg(&DesktopScene) -> String` renders deterministic SVG from scene + resolved theme
  tokens. `showcase_svg() -> Result<String, DesktopError>` renders the canonical dark preview;
  `showcase_svg_for(Appearance)` renders any appearance in memory.
- `Theme::for_contrast(ContrastMode)` exposes `ColorTokens`, `FontTokens`, `SpaceTokens`,
  `RadiusTokens`, `contrast_pairs()` and `meets_contrast()` (4.5:1 Normal, 7:1 Increased, 15:1
  High using `auxos-accessibility` contrast math). `Theme::for_appearance(Appearance)` selects
  Ink & Lumen dark/light/high-contrast palettes, and `Theme::for_scene(mode, appearance, rtl,
  reduced_motion)` resolves the full scene theme (including deterministic increased-contrast
  boosts derived from the same tokens). It also exposes `palette()`, `resolve(role, state)`,
  `protected_style()`, `typography(role)`, `tracking_tenths(role)`, `motion(role)`,
  `elevation_shadow(elevation)`, `focus_ring()`, `readable_on_terminal(color)`, `scrim()`, and
  `contrast_pairs()`.
- `layout` exposes the 1440x900 coordinates, `WindowId`, RTL mirroring, generated-view mapping
  and logical projections; `model` exposes scene snapshot and content structs.

CLI (`auxos-desktop-render`):

```sh
cargo run -p auxos-desktop-showcase --bin auxos-desktop-render -- --write   # regenerate dark fixture
cargo run -p auxos-desktop-showcase --bin auxos-desktop-render -- --check   # verify all 3 fixtures
cargo run -p auxos-desktop-showcase --bin auxos-desktop-render -- --stdout  # print dark SVG
# --appearance dark|light|high-contrast selects a variant (and its default fixture path);
# --check without --appearance/--out verifies dark, light and high-contrast fixtures byte-for-byte;
# --out <path> redirects --write/--check; default target is ui/desktop/fixtures/auxos_desktop.svg
cargo run -p auxos-desktop-showcase --bin auxos-desktop-render -- --appearance light --write
cargo run -p auxos-desktop-showcase --bin auxos-desktop-render -- --appearance high-contrast --check
```

## Interaction map

| Key / input | Behavior |
| --- | --- |
| `Tab` / `Shift+Tab` / arrows / `Home` / `End` | Move accessibility focus through visible focusable controls; modal prompt traps focus to `protected-cancel` ↔ `protected-confirm`. |
| `Enter` | Activate focused control: workspace switch, palette open, control-center toggle, file open, editor newline, terminal execute, generated buttons/checkbox, toggles, or protected prompt activation. |
| `Escape` | Close palette or control center (returning focus to the command trigger/control-center button); at the protected prompt hardware `Escape` cancels, synthetic is denied. |
| `OpenPalette` | Toggle command palette; focus search input; type to filter, `↑/↓` wrap selection while typing, `Tab` moves into result buttons, `Enter` runs selected/focused command, `Escape` closes. |
| `Char` / `Backspace` | Edit focused text surface: editor buffer (via `auxos-shell`), terminal command, generated release note, or palette query. |
| `ToggleControlCenter` | Open/close the control center; opening focuses the first toggle, closing returns focus to the top-bar control. |
| `NextWorkspace` | Cycle `Studio` ↔ `Research` through `auxos-shell`; files/editor/workspace labels update. |
| `Save` | Save active editor content into the workspace file (`auxos-shell` `Save`). |
| `CloseWindow` | Close the window containing the current focus; reopen any window from the palette (`Open Files & Editor`, `Open Terminal`, `Open Notes & Assistant`, `Open System Monitor`). |
| `CycleScale` | Cycle shell scale `100 → 125 → 150 → 100`, synced with the accessibility session. |
| `ToggleReducedMotion` | Toggle reduced motion; shell spring snaps immediately and SVG animation is omitted. |
| `ToggleDirection` | Toggle LTR/RTL layout; window/panel geometry mirrors exactly and accessibility physical rects mirror via `auxos-accessibility`. |
| `CycleContrast` | Cycle Normal → Increased → High contrast themes; SVG uses the matching contrast tokens. |
| `SecureAttention` | Hardware provenance raises the system-owned protected prompt; synthetic provenance is denied and counted. |
| `DismissNotification` | Dismiss the oldest unread `auxos-shell` notification. |
| Protected activation | Only compositor-owned prompt controls exist; synthetic `Enter`/`Escape` returns `ProtectedInputDenied` and increments denial counters; hardware `Enter` on confirm approves (`ProtectedApproved`), hardware `Escape` cancels (`ProtectedCancelled`). Global shortcuts return `ProtectedBlocked` while the prompt is armed. |

Palette commands (11): open each window, toggle control center, switch workspace, cycle scale,
toggle reduced motion, toggle RTL, cycle contrast, request protected approval.

## Accessibility, variants and trust invariants

- **Accessible tree**: every scene change rebuilds a validated `auxos-accessibility`
  `AccessibleTree` (`640x400` logical bounds, independent of RTL/scale/motion) and syncs an
  `AccessibilitySession` that owns focus order, focus history, modal trapping, screen-reader
  speech, live announcements, IME settings and preferences. Nodes have unique keys, accessible
  names, values/states as appropriate, and the live `desktop-status`/`notifications-summary`
  regions announce changes politely.
- **Protected confirmation**: while the prompt is visible the tree contains a direct root child
  `ProtectedConfirmation` (`protected-dialog`, modal + protected) with heading/detail, Cancel
  (`protected-cancel`, action `Cancel`) and protected `protected-confirm` (action `Confirm`).
  Focus is ordered Cancel then Confirm and trapped in the modal. The session rejects synthetic
  confirmation with `SyntheticProtectedInput`. Rendering resolves `ComponentRole::ProtectedPrompt`
  from `auxos-theme` (protected background/foreground/border tokens, 3px strong border, 12px
  radius, overlay elevation, subheading type).
- **Protected region**: the canonical graphics band `[0,320,640,80]` maps exactly onto
  `[0,720,1440,180]`; all untrusted windows and panels end at `y <= 708`. Every open window is
  registered as a `auxos-compositor` app surface above the band. `validate_protected_layout()`
  passes semantic nodes (including the canonical `ProtectedSurface` region/title/detail) through
  `ProtectedSurface::system().validate_semantics()`.
- **RTL**: scene layout mirrors every horizontal coordinate with `x' = 1440 - x - width` (and
  mirrors internal window content/sidebar/top-bar clusters); logical accessibility bounds stay
  stable while `AccessibilitySession::node_physical_rect_by_key` mirrors inside `640x400`.
  `data-direction="rtl"` is emitted in SVG and `Theme::for_scene` receives the direction.
- **Scale**: `100/125/150%` synchronized across `auxos-shell`, `AccessibilitySession` and scene
  metadata (`data-scale`), with physical rects computed by `transform_rect`. The fixed 1440x900
  preview resolves tokens at 100% scale while scale remains a logical accessibility projection.
- **Reduced motion**: spring snaps (`settled`, zero velocity), scene metadata
  `data-reduced-motion="true"`, and the theme's resolved motion collapses (`0 ms`, linear,
  `animates=false`) so SVG CSS pulse animation is omitted.
- **Contrast and appearance**:
  - dark (`ContrastMode::Normal` + `Appearance::Dark`) resolves `auxos_theme::DARK`;
  - light (`Appearance::Light`) resolves `auxos_theme::LIGHT` (AA contrast pairs, 4.5:1+);
  - increased contrast (`ContrastMode::Increased`) applies a deterministic boost derived only from
    the active dark/light palette tokens so all checked pairs clear 7:1;
  - high (`ContrastMode::High` / `Appearance::HighContrast`) resolves
    `auxos_theme::HIGH_CONTRAST` (pure black/white/yellow/cyan, 15:1 checked pairs, 3px focus
    ring, zero shadows) and emits `data-contrast="High"` / `data-appearance="high_contrast"`.
  `Theme::meets_contrast()` verifies all 13 semantic pairs against 4.5:1, 7:1 and 15:1 depending
  on the active contrast mode; the contract test also checks render-critical pairs (chips,
  terminal accents, protected text, editor syntax, buttons) and the CLI/fixture checks cover all
  three appearances.
- **SVG metadata**: root `<svg>` carries `data-theme="ink-lumen"`, `data-appearance`,
  `data-direction`, `data-scale`, `data-reduced-motion`, `data-contrast` and `data-workspace`.
  Shadows are omitted entirely in high contrast (flat elevation tokens).

## Integration notes

- **`auxos-theme`**: path dependency `../theme`. The showcase resolves palettes, semantic color
  roles, typography, spacing, radius, elevation, motion, focus rings and component styles from
  `auxos_theme::{Appearance, ComponentRole, PaletteToken, TextRole, Spacing, Radius, Elevation,
  MotionRole, FocusRing}`; no palette hex constants remain in `ui/desktop`.
- **`auxos-shell`**: owns workspaces, files, editor buffer/cursor/dirty flag, file selection,
  terminal allowlisted commands and scrollback, notifications and spring/reduced-motion/scale.
  The showcase seeds workspace content with `ShellState`'s public model fields and opens windows
  through the shell's launcher key sequence.
- **`auxos-generated-ui`**: `ASSISTANT_VIEW_SOURCE` is compiled and validated by `GeneratedUi`.
  The assistant scene and accessibility nodes are derived from the live validated view; edits go
  through `GeneratedUi::edit`, actions through `GeneratedUi::activate_key` (provenance mapped
  from compositor provenance), and `approve_release` remains reserved/undeclared and denied.
- **`auxos-accessibility`**: `AccessibleTree`, `AccessibilitySession`, `Preferences`,
  `ContrastMode`, `LayoutDirection`, `Role`, `Action`, `LiveKind`, geometry and contrast math.
- **`auxos-compositor`**: 4 app surfaces are created at logical window rects (3 under the shell
  client, 1 under the assistant client); protected prompt visibility/focus, secure attention,
  approval/cancel and synthetic denials are owned by `Compositor`; surfaces hide/show as windows
  close/reopen.
- **`auxos-graphics`**: `ProtectedSurface::system()` supplies the canonical overline/detail and
  band rect for the protected prompt scene and `validate_protected_layout()`, and tests run a
  `RunePresenter` frame verifying the canonical protected band bytes against
  `render_protected_reference`.
- **`auxos-surface-platform`**: shared `InputProvenance` for compositor and desktop key handling.

## Verification

`ui/theme` and `ui/desktop` are members of the root workspace. This change adds the
`auxos-theme` path dependency to `ui/desktop/Cargo.toml`; the shared workspace `Cargo.lock` picks
up that edge when refreshed (the showcase change itself touches only `ui/desktop` files). Run:

```sh
cargo +stable fmt -p auxos-desktop-showcase --check
cargo +stable clippy -p auxos-desktop-showcase --all-targets --offline -- -D warnings
cargo +stable test -p auxos-desktop-showcase --offline -- --nocapture
cargo +stable run -p auxos-desktop-showcase --bin auxos-desktop-render --offline -- --check
cargo +stable test -p auxos-theme --offline -- --nocapture
python3 -B ui/theme/tools/render_preview.py --check
python3 -c "import xml.etree.ElementTree as ET; [ET.parse(p) for p in ('ui/desktop/fixtures/auxos_desktop.svg','ui/desktop/fixtures/auxos_desktop_light.svg','ui/desktop/fixtures/auxos_desktop_high_contrast.svg')]; print('xml_ok')"
```

The contract suite prints:

```
DESKTOP_SHOWCASE_DRILL status=pass scene=1 focus_order=1 protected_prompt=1 accessibility=1 rtl_scale_motion=1 keyboard=1 deterministic_render=1
```

It covers: complete scene semantics, deterministic focus order and modal focus trap, protected
cover/synthetic-trigger denial + hardware approve/cancel, protected geometry/graphics/generated-ui
boundaries, palette filtering/navigation/commands, keyboard editor/assistant/workspace/control
center/window close-reopen flows, terminal notifications and palette secure-attention flow,
accessibility labels/speech/live announcements/synthetic session rejection, RTL/scale/reduced
motion/contrast and light/high-contrast appearance variants, token provenance and protected style
resolution from `auxos-theme`, expanded contrast pair/terminal-accent checks, byte-deterministic
SVG render for dark/light/high-contrast and fixture matches, and CLI check/write/stdout/appearance
behavior.

## Scope, limits and assumptions

- This is a deterministic host-side showcase, not a display server, GPU renderer or input stack.
  `HardwareTrusted` provenance is modeled as an explicit enum input, not hardware attestation.
- The SVG preview is a static, font-stack-dependent rendering (no bundled font files); element
  geometry and bytes are deterministic. A PNG rasterizer is not included (optional zlib PNG was
  not needed; the checked fixture is SVG). Theme consumption is direct (`auxos-theme` path
  dependency); `ui/compositor`, `ui/shell` and `ui/accessibility` keep their own local palettes
  for now and can adopt the same crate later.
- The preview canvas is exactly 2.25× the 640x400 logical surface; protected and accessibility
  contracts remain in canonical logical coordinates. The showcase resolves tokens at the default
  100% token scale for the fixed preview; scale preference remains a logical accessibility
  projection.
- Generated Assistant nodes are a bounded `auxos-generated-ui` view mapped into the Notes and
  Assistant box; real Rune view emission/host runtime integration remains upstream.
- Focus on system-owned protected controls is keyboard-only by design; pointer interaction is
  represented through compositor hit-testing semantics, not live pointer input.
- Physical hardware, real screen reader/audio output, accelerated GPU rendering and deployment
  qualification are out of scope and remain blocked/unverified elsewhere.

## Temporary scaffolding and removal plan

`ui/desktop` is a visual and interaction scaffold over the Release 1-3 semantic crates. When the
native shell/compositor presentation path, real input/IME endpoints and generated Rune view host
are wired:

1. Keep `Theme`/`Layout` tokens (resolved from `auxos-theme`), `render_svg` golden-fixture check,
   accessible-tree wiring, protected-region validation, provenance gating and the contract tests
   as visual/regression coverage.
2. Replace `DesktopState`'s scripted `DesktopKey` dispatch and seeded workspace/terminal/
   notification content with live shell/compositor/input-service endpoints and real surfaces.
3. Replace the compiled sample `ASSISTANT_VIEW_SOURCE` with the host-emitted Rune tree adapter
   while preserving `GeneratedUi` validation/edit/action boundaries.
4. Replace `auxos-desktop-render` with the production preview/presentation pipeline once native
   SVG/PNG export exists; delete the temporary CLI and example-only scene seeding.
5. No persistent state or schema migration is owned by this crate; removing it is safe once its
   invariants are exercised against native surfaces.
