# AuxOS Visual Theme — "Ink & Lumen" (`ui/theme`)

`auxos-theme` is the AuxOS visual design system: a zero-dependency, `#![forbid(unsafe_code)]`,
`#![cfg_attr(not(test), no_std)]` crate of typed semantic tokens and deterministic style
resolution for the compositor, shell, and accessibility stack. It defines the "Beautiful OS"
identity — deep ink/slate surfaces, luminous indigo and teal accents, warm amber highlights,
a calm typographic hierarchy, coherent spacing/radius/depth tokens, focus rings, motion and
spring timing that respects reduced motion, and dark, light, and high-contrast palettes with
integer-verified WCAG contrast math.

![AuxOS style guide preview](fixtures/style_guide.svg)

The checked-in preview is generated deterministically from `fixtures/tokens.json` by
`tools/render_preview.py`; the same manifest is locked to the Rust constants by
`tests/token_manifest.rs`.

## Design rationale

- **Calm by default.** The desktop canvas is deep ink (`#070B14`) and windows are slate
  (`#0E1524`/`#141E31`), so content — not chrome — carries the eye. Borders are quiet hairlines;
  strong borders are reserved for boundaries that must be perceived (inputs, overlays, focus).
- **Luminous attention.** Indigo (`accent`) marks primary actions and selection, teal marks
  navigation/diagnostics and the focus ring, and warm amber (`highlight`/`warning`) is reserved
  for moments that need a pause or decision. Status colors are never the only signal: styles
  pair semantic color with text labels and consistent shape/role.
- **Clear hierarchy.** Ten typographic roles from Display 32/40 down to Overline 11/14, with
  optical tracking and a dedicated monospace Code role. A 4px-based spacing scale, six radii
  plus a pill sentinel, three border widths, and four shadow elevations keep every gap, corner,
  and depth consistent.
- **Light and high contrast are designed, not filtered.** Light swaps to daylight slate with
  deep indigo and darkened status inks; high contrast uses pure black, white borders/type,
  signal yellow action, cyan focus, and removes all shadows so hierarchy is carried by borders
  and contrast alone.
- **Accessible motion.** Hover/press/focus are 90 ms; overlays and windows pair a 160–240 ms
  fade with named fixed-point spring presets (Snappy 434 ms, Calm 734 ms, Gentle 1134 ms).
  With reduced motion enabled, every duration, spring, and transition collapses to `0 ms` and
  linear easing, so consumers never need their own motion guard.
- **Layout is logical.** Component styles expose logical insets and scale-validated metrics.
  `LayoutContext` maps rectangles and insets for 50–300% UI scale and mirrors start/end for RTL,
  leaving vertical geometry untouched.

## Determinism and trust boundaries

- **No external crates, no `std`, no `unsafe`, no floats.** WCAG luminance/contrast (`color.rs`),
  sRGB blending/compositing, spring integration (`motion.rs`), and scaling/rounding all use
  deterministic integer or Q30/Q16 fixed-point math with half-away-from-zero rounding.
- **No raw ad-hoc values in resolved styles.** `Theme::resolve(role, state)` sources every
  color from `PaletteToken`, every dimension from spacing/radius/border/metric tokens, every
  type metric from `TextRole`, every depth from `Elevation`, and every transition from
  `MotionRole`. `tests/theme_contract.rs` audits every configuration (3 appearances × 2
  directions × 5 scales × reduced motion × 20 roles × 6 states) for token provenance.
- **No privileged bypass.** High contrast removes shadows, strengthens the focus ring to 3px,
  and enforces higher contrast thresholds (15:1 for body text on main surfaces, ≥7:1 for
  semantic UI/fills). The protected prompt role always uses `protected_background`,
  `protected_foreground`, and `protected_border` from the active palette.
- **Single token source of truth.** `fixtures/tokens.json` is the manifest for the Python
  preview generator; Rust constants and the manifest are asserted equal field-by-field in
  `tests/token_manifest.rs`. The checked-in SVG must pass `--check` byte-for-byte.

## Usage by shell, compositor, and accessibility

### Compositor

Resolve a component surface per role and interaction state, then map logical padding with the
current layout context:

```rust
use auxos_theme::{
    Appearance, ComponentRole, Direction, Paint, Scale, StyleState, Theme,
};

let scale = Scale::new(100).unwrap_or_default(); // validated 50..=300; Default is 100
let theme = Theme::new(Appearance::Dark, Direction::Rtl, scale, false);
let window = theme.resolve(ComponentRole::Window, StyleState::Rest);
let layout = theme.layout(1280, 800);
let insets = layout.map_insets(window.padding);
let corner_radius = window.radius;
let shadow = window.shadow; // offset_x/y, blur, spread, RGBA

if let Paint::Solid(color) = window.background {
    // fill the surface with `color`, draw border with
    // `window.border_color`/`window.border_width`, then resolve text via `window.text`.
}
let _ = insets;
let _ = corner_radius;
let _ = shadow;
```

- Use `ComponentRole::ProtectedPrompt` for protected confirmation chrome; never recolor it from
  untrusted content.
- Draw focus rings from `ComponentStyle.focus_ring` when `focus_visible` is true. The ring is
  offset by `Spacing::Xxs` (scaled) and uses `palette.focus_ring`; high contrast widens it from
  2px to 3px. The compositor owns drawing the one-token gap (the host surface color) between
  control and ring.
- Use `Elevation::resolved_shadow`/`ComponentStyle.shadow` for shadows; high contrast returns
  a zero shadow. Use `palette.scrim` (`Color` with alpha) for overlay backdrops and composite
  deterministically over content with `Color::composite_over`.
- `ComponentRole::WindowTitlebar`, `Sidebar`, `CommandPalette`, `Editor`, `Terminal`, and badges
  carry the window chrome geometry, radii, hairline/strong borders, and type roles so surfaces
  look like one OS rather than per-app styling.

### Shell

- Build the desktop from `ComponentRole::Desktop` (canvas), `Window`, `WindowTitlebar`,
  `Sidebar` + `SidebarItem::{Rest,Hover,Pressed,Focused,Selected,Disabled}`,
  `CommandPalette` + `CommandPaletteInput` + `CommandPaletteItem`, `Editor`, `Terminal`,
  `ButtonPrimary`/`ButtonSecondary`/`ButtonGhost`, `Input`, and the five `Badge*` roles.
- Interactive roles honor `StyleState::{Rest,Hover,Pressed,Focused,Selected,Disabled}`;
  non-interactive roles normalize every state to `Rest` (and never show a focus ring). `Disabled`
  always resolves foreground to `palette.text_disabled`; `Focused` sets `focus_visible`.
- Layout chrome metrics with `Theme::metric(Metric::SidebarWidth)`,
  `Metric::TitlebarHeight`, `Metric::CommandPaletteWidth`, control heights, and icon sizes.
- Motion: resolve animations with `theme.motion(MotionRole::OverlayOpen)` etc. `ResolvedMotion`
  carries `duration_ms` (opacity/color transitions), `spring_ms` (spatial/scale motion for the
  paired spring preset), `easing`, and `animates`. When `animates` is false (Instant or
  reduced motion) apply the end state immediately.
- RTL/scale: feed `theme.direction()`/`theme.scale()` into `theme.layout(viewport_w, viewport_h)`
  to mirror logical rectangles (`x' = scaled_width - x - width`) and swap `start`/`end` insets.
  Style resolution itself is direction-independent; direction is applied once at layout time.
- Runtime appearance switching is owned by the shell: build a new `Theme` with another
  `Appearance` and re-resolve styles; no token state is cached inside the crate.

### Accessibility

- Read semantic colors through `PaletteToken`/`Palette::color` instead of raw hex values; the
  token list is complete (49 roles) and stable across appearances.
- Use `contrast_ratio_x100`, `relative_luminance_q30`, `meets_contrast`, and the threshold
  constants `WCAG_AA_LARGE_X100` (300), `WCAG_AA_NORMAL_X100` (450), `WCAG_AAA_NORMAL_X100`
  (700) for on-device audits or alternate-palette checks.
- High contrast satisfies ≥15:1 body text on main surfaces (primary/secondary/muted, protected
  pair), ≥7:1 for semantic/status elements and fills, and ≥7:1 focus ring/borders; light and dark
  satisfy AA (≥4.5:1 body, ≥7:1 primary on main surfaces, ≥3:1 non-text/focus boundaries).
  The 213 palette checks plus 300 component-on-host checks are enforced in tests and re-run in
  the SVG generator for the palette set.
- Reduced motion and RTL/scale semantics are surfaced through the same `Theme` value consumed
  by the compositor/shell, so accessibility preferences have one source of truth.

### Workspace integration

`ui/theme` is a member of the root `Cargo.toml` `[workspace] members`; consumers such as
`ui/desktop/Cargo.toml` add `auxos-theme = { path = "../theme" }` and refresh `Cargo.lock` when
integrating shared workspace files. The crate has no external dependencies and no build script.

## Preview generator

```sh
python3 -B ui/theme/tools/render_preview.py            # regenerate fixtures/style_guide.svg
python3 -B ui/theme/tools/render_preview.py --check    # verify checked-in SVG (exit 1 on drift)
```

Example check output:

```
style guide OK · contrast_checks=213 · bytes=65490
```

`tools/render_preview.py` uses only the Python 3.10+ standard library (`argparse`, `json`,
`pathlib`, `sys`, `xml.sax.saxutils`). It reads `fixtures/tokens.json`, re-verifies all 213
palette contrast pairs with the same Q30 math as Rust, recomputes each spring settle time via
the same fixed-point integrator, validates scale/easing/elevation ordering, and renders:

- the dark desktop hero: panel, window chrome, sidebar (selected/focused/hover styling),
  typography, badges, button states, input, syntax-highlighted editor, command palette, and
  terminal;
- typography hierarchy, spacing/radius/elevation focus specimens, and easing/duration/spring
  motion cards;
- the complete 49-role dark palette atlas, light and high-contrast mini-appearance windows with
  24 key token swatches, and the verified WCAG contrast table with computed ratios;
- no timestamps, randomness, external fonts/images, or network access, so output bytes are
  stable across runs and machines.

The checked-in preview is `ui/theme/fixtures/style_guide.svg` (1800×2140). The SVG output is
validated by the XML parser and by `preview_fixture_embeds_tokens_and_has_stable_structure`
(which checks the viewBox, title, WCAG/reduced-motion markers, and embedded palette hexes).

## Token reference

Canonical manifest: `fixtures/tokens.json` (schema 1). Rust API mirrors it through `Theme`
accessors and the token enums; all token enums expose `name()` matching manifest keys.

### Appearances and key palette roles

`PaletteToken` defines 49 roles: surfaces (`canvas`, `surface`, `surface_raised`,
`surface_overlay`, `surface_sunken`, `surface_hover`, `surface_active`, `surface_selected`,
`selection`), lines (`border_subtle`, `border`, `border_strong`), text (`text_primary`,
`text_secondary`, `text_muted`, `text_disabled`), accents (`accent`, `accent_hover`,
`accent_pressed`, `accent_subtle`, `on_accent`, `teal`, `teal_subtle`, `on_teal`, `highlight`,
`highlight_subtle`, `on_highlight`), statuses (`success`/`warning`/`danger`/`info` plus
`*_subtle`), code (`editor_background`, `editor_foreground`, `terminal_background`,
`terminal_foreground`, `syntax_keyword`, `syntax_string`, `syntax_number`, `syntax_comment`,
`syntax_function`), and safety (`focus_ring`, `protected_background`, `protected_foreground`,
`protected_border`, `scrim`).

| Role | Dark | Light | High Contrast |
| --- | --- | --- | --- |
| `canvas` | `#070B14` | `#EDF1F8` | `#000000` |
| `surface` | `#0E1524` | `#FFFFFF` | `#000000` |
| `surface_raised` | `#141E31` | `#F7F9FD` | `#000000` |
| `surface_overlay` | `#1A263D` | `#FFFFFF` | `#000000` |
| `surface_sunken` | `#0A101C` | `#E8EDF6` | `#000000` |
| `border` | `#2A3A58` | `#CBD5E5` | `#FFFFFF` |
| `border_strong` | `#5F78A2` | `#7487A5` | `#FFFFFF` |
| `text_primary` | `#F4F7FD` | `#0C1626` | `#FFFFFF` |
| `text_secondary` | `#C3CFE5` | `#33435B` | `#F5F5F5` |
| `text_muted` | `#91A2C0` | `#576882` | `#E6E6E6` |
| `accent` | `#8AA8FF` | `#2947D8` | `#FFE600` |
| `on_accent` | `#081120` | `#FFFFFF` | `#000000` |
| `accent_subtle` | `#1A2550` | `#E4EAFF` | `#000000` |
| `teal` | `#5EEAD4` | `#0F766E` | `#00F5D4` |
| `highlight` | `#FFC56E` | `#F5A524` | `#FFB000` |
| `focus_ring` | `#7DE8DC` | `#1D4ED8` | `#00FFFF` |
| `protected_background` | `#2C2211` | `#FFF3D6` | `#000000` |
| `protected_foreground` | `#FFE7B5` | `#2A1A00` | `#FFFF00` |
| `protected_border` | `#FFC56E` | `#C97A00` | `#FFFF00` |

`scrim`: dark `#03060C9E` (62% alpha), light `#0C16265C` (36%), high contrast `#000000CC`
(80%). All other roles are opaque. See `fixtures/tokens.json` and the dark palette atlas in
the preview for the remaining status/syntax/code values.

### Typography (`TextRole`)

Family stacks: `display` = Inter Display, Inter, SF Pro Display, Segoe UI Variable Display,
system-ui, sans-serif; `sans` = Inter, SF Pro Text, Segoe UI Variable Text, system-ui, sans-serif;
`mono` = JetBrains Mono, SF Mono, Cascadia Code, ui-monospace, monospace.

| Role | px / line | Weight | Tracking (milli-em) | Family |
| --- | --- | --- | --- | --- |
| `display` | 32 / 40 | 700 | -24 | display |
| `title` | 24 / 32 | 600 | -16 | display |
| `heading` | 20 / 28 | 600 | -10 | sans |
| `subheading` | 16 / 24 | 600 | -4 | sans |
| `body` | 14 / 22 | 400 | 0 | sans |
| `body_strong` | 14 / 22 | 600 | 0 | sans |
| `label` | 13 / 18 | 600 | 2 | sans |
| `caption` | 12 / 16 | 500 | 4 | sans |
| `overline` | 11 / 14 | 700 | 80 | sans |
| `code` | 13 / 20 | 400 | 0 | mono |

Scaling applies half-away-from-zero rounding to size and line height (`tracking_milli_em` is
em-relative and unchanged).

### Spacing, radius, border, metrics

| Token | `none` | `xxs` | `xs` | `sm` | `md` | `lg` | `xl` | `x2l` | `x3l` | `x4l` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Spacing` px | 0 | 2 | 4 | 8 | 12 | 16 | 24 | 32 | 48 | 64 |

| Token | `none` | `xs` | `sm` | `md` | `lg` | `xl` | `full` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Radius` px | 0 | 4 | 6 | 8 | 12 | 16 | 999 (pill sentinel, never scaled) |

`BorderWidth`: `none` 0, `hairline` 1, `regular` 2, `strong` 3. `Metric` px: `titlebar_height` 44,
`statusbar_height` 28, `sidebar_width` 248, `sidebar_item_height` 36,
`command_palette_width` 560, `command_palette_row_height` 42, `control_height_small` 28,
`control_height_medium` 36, `control_height_large` 44, `badge_height` 22, `icon_small` 14,
`icon_medium` 18, `icon_large` 24. Metrics/radii/borders/spacing scale with `Scale`; the `Full`
pill radius sentinel and zero-valued tokens remain fixed.

### Elevation (`Elevation`, `Shadow`)

| Level | y | blur | spread | dark alpha | light alpha | high contrast |
| --- | --- | --- | --- | --- | --- | --- |
| `flat` | 0 | 0 | 0 | 0 | 0 | zero |
| `low` | 2 | 6 | -1 | 82 | 20 | zero |
| `medium` | 6 | 16 | -2 | 115 | 31 | zero |
| `high` | 12 | 28 | -4 | 140 | 41 | zero |
| `overlay` | 20 | 48 | -6 | 166 | 51 | zero |

Shadow color is black with the listed alpha; geometry scales with `Scale`. High contrast returns
a zeroed `Shadow` for every level (no shadows).

### Motion (`Duration`, `Easing`, `SpringPreset`, `MotionRole`)

`Duration` ms: `instant` 0, `fast` 90, `normal` 160, `slow` 240, `deliberate` 320.

`Easing` cubic-bezier control points `[x1, y1, x2, y2]` in thousandths: `linear` `[0,0,1000,1000]`,
`standard` `[400,0,200,1000]`, `emphasized` `[200,0,0,1000]`, `decelerate` `[0,0,200,1000]`,
`accelerate` `[400,0,1000,1000]`.

| Spring | Stiffness | Damping | Mass | `settle_time_ms` |
| --- | --- | --- | --- | --- |
| `snappy` | 300 | 30 | 1 | 434 |
| `calm` | 180 | 26 | 1 | 734 |
| `gentle` | 120 | 24 | 1 | 1134 |

`Spring::settle_time_ms` integrates deterministically at 120 Hz in Q16 fixed point until the
step error is within 0.001 and velocity within 0.01 for two consecutive steps.

| Motion role | Duration | Easing | Spring |
| --- | --- | --- | --- |
| `instant` | instant | linear | — |
| `hover` | fast | standard | — |
| `press` | fast | emphasized | — |
| `focus` | fast | decelerate | — |
| `sidebar_slide` | slow | standard | calm |
| `window_open` | slow | emphasized | snappy |
| `window_close` | normal | accelerate | — |
| `overlay_open` | normal | emphasized | calm |
| `overlay_close` | fast | accelerate | — |
| `toast` | slow | decelerate | snappy |

With `Theme` constructed with `reduced_motion = true`, every motion role resolves to
`{ duration_ms: 0, easing: Linear, spring_ms: 0, animates: false }`.

### Component roles (`ComponentRole`) and states

Interactive roles (7): `SidebarItem`, `CommandPaletteInput`, `CommandPaletteItem`,
`ButtonPrimary`, `ButtonSecondary`, `ButtonGhost`, `Input`. They honor all six
`StyleState`s. Non-interactive roles (13) normalize every state to `Rest`.

| Role | Rest background / foreground | Shape | Elevation | Type | Min height |
| --- | --- | --- | --- | --- | --- |
| `Desktop` | `canvas` / `text_primary` | none / no border | flat | body | — |
| `Window` | `surface` / `text_primary` | Xl / hairline `border` | high | body | — |
| `WindowTitlebar` | `surface_raised` / `text_primary` | none | flat | label | 44 |
| `Sidebar` | `surface_sunken` / `text_primary` | none / hairline `border_subtle` | flat | body | — |
| `SidebarItem` | transparent / `text_secondary` | Sm / none | flat | body | 36 |
| `CommandPalette` | `surface_overlay` / `text_primary` | Xl / hairline `border_strong` | overlay | body | — |
| `CommandPaletteInput` | `surface_sunken` / `text_primary` | Md / hairline `border_strong` | flat | body | 44 |
| `CommandPaletteItem` | transparent / `text_secondary` | Sm / none | flat | body | 42 |
| `Editor` | `editor_background` / `editor_foreground` | Md / hairline `border_subtle` | flat | code | — |
| `Terminal` | `terminal_background` / `terminal_foreground` | Md / hairline `border` | medium | code | — |
| `ButtonPrimary` | `accent` / `on_accent` | Md / none | flat | label | 36 |
| `ButtonSecondary` | `surface_raised` / `text_primary` | Md / hairline `border_strong` | flat | label | 36 |
| `ButtonGhost` | transparent / `text_secondary` | Md / none | flat | label | 36 |
| `Input` | `surface_sunken` / `text_primary` | Md / hairline `border_strong` | flat | body | 36 |
| `BadgeNeutral` | `surface_hover` / `text_secondary` | Full / none | flat | caption | 22 |
| `BadgeAccent` | `accent_subtle` / `accent` | Full / none | flat | caption | 22 |
| `BadgeSuccess` | `success_subtle` / `success` | Full / none | flat | caption | 22 |
| `BadgeWarning` | `warning_subtle` / `warning` | Full / none | flat | caption | 22 |
| `BadgeDanger` | `danger_subtle` / `danger` | Full / none | flat | caption | 22 |
| `ProtectedPrompt` | `protected_background` / `protected_foreground` | Lg / strong `protected_border` | overlay | subheading | — |

State overrides:

- `ButtonPrimary`: hover `accent_hover`, pressed `accent_pressed`, disabled
  `surface_sunken`/`text_disabled`.
- `ButtonSecondary`: hover `surface_hover`, pressed `surface_active`, disabled
  `surface_sunken`/`text_disabled` with `border_subtle`.
- `ButtonGhost`: hover `surface_hover`/`text_primary`, pressed `surface_active`, selected
  `surface_selected`, disabled transparent/`text_disabled`.
- `Input`/`CommandPaletteInput`: hover and focus border `accent`; disabled
  `text_disabled` + `border_subtle`.
- `SidebarItem`: hover `surface_hover`/`text_primary`, pressed `surface_active`, selected
  `surface_selected`/`text_primary`, disabled `text_disabled`.
- `CommandPaletteItem`: hover `surface_hover`/`text_primary`, pressed `surface_active`,
  selected `accent_subtle`/`text_primary`, disabled `text_disabled`.
- `Focused` on any interactive role keeps the role's rest colors, sets `focus_visible = true`,
  and returns `ComponentStyle.focus_ring` (`width_px` 2 normally / 3 in high contrast, offset 2,
  color `palette.focus_ring`), all scaled. Non-interactive roles always have `focus_visible = false`.

## Verification

Once `ui/theme` is listed in root workspace members:

```sh
cargo +stable fmt -p auxos-theme -- --check
cargo +stable clippy -p auxos-theme --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-theme --offline --locked -- --nocapture
python3 -B ui/theme/tools/render_preview.py --check
```

Expected drill output:

```
THEME_DRILL status=pass appearance=dark,light,high_contrast palettes=3 tokens=49 roles=20 interactive=7 states=6 contrast_checks=213 motion_roles=10 spacing=10 radius=7 focus_ring=1 rtl=1 scale=1 reduced_motion=1 preview=1
```

Test coverage (`tests/theme_contract.rs`, `tests/token_manifest.rs`):

- deterministic sRGB `mix`/`composite_over`, WCAG Q30 luminance/contrast known values
  (black/white = 21.00:1, exact accent/protected ratios), threshold helpers;
- all 213 palette contrast pairs across dark/light/high-contrast plus component-on-host contrast
  checks (300 non-disabled role/state checks);
- monotonic spacing/radius/border/metric/type/duration/elevation scales, 4px grid, hierarchy,
  line-height and weight validity at 50–300% scale, manifest equality for every token;
- deterministic style resolution across 3 appearances × 2 directions × 5 scales × 2 motion
  settings × 20 roles × 6 states, with a token-purity audit (no raw ad-hoc values), focus ring
  sizing, elevation scaling, and disabled/reduced-motion invariants;
- reduced motion collapse for every role and preset, spring settle ordering/determinism;
- RTL rect mirroring, inset start/end swap, scale rounding half away from zero, combined
  RTL+scale mapping, layout bounds, and invalid scale errors (`ThemeError`);
- preview fixture structure, title, viewBox, markers, and embedded palette hex values.

## Scope, limits, and assumptions

- This crate is a deterministic design-token and style-resolution model. It owns no pixels,
  fonts, GPU state, or runtime theme switching; the compositor/shell draw the resolved values,
  and font stacks are advisory CSS/SVG stacks that depend on installed platform fonts.
- Contrast math is WCAG 2.x sRGB relative luminance (alpha ignored for luminance; scrims are
  composited separately via `Color::composite_over`). The 213-pair palette suite and 300
  component-host checks are the enforced contract; arbitrary custom colors can be audited with
  `contrast_ratio_x100` but are not automatically validated at construction.
- `tests/token_manifest.rs` embeds a tiny JSON parser for tests because the crate stays
  dependency-free. The manifest has no escape sequences; extend the parser if future fixtures
  require them.
- RTL support maps logical rectangles/insets and mirrors horizontal positions; it does not
  shape or bidi-reorder glyph runs — text shaping remains the renderer's responsibility. Scale
  is validated to 50–300% matching the accessibility scale contract; fractional scale results
  round half away from zero.
- High contrast intentionally disables shadows and uses pure black surfaces/white borders;
  `Palette::for_appearance` values should not be mutated at runtime. The preview generator
  duplicates the contrast/spring verification rules for the manifest and asserts its own
  computed values match the manifest (213 checks and exact spring settle times).
- The crate is wired into the `ui/desktop` showcase (`auxos-desktop-showcase`), which resolves its
  dark, light and high-contrast previews and protected prompt from these tokens. It is not yet
  wired into `ui/compositor`, `ui/shell`, or `ui/accessibility`; those crates keep their existing
  local palettes until an integration change replaces them. The preview SVG is a
  documentation/tool artifact, not a rendered OS framebuffer.

## Migration and removal plan

1. **Integrate workspace membership.** Add `ui/theme` to root `Cargo.toml` members and refresh
   `Cargo.lock` in the integration change; run the verification commands above plus the existing
   UI crate tests to confirm no lockfile/name conflicts (`auxos-theme` has no dependencies).
2. **Migrate the shell/compositor.** Replace hard-coded surface/border/text/radius/shadow values
   in `ui/compositor` and `ui/shell` with `Theme::resolve` / `Palette` / `Metric` lookups, one
   component role at a time. Keep existing behavior tests; add screenshot/geometry checks that
   styles remain token-pure through the public API. Route RTL/scale through `LayoutContext`.
3. **Migrate accessibility contrast.** When `ui/accessibility` adopts this crate, map
   `ContrastMode::{Normal,Increased,High}` to `Appearance::{Dark/Light,HighContrast}` (Light
   for normal daylight, Dark for dark, HighContrast for High; Increased can remain an
   accessibility-owned adjustment initially), reuse `contrast_ratio_x100`/`PaletteToken`, and
   delete the duplicated palette/contrast math in `ui/accessibility/src/contrast.rs` only after
   its contract tests are ported and passing. Preserve protected-prompt color semantics and
   all existing accessibility contract assertions.
4. **Keep the contract.** Retain `fixtures/tokens.json`, `tests/token_manifest.rs`,
   `tests/theme_contract.rs`, and `tools/render_preview.py --check` as CI gates for any palette,
   spacing, typography, motion, or component-token change; update the manifest and regenerate
   `fixtures/style_guide.svg` in the same change. Never bypass contrast or reduced-motion tests.
5. **Removal.** `ui/theme` is durable core UI infrastructure, not temporary scaffolding. If a
   future native design-token service replaces it, remove the crate only after all consumers
   import tokens through that service and the preview/contrast/manifest gates are re-homed;
   delete `tools/render_preview.py` and the checked-in preview only when a native design-tool
   preview supersedes the SVG (keep the manifest or a replacement source of truth). If the
   preview becomes unused before then, remove the generator/fixtures in a dedicated change
   without touching token APIs or tests.
