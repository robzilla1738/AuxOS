# ADR-0061: AuxOS "Ink & Lumen" Visual Theme System — Semantic Tokens, Contrast Math, Fixed-Point Motion, Layout, and Preview

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `THEME` / visual design system (`ui/theme`)
- **Owners**: Visual Design & UI Platform Engineering

## Problem

AuxOS needs one coherent, calm, trustworthy visual identity shared by the compositor,
shell, and accessibility stack instead of ad-hoc per-crate colors, spacing, radii,
typography, shadows, and motion values. The theme must be deterministic, zero-dependency,
safe no_std Rust with integer-verified WCAG contrast, accessible reduced-motion/high-
contrast/RTL/scale semantics, and a reproducible visual style guide that can be reviewed
without bundling fonts or relying on a GPU/display pipeline.

## Decision

1. **Bounded design-token crate (`ui/theme/`)**:
   - `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]`, zero external crates
     (`auxos-theme`, now a root workspace member), no `std`, no `unsafe`, and no floats;
     WCAG luminance/contrast, sRGB blending/compositing, spring integration, and scaling
     use deterministic integer or Q30/Q16 fixed-point math with half-away-from-zero
     rounding.
   - `Theme` resolves typed `(ComponentRole, StyleState)` values from semantic tokens:
     three appearances (`Dark`, `Light`, `HighContrast`), 49 `PaletteToken` roles
     covering surfaces/borders/text/accents/status/code/safety (including protected
     prompt colors and scrim alpha), 10 `TextRole` typography roles (display through
     overline/code with family/weight/tracking/line-height), 10 spacing steps on a 4px
     grid, 7 radii (including unscaled pill sentinel), 3 border widths, scaled layout
     metrics, 5 elevation shadow levels (high contrast removes all shadows), 10 motion
     roles with 5 durations/easings and 3 fixed-point spring presets (Snappy 434 ms,
     Calm 734 ms, Gentle 1134 ms).
   - 20 `ComponentRole`s (7 interactive honoring all 6 `StyleState`s; 13
     non-interactive normalizing state to `Rest`) include Desktop, Window,
     WindowTitlebar, Sidebar(+Item), CommandPalette(+Input/Item), Editor, Terminal,
     primary/secondary/ghost buttons, Input, Badge variants, and `ProtectedPrompt`.
     Interactive roles resolve focus-visible state and focus rings (2px normally, 3px
     high contrast, xxs offset, `palette.focus_ring`), disabled text, hover/pressed/
     selected tokens. The protected prompt always resolves from
     `protected_background`/`protected_foreground`/`protected_border` and cannot be
     recolored by untrusted content.
   - `layout(viewport_w, viewport_h)` with `Scale` validated 50–300% (default 100%)
     maps logical rects/insets, mirrors horizontal geometry and start/end insets for RTL
     while leaving vertical geometry unchanged; glyph shaping/bidi reordering remains
     the renderer's responsibility.
   - High contrast uses pure black surfaces, white borders/type, signal yellow action,
     cyan focus, zero shadows, and enforces stricter thresholds (≥15:1 body on main
     surfaces, ≥7:1 semantic UI/fills/focus/borders); light/dark satisfy WCAG AA/AAA
     targets enforced by 213 palette pair checks plus 300 component-on-host checks.
     Reduced motion collapses every duration, spring, and transition to `0 ms`/linear
     with `animates=false`.
2. **Single token manifest and deterministic preview**:
   - `fixtures/tokens.json` (schema 1) is the canonical token manifest; Rust constants
     and the manifest are asserted equal field-by-field in tests, and `resolve` output
     is audited for token purity across 3 appearances × 2 directions × 5 scales ×
     reduced-motion × 20 roles × 6 states.
   - `tools/render_preview.py` (stdlib-only) reads `fixtures/tokens.json`, recomputes
     the 213 contrast pairs and spring settle times with the same fixed-point rules,
     validates scale/easing/elevation ordering, and deterministically renders
     `fixtures/style_guide.svg` (1800×2140, 65,490 bytes): dark desktop hero (panel,
     window chrome, sidebar, typography, badges, button states, input, syntax editor,
     command palette, terminal), spacing/radius/elevation/motion specimens, complete
     49-role palette atlas, light and high-contrast mini windows with key swatches, and
     the WCAG contrast table. `--check` byte-compares the checked-in SVG (no timestamps,
     randomness, external fonts/images, or network). `THEME_DRILL status=pass
     appearance=dark,light,high_contrast palettes=3 tokens=49 roles=20 interactive=7
     states=6 contrast_checks=213 motion_roles=10 spacing=10 radius=7 focus_ring=1
     rtl=1 scale=1 reduced_motion=1 preview=1`.
3. **Explicit software/simulation/physical blockers and scope limits**:
   - **Software scope**: this crate is a deterministic design-token/resolution model;
     it owns no pixels, fonts, GPU state, renderer backend, or runtime theme switching.
     It is not yet wired into `ui/compositor`, `ui/shell`, or `ui/accessibility`—those
     crates keep local palettes until an explicit migration change replaces them.
   - **Preview scope**: `style_guide.svg` is a documentation/tool artifact generated from
     tokens, not an OS framebuffer; font stacks are advisory and depend on installed
     fonts, and no PNG rasterizer/bundled fonts are included. The SVG is deterministic
     and XML-checked but is a static software rendering preview.
   - **Accessibility/rendering limits**: contrast math applies WCAG 2.x sRGB relative
     luminance (alpha ignored for luminance; scrims composited separately via
     `composite_over`); arbitrary custom colors are not auto-validated at construction;
     RTL mirrors logical geometry but does not shape/bidi glyph runs; scale rounding is
     half-away-from-zero; high contrast deliberately removes shadows.
   - **Physical**: no physical display, GPU acceleration, font rasterizer, screen-reader
     audio, or hardware color/contrast calibration is exercised or qualified; such
     rendering/hardware acceptance remains out of scope/unverified here.

## Rejected Alternatives

- **Per-app hardcoded colors/dimensions or filtering dark theme to make light/high
  contrast**: Rejected; all styles resolve from typed semantic tokens across three
  purpose-built palettes, and raw ad-hoc values are audited out.
- **Floating-point color/spring math or external UI/font dependencies**: Rejected;
  integer/Q30/Q16 math and a stdlib-only generator preserve deterministic no_std
  behavior and byte-stable output.
- **Using shadows or color alone to carry hierarchy in high contrast**: Rejected; high
  contrast removes shadows, uses pure black/white/high-contrast accents, and enforces
  stricter contrast thresholds; statuses pair color with labels/shape/role.
- **Caching theme state or rendering colors inside the crate**: Rejected; runtime
  appearance switching and drawing belong to the shell/compositor, while this crate
  exposes pure resolution and layout mapping.
- **Treating the SVG style guide as a runnable OS screenshot or font-independent
  rasterizer**: Rejected; it is a deterministic token-driven documentation preview
  with explicit font-stack and no-rasterizer limits.

## Invariant

- Every resolved color/dimension/type metric/depth/motion/transition comes from a
  semantic token (no raw ad-hoc values); palette roles are stable across appearances;
  protected prompt styling cannot be overridden by untrusted content.
- WCAG contrast checks pass for all 213 manifest pairs and 300 component-on-host
  checks under their appearance thresholds; focus rings are visible and high contrast
  disables shadows; scale/RTL/reduced-motion transformations follow deterministic
  integer rules.
- Manifest and Rust constants match field-by-field; preview generator `--check` is
  byte-identical to the checked-in SVG and independently recomputes contrast/spring
  assertions.

## Verification Method

- From the repository root:
  - `cargo +stable fmt -p auxos-theme -- --check`
  - `cargo +stable clippy -p auxos-theme --all-targets --offline --locked -- -D warnings`
  - `cargo +stable test -p auxos-theme --offline --locked -- --nocapture`
  - `python3 -B ui/theme/tools/render_preview.py --check`
- Preview check output: `style guide OK · contrast_checks=213 · bytes=65490`.
- Tests cover sRGB mix/composite and known WCAG luminance/contrast ratios (black/white
  21.00:1), all palette pairs and component-host checks, monotonic token scales,
  manifest equality, token-pure style resolution across the full matrix, focus/elevation
  rules, reduced-motion collapse, spring determinism/settle ordering, RTL/scale layout
  bounds and invalid scale errors, and preview fixture structure/markers/palette values.
- Intended integrated entry point (wave-2 verification wiring): `./build/verify.py verify-visual`
  (covering `ui/theme` and `ui/desktop`; names may be reconciled by the wave-2
  integrator).
- **Scope-blocked**: not yet integrated into compositor/shell/accessibility; no real
  font/GPU/display or hardware rendering qualification is claimed.

## Migration Trigger

When adopting this crate across the UI stack: migrate `ui/compositor` and `ui/shell`
surface/border/text/radius/shadow constants to `Theme::resolve`/`Palette`/`Metric`
lookups (one role at a time with existing behavior tests plus screenshot/geometry token-
purity checks), route RTL/scale through `LayoutContext`, and migrate
`ui/accessibility` contrast modes to the shared `Palette`/contrast math after porting
its tests (mapping Normal/Increased/High to Light/Dark/HighContrast while preserving
protected-prompt semantics). Keep `fixtures/tokens.json`, manifest/contrast/purity/
reduced-motion tests, and `render_preview.py --check` as permanent CI gates for every
palette/spacing/typography/motion change, regenerating the SVG in the same change.
`ui/theme` is durable UI infrastructure rather than temporary scaffolding; if a native
design-token service later supersedes it, remove the crate only after all consumers
import tokens through that service and preview/contrast/manifest gates are re-homed,
deleting the generator/check-in preview only when a native design-tool preview replaces
the SVG while retaining a source of truth for tokens.
