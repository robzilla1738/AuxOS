# AuxOS Release 3 — Accessibility Model (`ui/accessibility`)

`#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), no_std)]` crate `auxos-accessibility`
implementing task **ACCESS**: semantic navigation, native screen reader, magnification, live
announcements, adjustable contrast, input methods and alternative controls over a deterministic
accessible tree, focus, speech and layout state machine.

No external crates. The crate owns no pixels, audio output or physical input devices; it models
the accessibility semantics, spoken projection, layout transform and state transitions that the
native shell/compositor and assistive services consume.

## Modules and API

- **`geometry.rs`** — deterministic integer `Rect`/`Point`, `LayoutDirection::{Ltr,Rtl}`,
  `scale_value`, `scaled_viewport` and `transform_rect`. Scale is validated to 50–300% with
  nearest-half-away-from-zero integer rounding. RTL mirrors horizontal coordinates inside the
  scaled viewport: `rtl.x == scaled_width - ltr.x - width`, preserving size and `y`.
- **`tree.rs`** — bounded `AccessibleTree` (`MAX_NODES = 96`, `MAX_DEPTH = 8`, unique keys) with
  roles (`Application`, `Heading`, `Paragraph`, `Region`, `TextInput`, `Button`, `Toggle`,
  `Status`, `Dialog`, `ProtectedConfirmation`), `Action` bindings, live-region kinds, focus
  order (`visible_preorder` filtered by modal scope) and validation. Actions are role-bound:
  buttons must bind an action, toggles bind `Toggle`, text inputs may bind `Edit`, static nodes
  bind none, and `Confirm` requires a protected button inside a protected modal
  `ProtectedConfirmation` direct child of the root containing both `Cancel` and `Confirm`.
  `write_screen_reader_projection` emits the canonical depth/role/key/name/description/value/
  state/action/live/focus projection independent of scale, direction and motion.
- **`reader.rs`** — native `ScreenReader` with bounded transcript (256) and pending queue (32),
  `Politeness::{Polite,Assertive}` (assertive clears pending polite speech), verbosity
  `Terse`/`Standard`/`Verbose`, deterministic node formatting, dialog prompt formatting,
  `format_spoken_node`, `format_dialog_prompt` and `write_speech_projection`.
- **`magnifier.rs`** — focus-following `Magnifier` with zoom 150–400% (steps 150/200/300/400),
  source/output viewport mapping, `pan_by`, `follow_focus`, clamping to the scaled surface, and
  deterministic 120 ms pan animation. `advance_motion`/setting `reduced_motion` snap instantly
  with `is_animating() == false`; normal motion interpolates intermediate positions.
- **`contrast.rs`** — `ContrastMode::{Normal,Increased,High}` palettes with foreground, muted,
  accent, focus-ring and protected-dialog color pairs; deterministic Q30 fixed-point relative
  luminance and `contrast_ratio_x100` (no floats, no `std`). Modes meet 4.5:1, 7:1 and 15:1
  foreground ratios plus protected-pair and focus-ring thresholds.
- **`input_method.rs`** — `InputMethod` state machine with `InputLanguage::{Latin,Pinyin,DeadKeys}`:
  direct Latin input, bounded pinyin preedit with candidate cycling/selection/commit/backspace/
  cancel, and dead-key accent composition (`'e -> é`, `~n -> ñ`, `"u -> ü`, and fallback raw
  pairs). Preedit and candidate summaries are spoken by the session.
- **`alternatives.rs`** — `ControlScheme::{Keyboard,SingleSwitch,Voice}`; `SwitchScanner` with
  cursor sync, tick highlighting and selection counter; closed-vocabulary deterministic
  `parse_voice_command` covering navigation, activation, confirm, back/cancel, stop, read,
  headings/landmarks, magnification and contrast. Unknown commands are rejected.
- **`session.rs`** — `AccessibilitySession` state machine joining tree sync, focus preservation
  by key across tree rebuilds, focus history/modals, semantic navigation (`Tab`/`BackTab`,
  arrows layout-aware under RTL, `Home`/`End`, role-based heading/landmark reading, `F2` read
  focused, `F3` read all), screen-reader announcements, live-region tree diffing, IME routing
  and text commit/backspace events, magnification follow/pan/zoom, contrast modes, alternative
  control dispatch and state/speech/reader projections.
- **`workflow.rs`** — `ReferenceWorkflow`: the reference draft-send workflow with review,
  inspect, edit, stop and finish routes plus a protected confirmation dialog. `Preferences`
  configures scale, direction, reduced motion, contrast, screen reader/verbosity, control
  scheme, input language and magnification for variant runs.

## Invariants

- **Protected confirmation**: the dialog is a modal `ProtectedConfirmation` direct child of the
  root with `Cancel` and protected `Confirm` buttons; initial focus is the first focusable
  control (`Cancel` ordered first). Focus is trapped in the active modal. Confirm activation
  requires the dialog prompt to have been presented for the current modal, focus on the
  protected `Confirm` button, and a non-`Synthetic` input source; synthetic activation returns
  `SyntheticProtectedInput` without emitting `Activated`. Cancel/Escape closes with no effect.
- **Keyboard and spoken output alone**: every workflow control is reachable by focus navigation,
  each focus change/dialog/live change speaks, text entry echoes commits/deletions and IME
  candidate summaries, and `F2`/`F3` read focused content/all content. No pointer input exists.
- **Variant semantics**: screen-reader tree and speech projections are independent of scale,
  RTL layout and reduced motion. The same keyboard actions, field values, spoken transcript and
  workflow outcome occur under every variant. Geometry mirrors exactly under RTL and scales
  linearly; reduced motion snaps magnification/focus-follow transitions with no intermediate
  animation frames.
- **Live announcements**: polite live nodes announce on becoming a visible live region or changing
  name/value/description/checked/expanded; assertive live nodes clear pending polite speech. Status
  updates on inspect/back/cancel/stop/finish are announced; text commits and deletions echo politely.
- **Focus and modality**: tree sync preserves focus by node key, falls back through focus
  history, restricts navigation/reading to an active modal, and never leaves focus on a node in a
  hidden subtree or on a disabled node. Hidden nodes hide their entire subtree.
- **Input methods**: preedit/candidates are bounded, deterministic and cleared on focus change;
  invalid zoom/scale/voice/alternative-control requests return explicit `AccessError` variants.
- **No production panics**: `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic` in production
  code, no external crates; workspace strict lints apply to all targets.

## Reference workflow verification

```sh
cargo +stable clippy -p auxos-accessibility --all-targets --offline --locked -- -D warnings
cargo +stable test -p auxos-accessibility --offline --locked -- --nocapture
```

The contract tests cover tree validation negatives, keyboard+spoken-only workflow completion
including protected confirmation cancellation/confirmation and synthetic rejection, variant runs
across scale/RTL/reduced motion with equal semantic/speech projections and geometry checks,
magnification follow/pan/zoom/animation and reduced-motion snapping, WCAG contrast ratios and
palette adjustment, IME pinyin/dead-key/RTL behavior, live announcements, screen-reader
projections, and key/voice/switch alternatives. The drill prints:

```
ACCESS_DRILL status=pass keyboard_spoken=1 protected_confirmation=1 scale=1 rtl=1 reduced_motion=1 screen_reader=1 live_announcements=1 magnification=1 contrast=1 input_methods=1 alternative_controls=1 semantic_navigation=1 tree_validation=1
```

## Scope and limits

This is a deterministic host-side model: speech is produced as an inspectable deterministic
text transcript rather than audio, magnification computes source/output viewport geometry rather
than sampling pixels, contrast exposes palettes/ratios rather than painting, and alternative
controls are tick/command driven rather than reading physical switch or microphone hardware.
The reference workflow is a model of the release draft-send route (the "reference workflow" of
the roadmap's inspect/stop/edit/finish requirement); it does not render Rune views or perform
network effects. Physical daily-driver qualification (real screen reader, audio, input devices,
display magnification, desktop apps) belongs to `DESK` and remains unverified here.

## Temporary scaffolding / removal plan

When the native shell/compositor, `VIEWS`, and `MEDIA` ship real assistive services, keep the
tree validation invariants, protected-confirmation gate, focus/modal/focus-history rules, IME
state machine, contrast ratio math, magnification viewport transform and the variant/negative
tests, while replacing the deterministic speech transcript with the audio/speech service,
scripted keys/ticks/voice strings with owned input/IPC endpoints and hardware provenance, and
the model workflow with the shipping shell reference workflow. The crate has no persistent
state or migration obligations; remove scaffolding helpers once real surfaces provide these
projections.
