# ADR-0040: Accessibility Model — Semantic Tree, Screen Reader, Magnifier, Contrast, Input Methods, and Alternatives

- **Status**: Accepted
- **Date**: 2026-12-18
- **Task**: `ACCESS` (Release 3)
- **Owners**: Accessibility & Input Surfaces

## Problem

ACCESS requires a keyboard/spoken-accessible semantic tree with native screen reader
projection, magnification, live announcements, adjustable contrast, input methods, and
alternative controls (keyboard, single-switch, voice), including a protected confirmation
workflow that rejects synthetic input. The shell/compositor/native assistive services and
physical assistive hardware are not available, so semantics, spoken projections, layout
transform, and state transitions must be modeled deterministically host-side.

## Decision

1. **Accessible geometry, tree, and validation (`ui/accessibility`)**:
   - Integer `Rect`/`Point` geometry supports LTR/RTL and 50–300% scale with
     nearest-half-away-from-zero rounding; RTL mirrors horizontally inside the scaled
     viewport preserving size/y. Magnifier supports 150–400% zoom, source/output viewport
     mapping, pan/follow clamping, and deterministic 120 ms pan animation; reduced motion
     snaps instantly.
   - Bounded `AccessibleTree` (`MAX_NODES = 96`, `MAX_DEPTH = 8`, unique keys) covers
     Application, Heading, Paragraph, Region, TextInput, Button, Toggle, Status, Dialog,
     and ProtectedConfirmation roles. Validation enforces role-bound actions (buttons bind
     actions, toggles `Toggle`, inputs optional `Edit`, static nodes none, `Confirm` only on
     a protected button inside a modal `ProtectedConfirmation` direct child of root
     containing Cancel and Confirm).
   - Focus order is deterministic visible preorder filtered by modal scope; tree sync
     preserves focus by key and falls back through history, never leaving focus on hidden/
     disabled nodes.
2. **Screen reader, live announcements, and contrast**:
   - `ScreenReader` has bounded transcript/pending queues, `Polite`/`Assertive` politeness
     (assertive clears pending polite speech), Terse/Standard/Verbose verbosity, and
     deterministic node/dialog formatting and screen-reader/speech projections independent
     of scale, direction, and reduced motion.
   - Live-region diffs announce changed name/value/description/checked/expanded for polite
     live nodes, while assertive changes clear pending polite speech. Text commits/deletions
     echo politely; status updates announce on workflow transitions.
   - `ContrastMode::{Normal,Increased,High}` palettes use deterministic Q30 fixed-point
     relative luminance and contrast ratio tests meeting 4.5:1, 7:1, 15:1 foreground plus
     protected-pair and focus-ring thresholds.
3. **Input methods, alternatives, and reference workflow**:
   - `InputMethod` supports Latin, bounded pinyin preedit with candidate cycling/selection/
     commit/backspace/cancel, and dead-key accent composition with fallback raw pairs;
     preedit/candidates are spoken and cleared on focus change.
   - `ControlScheme::{Keyboard,SingleSwitch,Voice}` supports switch scanning and a
     closed-vocabulary deterministic voice command parser for navigation, activation,
     confirm/back/cancel/stop/read, headings/landmarks, magnification, and contrast; unknown
     commands reject.
   - `AccessibilitySession` integrates tree sync/focus history/modal trapping, layout-aware
     navigation (`Tab`/`BackTab`/arrows/Home/End/heading/landmark read, F2/F3 read),
     announcements, IME routing, magnification, contrast, and alternatives. Protected
     confirmation requires the dialog prompt presented for the current modal, focus on the
     protected Confirm button, and non-`Synthetic` provenance; synthetic activation returns
     `SyntheticProtectedInput` without emitting Activated. Cancel/Escape closes with no effect.
   - `ReferenceWorkflow` models the draft-send review/inspect/edit/stop/finish routes and
     variant runs across scale/direction/reduced motion/contrast/reader/control scheme/IME/
     magnification, requiring the same keyboard actions, values, transcript, and outcome
     across variants.
4. **Scope and limits**:
   - Host-side deterministic model: speech is an inspectable text transcript, not audio;
     magnification computes geometry rather than sampling pixels; contrast exposes palette
     ratios rather than painting; alternatives are scripted keys/ticks/commands rather than
     physical switch/microphone hardware. It is not a real screen reader, input stack, or
     Rune renderer. Physical daily-driver accessibility qualification belongs to DESK and
     remains unverified.

## Rejected Alternatives

- **Allowing protected Confirm activation from synthetic input**: Rejected; requires
  presented prompt, focus on protected Confirm, and non-synthetic/hardware-trusted
  provenance; cancel/Escape close without effect.
- **Making spoken/tree projections depend on scale/RTL/motion**: Rejected; projections are
  invariant across visual variants while geometry mirrors/scales deterministically.
- **Focus escaping modals or remaining on hidden/disabled nodes**: Rejected; modal focus is
  trapped, scope-filtered, and repaired by key/history on tree sync.
- **Treating contrast/magnifier/IME/alternatives as visual-only or untested extras**:
  Rejected; ratios, geometry transforms, reduced-motion behavior, bounded preedit/candidates,
  and voice/switch command parsing are explicitly validated.
- **Claiming physical daily-driver accessibility from a host model**: Rejected; physical
  screen reader/audio/input/display qualification is out of scope here.

## Invariant

- Protected confirmation is modal with Cancel/Confirm, traps focus, requires prompt
  presentation plus protected Confirm focus plus non-synthetic provenance, denies synthetic
  activation without Activated, and closes with no effect on cancel/Escape.
- Every workflow control is keyboard-focusable and spoken; live announcements follow
  politeness rules; screen-reader/speech projections and outcomes are identical across
  variant settings.
- Geometry mirrors exactly under RTL and scales linearly; magnification clamps and snaps
  under reduced motion; contrast palettes meet required ratios; IME preedit/candidates are
  bounded/cleared on focus change; invalid zoom/scale/voice/control requests return explicit
  `AccessError` variants; no production panic/unsafe paths.

## Verification Method

- `cargo +stable fmt -p auxos-accessibility --check`,
  `cargo +stable clippy -p auxos-accessibility --all-targets --offline --locked -- -D warnings`,
  and `cargo +stable test -p auxos-accessibility --offline --locked -- --nocapture` exercise
  tree validation, keyboard/spoken workflow and synthetic-confirmation cancellation,
  variant projection equality, geometry/RTL, magnification/reduced motion, contrast ratios,
  IME, announcements, screen-reader projections, and alternative controls, printing
  `ACCESS_DRILL status=pass keyboard_spoken=1 protected_confirmation=1 scale=1 rtl=1 reduced_motion=1 screen_reader=1 live_announcements=1 magnification=1 contrast=1 input_methods=1 alternative_controls=1 semantic_navigation=1 tree_validation=1`.
- `./build/verify.py verify-access --out-dir target/verify-out/ACCESS` runs the pin-gated
  ACCESS verification suite (integration wiring in the root verifier).
- Physical daily-driver accessibility qualification remains unverified.

## Migration Trigger

When native shell/compositor, VIEWS, and MEDIA provide real assistive services: retain
tree validation, protected-confirmation gating, focus/modal/history rules, IME state
machine, contrast math, magnification transforms, and variant/negative tests, while
replacing the deterministic speech transcript with the real audio/speech service, scripted
keys/ticks/voice with owned input/IPC endpoints and hardware provenance, and the model
workflow with the shipping shell reference workflow. Remove host scaffolding once real
surfaces provide these projections.
